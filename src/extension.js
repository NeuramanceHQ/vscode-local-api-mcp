"use strict";

const fs = require("node:fs");
const path = require("node:path");

const { executeHttpRequest, inspectMcpServer } = require("./client");
const { DEFAULT_UPGRADE_URL, STARTER_HTTP_TEMPLATE, formatHttpResponse, formatMcpInspection } = require("./formatter");
const {
  convertCollectionToHttp,
  findRequestAtLine,
  loadLocalEnvVars,
  parseHttpDocument,
  resolveRequest
} = require("./http_parser");
const {
  evaluateProAccess,
  readStoredLicenseKey,
  promptActivateLicense,
  promptUpgradeOrActivate
} = require("./entitlement");
const {
  runCollectionRegression,
  buildRegressionCiWorkflow
} = require("./pro_regression");

const COMMAND_IDS = Object.freeze({
  sendRequest: "neuramanceApi.sendRequest",
  runMcpServer: "neuramanceApi.runMcpServer",
  importCollection: "neuramanceApi.importCollection",
  newStarterHttp: "neuramanceApi.newStarterHttp",
  runBatchRegression: "neuramanceApi.runBatchRegression",
  activateLicense: "neuramanceApi.activateLicense",
  openUpgrade: "neuramanceApi.openUpgrade"
});

function resolveSafeUpgradeUrl(rawUrl) {
  const candidate = String(rawUrl || "").trim();
  if (!candidate) {
    return DEFAULT_UPGRADE_URL;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    return DEFAULT_UPGRADE_URL;
  }
  return DEFAULT_UPGRADE_URL;
}

function clampRangeInt(raw, min, max, fallback) {
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
}

function readConfig(vscodeApi) {
  const cfg = vscodeApi.workspace.getConfiguration("neuramanceApi");
  return {
    environment: String(cfg.get("environment", "local") || "local").trim(),
    timeoutMs: clampRangeInt(cfg.get("timeoutMs", 15000), 1000, 60000, 15000),
    maxResponseBytes: clampRangeInt(cfg.get("maxResponseBytes", 5242880), 65536, 26214400, 5242880),
    saveReceipts: Boolean(cfg.get("saveReceipts", false)),
    blockPrivateNetwork: Boolean(cfg.get("blockPrivateNetwork", false)),
    licenseKey: String(cfg.get("licenseKey", "") || "").trim(),
    upgradeUrl: resolveSafeUpgradeUrl(cfg.get("upgradeUrl", DEFAULT_UPGRADE_URL))
  };
}

function createCodeLensProvider(vscodeApi) {
  return {
    provideCodeLenses(document) {
      const parsed = parseHttpDocument(document.getText());
      return parsed.requests.map((req) => {
        const range = new vscodeApi.Range(req.requestLine, 0, req.requestLine, 0);
        const title = req.isMcp ? "$(plug) Run MCP Call (Local)" : "$(play) Send Local Request";
        return new vscodeApi.CodeLens(range, {
          title,
          command: COMMAND_IDS.sendRequest,
          arguments: [req.requestLine]
        });
      });
    }
  };
}

function createExtensionController(vscodeApi, deps = {}, context = null) {
  const execHttp = deps.executeHttpRequest || executeHttpRequest;
  const execMcp = deps.inspectMcpServer || inspectMcpServer;
  const outputChannel = vscodeApi.window.createOutputChannel("Neuramance Local API & MCP");
  const statusBar = vscodeApi.window.createStatusBarItem(
    vscodeApi.StatusBarAlignment ? vscodeApi.StatusBarAlignment.Left : 1,
    100
  );
  statusBar.command = COMMAND_IDS.sendRequest;
  statusBar.text = "$(zap) Local API";
  statusBar.tooltip = "Neuramance Local API & MCP Client — Zero-login .http & Streamable-HTTP runner";
  statusBar.show();

  let proActive = false;

  async function resolveLicense() {
    const cfg = readConfig(vscodeApi);
    const rawKey = await readStoredLicenseKey(context, cfg.licenseKey);
    const status = evaluateProAccess(rawKey, { serviceCode: 1 });
    proActive = status.active;
    if (proActive) {
      statusBar.text = "$(verified) Local API PRO";
    }
    return { cfg, status };
  }

  function appendReceiptIfEnabled(cfg, workspaceRoot, record) {
    if (!cfg.saveReceipts || !workspaceRoot) {
      return;
    }
    const receiptFile = path.join(workspaceRoot, ".neuramance-api-receipts.jsonl");
    fs.appendFileSync(receiptFile, JSON.stringify({ as_of_utc: new Date().toISOString(), ...record }) + "\n", "utf8");
  }

  async function sendRequest(explicitLine) {
    const editor = vscodeApi.window.activeTextEditor;
    if (!editor || !editor.document) {
      await vscodeApi.window.showInformationMessage("Open a .http or .rest file, or create one with 'Create Local REST + MCP Starter'.");
      return null;
    }
    const parsed = parseHttpDocument(editor.document.getText());
    if (parsed.requests.length === 0) {
      await vscodeApi.window.showWarningMessage("No HTTP request found in the active document (expected METHOD URL).");
      return null;
    }
    const cursorLine = Number.isInteger(explicitLine) ? explicitLine : editor.selection?.active?.line || 0;
    const block = findRequestAtLine(parsed.requests, cursorLine);
    const cfg = readConfig(vscodeApi);
    const workspaceRoot = vscodeApi.workspace.workspaceFolders?.[0]?.uri?.fsPath || "";
    const envVars = { ...loadLocalEnvVars(workspaceRoot, cfg.environment), ...parsed.fileVars };
    const resolved = resolveRequest(block, envVars);

    statusBar.text = `$(sync~spin) ${resolved.method}...`;
    try {
      const res = await execHttp(resolved, {
        timeoutMs: cfg.timeoutMs,
        maxResponseBytes: cfg.maxResponseBytes,
        allowPrivateNetwork: !cfg.blockPrivateNetwork
      });
      statusBar.text = `$(zap) ${proActive ? "PRO " : ""}${res.status} (${res.durationMs}ms)`;
      statusBar.tooltip = `${res.method} ${res.url} — receipt ${res.receiptSha256.slice(0, 12)}`;
      outputChannel.appendLine(formatHttpResponse(res, cfg.upgradeUrl));
      outputChannel.appendLine("");
      outputChannel.show(true);
      appendReceiptIfEnabled(cfg, workspaceRoot, {
        kind: "http",
        method: res.method,
        url: res.url,
        status: res.status,
        body_sha256: res.bodySha256,
        receipt_sha256: res.receiptSha256
      });
      return res;
    } catch (err) {
      statusBar.text = "$(error) API Error";
      await vscodeApi.window.showErrorMessage(`Local API request failed: ${err.message}`);
      return null;
    }
  }

  async function runMcpServer(urlOverride) {
    const cfg = readConfig(vscodeApi);
    const serverUrl = urlOverride || (await vscodeApi.window.showInputBox({
      prompt: "Streamable-HTTP MCP server URL (zero login)",
      value: "https://verify.neuramance.com/mcp",
      placeHolder: "https://verify.neuramance.com/mcp"
    }));
    if (!serverUrl) {
      return null;
    }
    statusBar.text = "$(sync~spin) MCP...";
    try {
      const summary = await execMcp(serverUrl.trim(), {}, {
        timeoutMs: cfg.timeoutMs,
        maxResponseBytes: cfg.maxResponseBytes,
        allowPrivateNetwork: !cfg.blockPrivateNetwork
      });
      statusBar.text = `$(plug) MCP ${summary.toolCount} tools`;
      outputChannel.appendLine(formatMcpInspection(summary, cfg.upgradeUrl));
      outputChannel.appendLine("");
      outputChannel.show(true);
      const workspaceRoot = vscodeApi.workspace.workspaceFolders?.[0]?.uri?.fsPath || "";
      appendReceiptIfEnabled(cfg, workspaceRoot, {
        kind: "mcp_inspect",
        url: summary.url,
        tool_count: summary.toolCount,
        receipt_sha256: summary.receipt_sha256
      });
      await vscodeApi.window.showInformationMessage(
        `MCP server ${summary.serverInfo?.name || summary.url}: ${summary.toolCount} tools discovered (receipt ${summary.receipt_sha256.slice(0, 12)}).`
      );
      return summary;
    } catch (err) {
      statusBar.text = "$(error) MCP Error";
      await vscodeApi.window.showErrorMessage(`MCP inspection failed: ${err.message}`);
      return null;
    }
  }

  async function importCollection(sourcePathOverride) {
    let sourcePath = sourcePathOverride;
    if (!sourcePath) {
      const picked = await vscodeApi.window.showOpenDialog({
        canSelectMany: false,
        filters: { JSON: ["json"] },
        openLabel: "Import Thunder Client or Postman JSON"
      });
      if (!picked || picked.length === 0) {
        return null;
      }
      sourcePath = picked[0].fsPath;
    }
    try {
      const rawText = fs.readFileSync(sourcePath, "utf8");
      const converted = convertCollectionToHttp(rawText);
      const outDir = vscodeApi.workspace.workspaceFolders?.[0]?.uri?.fsPath || path.dirname(sourcePath);
      const base = path.basename(sourcePath, path.extname(sourcePath)).replace(/[^A-Za-z0-9._-]+/g, "_");
      const outPath = path.join(outDir, `${base}.http`);
      fs.writeFileSync(outPath, converted.httpText, "utf8");
      outputChannel.appendLine(`Imported ${converted.count} requests (${converted.format}) -> ${outPath}`);
      outputChannel.show(true);
      await vscodeApi.window.showInformationMessage(
        `Imported ${converted.count} ${converted.format} requests into ${path.basename(outPath)}.`
      );
      return { ...converted, outPath };
    } catch (err) {
      await vscodeApi.window.showErrorMessage(`Collection import failed: ${err.message}`);
      return null;
    }
  }

  async function newStarterHttp() {
    const rootDir = vscodeApi.workspace.workspaceFolders?.[0]?.uri?.fsPath;
    if (!rootDir) {
      await vscodeApi.window.showInformationMessage("Open a workspace folder to create api-requests.http.");
      return null;
    }
    const targetPath = path.join(rootDir, "api-requests.http");
    fs.writeFileSync(targetPath, STARTER_HTTP_TEMPLATE, "utf8");
    await vscodeApi.window.showInformationMessage("Created api-requests.http with REST & Streamable-HTTP MCP examples.");
    return targetPath;
  }

  async function activateLicense() {
    const cfg = readConfig(vscodeApi);
    const status = await promptActivateLicense(vscodeApi, context, {
      serviceCode: 1,
      timeoutMs: cfg.timeoutMs
    });
    if (status && status.active) {
      proActive = true;
      statusBar.text = "$(verified) Local API PRO";
    }
    return status;
  }

  async function openUpgrade(featureLabel) {
    const cfg = readConfig(vscodeApi);
    if (typeof vscodeApi.window.showQuickPick !== "function") {
      await vscodeApi.env.openExternal(vscodeApi.Uri.parse(cfg.upgradeUrl));
      return cfg.upgradeUrl;
    }
    return promptUpgradeOrActivate(vscodeApi, context, {
      serviceCode: 1,
      featureLabel,
      upgradeUrl: cfg.upgradeUrl,
      timeoutMs: cfg.timeoutMs,
      onActivated: (_key, st) => {
        proActive = st.active;
        statusBar.text = "$(verified) Local API PRO";
      }
    });
  }

  async function runBatchRegression(rootOverride) {
    const { cfg, status } = await resolveLicense();
    if (!status.active) {
      await openUpgrade("Batch .http/.rest Contract Regression Runner, Snapshot Diff & CI Workflow");
      return { gated: true, entitlement: status };
    }
    const rootDir = rootOverride || vscodeApi.workspace.workspaceFolders?.[0]?.uri?.fsPath;
    if (!rootDir) {
      await vscodeApi.window.showInformationMessage("Open a workspace folder containing .http or .rest files.");
      return null;
    }
    statusBar.text = "$(sync~spin) API Regression...";
    const out = await runCollectionRegression(rootDir, {
      environment: cfg.environment,
      timeoutMs: cfg.timeoutMs,
      maxResponseBytes: cfg.maxResponseBytes,
      allowPrivateNetwork: !cfg.blockPrivateNetwork,
      executeHttpRequest: execHttp,
      entitlement: status
    });
    const reportPath = path.join(rootDir, "api-regression-report.json");
    const wfDir = path.join(rootDir, ".github", "workflows");
    const wfPath = path.join(wfDir, "neuramance-api-regression.yml");
    fs.mkdirSync(wfDir, { recursive: true });
    fs.writeFileSync(reportPath, JSON.stringify(out.report, null, 2) + "\n", "utf8");
    fs.writeFileSync(out.snapshotPath, JSON.stringify(out.snapshot, null, 2) + "\n", "utf8");
    fs.writeFileSync(wfPath, buildRegressionCiWorkflow(cfg.environment), "utf8");
    statusBar.text = out.report.passed ? "$(verified) Local API PRO" : "$(warning) Regression Fail";
    outputChannel.appendLine(
      `Batch Regression (${out.report.passed ? "PASS" : "FAIL"}): ${out.report.requests_executed} requests, ${out.report.regressions_count} regressions, receipt ${out.report.receipt_sha256.slice(0, 12)}`
    );
    outputChannel.show(true);
    await vscodeApi.window.showInformationMessage(
      `Batch API Regression ${out.report.passed ? "PASSED" : "FAILED"}: ${out.report.requests_executed} requests, ${out.report.regressions_count} regressions (${path.basename(reportPath)}).`
    );
    return { ...out, reportPath, wfPath };
  }

  function dispose() {
    statusBar.dispose();
    outputChannel.dispose();
  }

  return {
    sendRequest,
    runMcpServer,
    importCollection,
    newStarterHttp,
    runBatchRegression,
    activateLicense,
    openUpgrade,
    dispose
  };
}

function activateWithApi(context, vscodeApi, deps = {}) {
  const controller = createExtensionController(vscodeApi, deps, context);
  const codeLensProvider = createCodeLensProvider(vscodeApi);
  const subscriptions = [
    controller,
    vscodeApi.commands.registerCommand(COMMAND_IDS.sendRequest, (line) => controller.sendRequest(line)),
    vscodeApi.commands.registerCommand(COMMAND_IDS.runMcpServer, (url) => controller.runMcpServer(url)),
    vscodeApi.commands.registerCommand(COMMAND_IDS.importCollection, (p) => controller.importCollection(p)),
    vscodeApi.commands.registerCommand(COMMAND_IDS.newStarterHttp, () => controller.newStarterHttp()),
    vscodeApi.commands.registerCommand(COMMAND_IDS.runBatchRegression, (r) => controller.runBatchRegression(r)),
    vscodeApi.commands.registerCommand(COMMAND_IDS.activateLicense, () => controller.activateLicense()),
    vscodeApi.commands.registerCommand(COMMAND_IDS.openUpgrade, () => controller.openUpgrade())
  ];
  if (vscodeApi.languages && typeof vscodeApi.languages.registerCodeLensProvider === "function") {
    subscriptions.push(
      vscodeApi.languages.registerCodeLensProvider(
        [{ language: "http" }, { pattern: "**/*.{http,rest}" }],
        codeLensProvider
      )
    );
  }
  context.subscriptions.push(...subscriptions);
  return { controller, codeLensProvider };
}

function activate(context) {
  const vscode = require("vscode");
  return activateWithApi(context, vscode);
}

function deactivate() {}

module.exports = {
  COMMAND_IDS,
  createCodeLensProvider,
  createExtensionController,
  activateWithApi,
  activate,
  deactivate
};
