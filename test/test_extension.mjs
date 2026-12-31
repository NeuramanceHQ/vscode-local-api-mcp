import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { describe, test } from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const {
  convertCollectionToHttp,
  findRequestAtLine,
  loadLocalEnvVars,
  parseHttpDocument,
  resolveRequest
} = require(path.join(ROOT, "src", "http_parser.js"));

const {
  USER_AGENT,
  canonicalReceipt,
  executeHttpRequest,
  inspectMcpServer,
  parseSseJsonEvents,
  redactHeaders,
  sanitizeUrlForReceipt
} = require(path.join(ROOT, "src", "client.js"));

const { DEFAULT_UPGRADE_URL } = require(path.join(ROOT, "src", "formatter.js"));
const { COMMAND_IDS, activateWithApi } = require(path.join(ROOT, "src", "extension.js"));
const {
  EntitlementWasmKernel,
  evaluateProAccess,
  createOfflineLicenseToken
} = require(path.join(ROOT, "src", "entitlement.js"));
const {
  diffContractSnapshots,
  runCollectionRegression,
  buildRegressionCiWorkflow
} = require(path.join(ROOT, "src", "pro_regression.js"));
const {
  DEFAULT_WASM_PATH,
  LocalApiPolicyWasmKernel,
  classifyHost,
  evaluatePreflightRequest,
  evaluateResponseContract
} = require(path.join(ROOT, "src", "wasm_kernel.js"));

function hasJsComments(source) {
  let i = 0;
  let prevToken = "";
  const regexAllowedAfter = new Set(["", "(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">", "\n"]);
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      while (i < source.length) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      prevToken = "str";
      continue;
    }
    if (ch === "/" && (next === "/" || next === "*")) {
      return true;
    }
    if (ch === "/" && (regexAllowedAfter.has(prevToken) || prevToken === "return")) {
      i += 1;
      let inClass = false;
      while (i < source.length) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === "[") {
          inClass = true;
        } else if (source[i] === "]") {
          inClass = false;
        } else if (source[i] === "/" && !inClass) {
          i += 1;
          while (i < source.length && /[a-z]/i.test(source[i])) {
            i += 1;
          }
          break;
        }
        i += 1;
      }
      prevToken = "regex";
      continue;
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let end = i + 1;
      while (end < source.length && /[A-Za-z0-9_$]/.test(source[end])) {
        end += 1;
      }
      prevToken = source.slice(i, end);
      i = end;
      continue;
    }
    if (ch !== " " && ch !== "\t" && ch !== "\r") {
      prevToken = ch;
    }
    i += 1;
  }
  return false;
}

class MockRange {
  constructor(startLine, startChar, endLine, endChar) {
    this.start = { line: startLine, character: startChar };
    this.end = { line: endLine, character: endChar };
  }
}

class MockCodeLens {
  constructor(range, command) {
    this.range = range;
    this.command = command;
  }
}

function createMockVscode(opts = {}) {
  const registered = new Map();
  const outputLines = [];
  const messages = { info: [], warn: [], error: [] };
  const openedUrls = [];
  const codeLensProviders = [];
  const statusBarItem = {
    text: "",
    tooltip: "",
    command: "",
    shown: false,
    show() {
      this.shown = true;
    },
    dispose() {}
  };
  const configValues = {
    environment: "local",
    timeoutMs: 5000,
    maxResponseBytes: 1048576,
    saveReceipts: false,
    upgradeUrl: DEFAULT_UPGRADE_URL,
    ...(opts.config || {})
  };

  return {
    registered,
    outputLines,
    messages,
    openedUrls,
    codeLensProviders,
    statusBarItem,
    Range: MockRange,
    CodeLens: MockCodeLens,
    StatusBarAlignment: { Left: 1, Right: 2 },
    Uri: {
      parse(str) {
        return { toString: () => str, value: str };
      },
      file(fsPath) {
        return { fsPath, toString: () => `file://${fsPath}` };
      }
    },
    env: {
      async openExternal(uri) {
        openedUrls.push(uri.toString());
        return true;
      }
    },
    workspace: {
      workspaceFolders: opts.workspaceDir ? [{ uri: { fsPath: opts.workspaceDir } }] : [],
      getConfiguration() {
        return {
          get(key, fallback) {
            return key in configValues ? configValues[key] : fallback;
          }
        };
      }
    },
    languages: {
      registerCodeLensProvider(selector, provider) {
        codeLensProviders.push({ selector, provider });
        return { dispose() {} };
      }
    },
    commands: {
      registerCommand(id, fn) {
        registered.set(id, fn);
        return { dispose() {} };
      }
    },
    window: {
      activeTextEditor: opts.activeTextEditor || null,
      createOutputChannel() {
        return {
          appendLine(line) {
            outputLines.push(line);
          },
          show() {},
          dispose() {}
        };
      },
      createStatusBarItem() {
        return statusBarItem;
      },
      async showInputBox() {
        return opts.inputBoxResult;
      },
      async showOpenDialog() {
        return opts.openDialogResult || [];
      },
      async showInformationMessage(msg) {
        messages.info.push(msg);
      },
      async showWarningMessage(msg) {
        messages.warn.push(msg);
      },
      async showErrorMessage(msg) {
        messages.error.push(msg);
      }
    }
  };
}

async function withLoopbackServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe("Local .http Parser, Env Interpolation & Collection Importer", () => {
  test("parses multi-request .http document with variables and MCP detection", () => {
    const sample = [
      "@host = http://127.0.0.1:9999",
      "",
      "### Get Status",
      "GET {{host}}/status?api_key={{secretKey}}",
      "Authorization: Bearer {{token}}",
      "",
      "### MCP Tools",
      "POST {{host}}/mcp",
      "Content-Type: application/json",
      "",
      '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
    ].join("\n");

    const parsed = parseHttpDocument(sample);
    assert.equal(parsed.fileVars.host, "http://127.0.0.1:9999");
    assert.equal(parsed.requests.length, 2);
    assert.equal(parsed.requests[0].method, "GET");
    assert.equal(parsed.requests[0].requestLine, 3);
    assert.equal(parsed.requests[0].isMcp, false);
    assert.equal(parsed.requests[1].method, "POST");
    assert.equal(parsed.requests[1].requestLine, 7);
    assert.equal(parsed.requests[1].isMcp, true);

    const resolved = resolveRequest(parsed.requests[0], {
      ...parsed.fileVars,
      secretKey: "demo_secret",
      token: "tok_123"
    });
    assert.equal(resolved.url, "http://127.0.0.1:9999/status?api_key=demo_secret");
    assert.equal(resolved.headers.Authorization, "Bearer tok_123");
    assert.equal(findRequestAtLine(parsed.requests, 8).name, "MCP Tools");
  });

  test("imports Thunder Client and Postman v2.1 JSON collections into .http", () => {
    const thunder = JSON.stringify({
      requests: [
        {
          name: "Health",
          method: "GET",
          url: "https://example.com/health",
          headers: [{ name: "Accept", value: "application/json" }]
        },
        {
          name: "Create",
          method: "POST",
          url: "https://example.com/items",
          headers: [{ name: "Content-Type", value: "application/json" }],
          body: { raw: '{"name":"widget"}' }
        }
      ]
    });
    const tcOut = convertCollectionToHttp(thunder);
    assert.equal(tcOut.format, "thunder-client");
    assert.equal(tcOut.count, 2);
    assert.equal(parseHttpDocument(tcOut.httpText).requests.length, 2);

    const postman = JSON.stringify({
      item: [
        {
          name: "Auth",
          item: [
            {
              name: "WhoAmI",
              request: {
                method: "GET",
                url: { raw: "https://example.com/me" },
                header: [{ key: "X-Test", value: "1" }]
              }
            }
          ]
        }
      ]
    });
    const pmOut = convertCollectionToHttp(postman);
    assert.equal(pmOut.format, "postman-v2.1");
    assert.equal(pmOut.count, 1);
    assert.match(pmOut.httpText, /### Auth \/ WhoAmI/);
  });
});

describe("HTTP Execution, Secret Redaction, Bounded Buffering & Streamable-HTTP MCP", () => {
  test("executes HTTP + SSE MCP handshake, redacts secrets, caps response size, and hashes deterministically", async () => {
    let seenUa = "";
    let seenSession = "";

    await withLoopbackServer(
      (req, res) => {
        seenUa = req.headers["user-agent"] || "";
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = Buffer.concat(chunks).toString("utf8");
          if (req.url.startsWith("/echo")) {
            res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": "sid=secret" });
            res.end(JSON.stringify({ ok: true, echo: "hello" }));
            return;
          }
          if (req.url === "/big") {
            res.writeHead(200, { "Content-Type": "text/plain" });
            res.end("A".repeat(4000));
            return;
          }
          if (req.url === "/mcp") {
            const rpc = JSON.parse(body);
            if (rpc.method === "initialize") {
              res.writeHead(200, {
                "Content-Type": "text/event-stream",
                "mcp-session-id": "sess-42"
              });
              res.end(
                'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"demo-mcp","version":"1.2.3"}}}\n\n'
              );
              return;
            }
            if (rpc.method === "tools/list") {
              seenSession = req.headers["mcp-session-id"] || "";
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({
                jsonrpc: "2.0",
                id: 2,
                result: {
                  tools: [
                    { name: "verify_balance", description: "Verify GAAP equation" },
                    { name: "screen_ofac", description: "Screen OFAC SDN list" }
                  ]
                }
              }));
              return;
            }
          }
          res.writeHead(404);
          res.end();
        });
      },
      async (baseUrl) => {
        const res1 = await executeHttpRequest({
          method: "GET",
          url: `${baseUrl}/echo?api_key=topsecret&page=1`,
          headers: { Authorization: "Bearer super_secret_token", "X-Api-Key": "k_123" }
        });
        assert.equal(seenUa, USER_AGENT);
        assert.equal(res1.status, 200);
        assert.equal(res1.requestHeadersRedacted.Authorization, "[REDACTED]");
        assert.equal(res1.requestHeadersRedacted["X-Api-Key"], "[REDACTED]");
        assert.equal(res1.responseHeaders["set-cookie"], "[REDACTED]");
        assert.match(res1.url, /api_key=%5BREDACTED%5D/);
        assert.match(res1.receiptSha256, /^[0-9a-f]{64}$/);

        const res2 = await executeHttpRequest({
          method: "GET",
          url: `${baseUrl}/echo?api_key=othersecret&page=1`
        });
        assert.equal(res1.receiptSha256, res2.receiptSha256);

        const big = await executeHttpRequest({ method: "GET", url: `${baseUrl}/big` }, { maxResponseBytes: 1024 });
        assert.equal(big.truncated, true);
        assert.equal(big.totalBytes, 1024);

        const mcp = await inspectMcpServer(`${baseUrl}/mcp`);
        assert.equal(seenSession, "sess-42");
        assert.equal(mcp.serverInfo.name, "demo-mcp");
        assert.equal(mcp.toolCount, 2);
        assert.match(mcp.receipt_sha256, /^[0-9a-f]{64}$/);
      }
    );

    assert.equal(redactHeaders({ Authorization: "Bearer abc", Accept: "application/json" }).Authorization, "[REDACTED]");
    assert.match(sanitizeUrlForReceipt("https://example.com/a?token=xyz&ok=1"), /token=%5BREDACTED%5D/);
    assert.equal(parseSseJsonEvents('data: {"a":1}\n\n')[0].a, 1);
    assert.equal(canonicalReceipt({ z: 1, a: 2 }), canonicalReceipt({ a: 2, z: 1 }));
  });
});

describe("VS Code Extension Commands, CodeLens, Local Env & Upgrade URL Guard", () => {
  test("wires CodeLens, executes local .http with .env + http-client.env.json, saves receipts, and imports JSON", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "local-api-ws-"));
    try {
      fs.writeFileSync(path.join(tmpDir, ".env"), "LOCAL_TOKEN=from_dotenv\n", "utf8");
      fs.writeFileSync(
        path.join(tmpDir, "http-client.env.json"),
        JSON.stringify({ local: { endpointPath: "/ping" } }),
        "utf8"
      );
      const tcPath = path.join(tmpDir, "thunder.json");
      fs.writeFileSync(
        tcPath,
        JSON.stringify({ requests: [{ name: "Ping", method: "GET", url: "https://example.com/ping", headers: [] }] }),
        "utf8"
      );
      const loadedVars = loadLocalEnvVars(tmpDir, "local");
      assert.equal(loadedVars.LOCAL_TOKEN, "from_dotenv");
      assert.equal(loadedVars.endpointPath, "/ping");

      await withLoopbackServer(
        (req, res) => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ path: req.url, authSeen: Boolean(req.headers.authorization) }));
        },
        async (baseUrl) => {
          const httpText = [
            `### Local Ping`,
            `GET ${baseUrl}{{endpointPath}}`,
            "Authorization: Bearer {{LOCAL_TOKEN}}",
            "",
            "### MCP Call",
            `POST ${baseUrl}/mcp`,
            "Content-Type: application/json",
            "",
            '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
          ].join("\n");

          const mock = createMockVscode({
            workspaceDir: tmpDir,
            config: { saveReceipts: true },
            activeTextEditor: {
              document: { getText: () => httpText },
              selection: { active: { line: 1 } }
            }
          });
          const ctx = { subscriptions: [] };
          const { codeLensProvider } = activateWithApi(ctx, mock);

          assert.equal(mock.registered.size, 7);
          assert.equal(mock.statusBarItem.shown, true);
          assert.equal(mock.codeLensProviders.length, 1);

          const lenses = codeLensProvider.provideCodeLenses({ getText: () => httpText });
          assert.equal(lenses.length, 2);
          assert.match(lenses[0].command.title, /Send Local Request/);
          assert.match(lenses[1].command.title, /Run MCP Call/);

          const res = await mock.registered.get(COMMAND_IDS.sendRequest)(1);
          assert.equal(res.status, 200);
          assert.equal(res.json.path, "/ping");
          assert.equal(res.json.authSeen, true);

          const receiptLog = fs.readFileSync(path.join(tmpDir, ".neuramance-api-receipts.jsonl"), "utf8");
          assert.match(receiptLog, new RegExp(res.receiptSha256));
          assert.equal(receiptLog.includes("from_dotenv"), false);

          const imported = await mock.registered.get(COMMAND_IDS.importCollection)(tcPath);
          assert.equal(imported.count, 1);
          assert.ok(fs.existsSync(imported.outPath));

          const starterPath = await mock.registered.get(COMMAND_IDS.newStarterHttp)();
          assert.ok(fs.existsSync(starterPath));
          const starterText = fs.readFileSync(starterPath, "utf8");
          assert.match(starterText, /@verifyBase = https:\/\/verify\.neuramance\.com/);
          assert.match(starterText, /POST \{\{verifyBase\}\}\/mcp/);

          const opened = await mock.registered.get(COMMAND_IDS.openUpgrade)();
          assert.equal(opened, DEFAULT_UPGRADE_URL);
          assert.deepEqual(mock.openedUrls, [DEFAULT_UPGRADE_URL]);
        }
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("rejects non-https upgradeUrl in settings and falls back to live Stripe checkout", async () => {
    const mock = createMockVscode({ config: { upgradeUrl: "file:///etc/passwd" } });
    activateWithApi({ subscriptions: [] }, mock);
    const opened = await mock.registered.get(COMMAND_IDS.openUpgrade)();
    assert.equal(opened, DEFAULT_UPGRADE_URL);
  });
});

describe("Hygiene & Deterministic VSIX OPC Archive Integrity", () => {
  test("zero npm dependencies, zero comments/docstrings, and zero secrets", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.devDependencies, undefined);
    assert.deepEqual(
      pkg.contributes.commands.map((c) => c.command),
      Object.values(COMMAND_IDS)
    );

    const jsFiles = [
      path.join(ROOT, "src", "http_parser.js"),
      path.join(ROOT, "src", "client.js"),
      path.join(ROOT, "src", "entitlement.js"),
      path.join(ROOT, "src", "formatter.js"),
      path.join(ROOT, "src", "extension.js"),
      path.join(ROOT, "src", "pro_regression.js"),
      path.join(ROOT, "src", "wasm_kernel.js"),
      path.join(ROOT, "test", "test_extension.mjs")
    ];
    for (const filePath of jsFiles) {
      const content = fs.readFileSync(filePath, "utf8");
      assert.equal(hasJsComments(content), false, `Found JS comment in ${filePath}`);
    }

    const pyCheck = execFileSync(
      "python3",
      [
        "-c",
        "import ast, sys, tokenize\np=sys.argv[1]\nwith open(p,'r',encoding='utf-8') as f: src=f.read()\nwith open(p,'r',encoding='utf-8') as f: comments=[t for t in tokenize.generate_tokens(f.readline) if t.type==tokenize.COMMENT]\ntree=ast.parse(src)\ndocs=[n for n in ast.walk(tree) if isinstance(n,(ast.Module,ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)) and ast.get_docstring(n) is not None]\nprint(len(comments),len(docs))",
        path.join(ROOT, "scripts", "build_vsix.py")
      ],
      { encoding: "utf8" }
    ).trim();
    assert.equal(pyCheck, "0 0");

    const secretPrefixes = ["sk_" + "live_", "rk_" + "live_", "gh" + "p_", "glp" + "at-"];
    const textFiles = [
      ...jsFiles,
      path.join(ROOT, "package.json"),
      path.join(ROOT, "README.md"),
      path.join(ROOT, "CHANGELOG.md"),
      path.join(ROOT, "scripts", "build_vsix.py")
    ];
    for (const filePath of textFiles) {
      const text = fs.readFileSync(filePath, "utf8");
      for (const token of secretPrefixes) {
        assert.equal(text.includes(token), false, `Secret prefix ${token} in ${filePath}`);
      }
    }
  });

  test("packaged .vsix archive is valid deterministic OPC zip", () => {
    const vsixPath = path.join(ROOT, "neuramance-local-api-mcp-1.1.0.vsix");
    assert.ok(fs.existsSync(vsixPath), "Expected neuramance-local-api-mcp-1.1.0.vsix to exist");

    const inspectScript = `
import json, sys, xml.etree.ElementTree as ET, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p, "r") as zf:
    assert zf.testzip() is None
    names = sorted(zf.namelist())
    ET.fromstring(zf.read("[Content_Types].xml"))
    manifest = ET.fromstring(zf.read("extension.vsixmanifest"))
    pkg = json.loads(zf.read("extension/package.json"))
    png = zf.read("extension/icon.png")
    assert png.startswith(b"\\x89PNG\\r\\n\\x1a\\n")
    print(json.dumps({
        "names": names,
        "pkg_name": pkg["name"],
        "pkg_publisher": pkg["publisher"],
        "pkg_version": pkg["version"],
        "deps": pkg.get("dependencies"),
        "manifest_tag": manifest.tag
    }))
`;
    const meta = JSON.parse(execFileSync("python3", ["-c", inspectScript, vsixPath], { encoding: "utf8" }));
    assert.equal(meta.pkg_name, "neuramance-local-api-mcp");
    assert.equal(meta.pkg_publisher, "neuramance");
    assert.equal(meta.pkg_version, "1.1.0");
    assert.equal(meta.deps, null);
    assert.ok(meta.names.includes("[Content_Types].xml"));
    assert.ok(meta.names.includes("extension.vsixmanifest"));
    assert.ok(meta.names.includes("extension/package.json"));
    assert.ok(meta.names.includes("extension/src/extension.js"));
    assert.ok(meta.names.includes("extension/src/entitlement.js"));
    assert.ok(meta.names.includes("extension/src/pro_regression.js"));
    assert.ok(meta.names.includes("extension/src/wasm_kernel.js"));
    assert.ok(meta.names.includes("extension/wasm/entitlement_kernel.wasm"));
    assert.ok(meta.names.includes("extension/wasm/local_api_policy_kernel.wasm"));
  });
});

describe("Air-Gapped 0-Import Wasm64 SSRF & Response Contract Kernel", () => {
  test("verifies 0 imports, idris2ts section, <= 32 KiB size, and 0 memory growth over 10,000 calls", () => {
    const kernel = new LocalApiPolicyWasmKernel(DEFAULT_WASM_PATH);
    assert.equal(kernel.importCount, 0);
    assert.ok(kernel.idrcSectionBytes > 0);
    assert.ok(kernel.sizeBytes <= 32768, `Expected <= 32768 B, got ${kernel.sizeBytes}`);

    const pagesBefore = kernel.memoryPages();
    for (let i = 0; i < 10000; i += 1) {
      const p = kernel.auditPreflight({
        schemeCode: 0,
        hostClass: 0,
        allowPrivate: true,
        secretInUrl: false,
        plainSecret: false,
        bodyBytes: 128,
        maxBodyBytes: 1048576
      });
      assert.equal(p.decision, "ALLOW");
      assert.equal(p.proof_erased, true);
      assert.equal(p.totality, "total");
    }
    const pagesAfter = kernel.memoryPages();
    assert.equal(pagesAfter, pagesBefore, `Memory grew from ${pagesBefore} to ${pagesAfter} pages`);
  });

  test("blocks cloud metadata SSRF, plaintext HTTP credentials, and optional private networks", async () => {
    assert.equal(classifyHost("169.254.169.254"), 3);
    assert.equal(classifyHost("metadata.google.internal"), 3);
    assert.equal(classifyHost("127.0.0.1"), 1);
    assert.equal(classifyHost("10.0.0.42"), 2);
    assert.equal(classifyHost("api.example.com"), 0);

    const metaRes = evaluatePreflightRequest({ url: "http://169.254.169.254/latest/meta-data/" });
    assert.equal(metaRes.decision, "BLOCK");
    assert.equal(metaRes.code, "SSRF_METADATA_BLOCKED");

    const plainCred = evaluatePreflightRequest({
      url: "http://api.example.com/v1/items",
      headers: { Authorization: "Bearer demo_token_value" }
    });
    assert.equal(plainCred.decision, "BLOCK");
    assert.equal(plainCred.code, "SECRET_OVER_PLAINTEXT_HTTP");

    const privBlocked = evaluatePreflightRequest(
      { url: "http://127.0.0.1:8080/health" },
      { allowPrivateNetwork: false }
    );
    assert.equal(privBlocked.decision, "BLOCK");
    assert.equal(privBlocked.code, "PRIVATE_NETWORK_BLOCKED");

    const urlSecret = evaluatePreflightRequest({ url: "https://api.example.com/v1?api_key=demo123" });
    assert.equal(urlSecret.decision, "WARN");
    assert.equal(urlSecret.code, "SECRET_IN_QUERY_URL");

    const cleanPublic = evaluatePreflightRequest({ url: "https://api.example.com/v1/health" });
    assert.equal(cleanPublic.decision, "ALLOW");
    assert.equal(cleanPublic.code, "PREFLIGHT_OK");

    await assert.rejects(
      () => executeHttpRequest({ method: "GET", url: "http://169.254.169.254/latest/meta-data/" }),
      (err) => err.code === "SSRF_METADATA_BLOCKED"
    );

    const v6MappedMeta = evaluatePreflightRequest({ url: "http://[::ffff:169.254.169.254]/latest/meta-data/" });
    assert.equal(v6MappedMeta.decision, "BLOCK");
    assert.equal(v6MappedMeta.code, "SSRF_METADATA_BLOCKED");

    const v6AwsImds = evaluatePreflightRequest({ url: "http://[fd00:ec2::254]/latest/meta-data/" });
    assert.equal(v6AwsImds.decision, "BLOCK");
    assert.equal(v6AwsImds.code, "SSRF_METADATA_BLOCKED");

    const v6MappedLoopback = evaluatePreflightRequest(
      { url: "http://[::ffff:127.0.0.1]/admin" },
      { allowPrivateNetwork: false }
    );
    assert.equal(v6MappedLoopback.decision, "BLOCK");
    assert.equal(v6MappedLoopback.code, "PRIVATE_NETWORK_BLOCKED");

    const v6MappedRfc1918 = evaluatePreflightRequest(
      { url: "http://[::ffff:10.0.0.1]/internal" },
      { allowPrivateNetwork: false }
    );
    assert.equal(v6MappedRfc1918.decision, "BLOCK");
    assert.equal(v6MappedRfc1918.code, "PRIVATE_NETWORK_BLOCKED");

    const v6Ula = evaluatePreflightRequest(
      { url: "http://[fc00::1]/internal" },
      { allowPrivateNetwork: false }
    );
    assert.equal(v6Ula.decision, "BLOCK");
    assert.equal(v6Ula.code, "PRIVATE_NETWORK_BLOCKED");

    const v6LinkLocal = evaluatePreflightRequest({ url: "http://[fe80::1]/meta" });
    assert.equal(v6LinkLocal.decision, "BLOCK");
    assert.equal(v6LinkLocal.code, "SSRF_METADATA_BLOCKED");

    await withLoopbackServer(
      (req, res) => {
        if (req.url === "/redir-meta") {
          res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
          res.end();
          return;
        }
        if (req.url === "/redir-v6-meta") {
          res.writeHead(302, { Location: "http://[::ffff:169.254.169.254]/latest/meta-data/" });
          res.end();
          return;
        }
        if (req.url === "/redir-ok") {
          res.writeHead(302, { Location: "/final" });
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, authHeaderPresent: Boolean(req.headers.authorization) }));
      },
      async (baseUrl) => {
        await assert.rejects(
          () => executeHttpRequest({ method: "GET", url: `${baseUrl}/redir-meta` }),
          (err) => err.code === "SSRF_METADATA_BLOCKED"
        );
        await assert.rejects(
          () => executeHttpRequest({ method: "GET", url: `${baseUrl}/redir-v6-meta` }),
          (err) => err.code === "SSRF_METADATA_BLOCKED"
        );
        const okRedir = await executeHttpRequest({ method: "GET", url: `${baseUrl}/redir-ok` });
        assert.equal(okRedir.status, 200);
        assert.equal(okRedir.redirectsFollowed, 1);
        assert.equal(okRedir.json.ok, true);

        await withLoopbackServer(
          (req2, res2) => {
            res2.writeHead(200, { "Content-Type": "application/json" });
            res2.end(JSON.stringify({ authHeaderPresent: Boolean(req2.headers.authorization) }));
          },
          async (otherOrigin) => {
            await withLoopbackServer(
              (req3, res3) => {
                res3.writeHead(302, { Location: `${otherOrigin}/dest` });
                res3.end();
              },
              async (startOrigin) => {
                const cross = await executeHttpRequest({
                  method: "GET",
                  url: `${startOrigin}/start`,
                  headers: { Authorization: "Bearer hop_secret_token" }
                });
                assert.equal(cross.status, 200);
                assert.equal(cross.json.authHeaderPresent, false);
              }
            );
          }
        );
      }
    );
  });

  test("verifies HTTP response status, latency, JSON schema keys, and truncation contracts", () => {
    const ok = evaluateResponseContract(
      {
        status: 200,
        durationMs: 42,
        contentType: "application/json",
        json: { ok: true, id: 7 },
        truncated: false,
        totalBytes: 256
      },
      { contract: { requiredKeys: ["ok", "id"], maxLatencyMs: 500 } }
    );
    assert.equal(ok.verdict, "PASS");
    assert.equal(ok.code, "CONTRACT_VERIFIED");

    const badStatus = evaluateResponseContract({
      status: 502,
      durationMs: 42,
      contentType: "application/json",
      json: { ok: false },
      truncated: false,
      totalBytes: 64
    });
    assert.equal(badStatus.verdict, "FAIL");
    assert.equal(badStatus.code, "HTTP_STATUS_OUT_OF_RANGE");

    const missingKey = evaluateResponseContract(
      {
        status: 200,
        durationMs: 12,
        contentType: "application/json",
        json: { ok: true },
        truncated: false,
        totalBytes: 64
      },
      { contract: { requiredKeys: ["ok", "receipt_sha256"] } }
    );
    assert.equal(missingKey.verdict, "FAIL");
    assert.equal(missingKey.code, "MISSING_REQUIRED_SCHEMA_KEYS");

    const truncFail = evaluateResponseContract({
      status: 200,
      durationMs: 12,
      contentType: "text/plain",
      json: null,
      truncated: true,
      totalBytes: 1024
    });
    assert.equal(truncFail.verdict, "FAIL");
    assert.equal(truncFail.code, "RESPONSE_TRUNCATED_OR_OVERSIZED");
  });
});

describe("Offline Wasm64 Entitlement & Pro Batch Contract Regression Runner", () => {
  test("verifies entitlement_kernel.wasm (0 imports) and detects snapshot drift in Pro batch regression", async () => {
    const ek = new EntitlementWasmKernel();
    assert.equal(ek.sha256, "b6c9bbe592b72717f6af3b2689e7c597d223d57954fa75891f6e8b8dee4050e9");
    assert.equal(ek.importCount, 0);
    assert.ok(ek.idrcSectionBytes > 0);

    const live = evaluateProAccess("nv_live_0123456789abcdef", { serviceCode: 1 });
    assert.equal(live.active, true);
    assert.equal(live.tier, "pro");

    const tok = createOfflineLicenseToken({ svc: 0, tier: 3, exp: 2500000000, rev: 0, sub: "team-test" });
    const tokRes = evaluateProAccess(tok, { serviceCode: 1 });
    assert.equal(tokRes.active, true);
    assert.equal(tokRes.tier, "team");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "local-api-pro-"));
    let dropField = false;
    try {
      await withLoopbackServer(
        (req, res) => {
          res.writeHead(200, { "Content-Type": "application/json" });
          const payload = dropField ? { ok: true } : { ok: true, version: "1.1.0" };
          res.end(JSON.stringify(payload));
        },
        async (baseUrl) => {
          fs.writeFileSync(path.join(tmpDir, "suite.http"), `### Health\nGET ${baseUrl}/health?api_key=secret123\n`, "utf8");

          const freeMock = createMockVscode({ workspaceDir: tmpDir });
          activateWithApi({ subscriptions: [] }, freeMock);
          const gated = await freeMock.registered.get(COMMAND_IDS.runBatchRegression)(tmpDir);
          assert.equal(gated.gated, true);

          const proMock = createMockVscode({
            workspaceDir: tmpDir,
            config: { licenseKey: "nv_live_0123456789abcdef" }
          });
          activateWithApi({ subscriptions: [] }, proMock);
          const first = await proMock.registered.get(COMMAND_IDS.runBatchRegression)(tmpDir);
          assert.equal(first.report.passed, true);
          assert.equal(first.report.requests_executed, 1);
          assert.equal(first.report.entries[0].url.includes("secret123"), false);
          assert.ok(fs.existsSync(first.reportPath));
          assert.ok(fs.existsSync(first.snapshotPath));
          assert.ok(fs.existsSync(first.wfPath));
          assert.match(buildRegressionCiWorkflow("local"), /api-contract-regression/);

          dropField = true;
          const second = await runCollectionRegression(tmpDir, { entitlement: live });
          assert.equal(second.report.passed, false);
          assert.equal(second.report.regressions_count, 1);
          assert.equal(second.report.regressions[0].kind, "SCHEMA_KEYS_REMOVED");

          const drift = diffContractSnapshots(first.snapshot, [
            { ...first.snapshot.entries[0], status: 500, contractDecision: "FAIL", contractCode: "HTTP_STATUS_OUT_OF_RANGE" }
          ]);
          assert.ok(drift.some((r) => r.kind === "STATUS_DRIFT"));
        }
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
