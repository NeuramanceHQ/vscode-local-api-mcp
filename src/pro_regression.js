"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { loadLocalEnvVars, parseHttpDocument, resolveRequest } = require("./http_parser");
const { executeHttpRequest } = require("./client");
const { getSharedKernel } = require("./wasm_kernel");

const IGNORED_DIRS = new Set([".git", "node_modules", "dist", "target", ".venv"]);

function discoverHttpFiles(rootDir, maxFiles = 100) {
  const files = [];
  function walk(dir) {
    if (files.length >= maxFiles) {
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= maxFiles) {
        return;
      }
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(path.join(dir, entry.name));
        }
        continue;
      }
      if (entry.isFile() && /\.(http|rest)$/i.test(entry.name)) {
        files.push(path.join(dir, entry.name));
      }
    }
  }
  walk(rootDir);
  return files;
}

function buildContractEntry(relFile, idx, resolved, res) {
  const topLevelKeys =
    res.json && typeof res.json === "object" && !Array.isArray(res.json)
      ? Object.keys(res.json).sort()
      : [];
  return {
    id: `${relFile}#${idx}:${resolved.method} ${res.url}`,
    file: relFile,
    index: idx,
    method: resolved.method,
    url: res.url,
    status: res.status,
    durationMs: res.durationMs,
    isJson: res.json !== null && res.json !== undefined,
    topLevelKeys,
    bodySha256: res.bodySha256,
    receiptSha256: res.receiptSha256,
    contractDecision: res.contractAudit ? res.contractAudit.verdict : "PASS",
    contractCode: res.contractAudit ? res.contractAudit.code : "OK"
  };
}

function diffContractSnapshots(baselineSnapshot, currentEntries) {
  const baseMap = new Map();
  const baseEntries = Array.isArray(baselineSnapshot && baselineSnapshot.entries) ? baselineSnapshot.entries : [];
  for (const e of baseEntries) {
    baseMap.set(e.id, e);
  }
  const regressions = [];
  for (const cur of currentEntries) {
    if (cur.contractDecision !== "PASS") {
      regressions.push({
        id: cur.id,
        kind: "CONTRACT_FAILED",
        message: `${cur.id} failed formal Wasm64 contract (${cur.contractCode}, status ${cur.status})`
      });
    }
    const prev = baseMap.get(cur.id);
    if (!prev) {
      continue;
    }
    if (prev.status !== cur.status) {
      regressions.push({
        id: cur.id,
        kind: "STATUS_DRIFT",
        message: `${cur.id} status changed from ${prev.status} to ${cur.status}`
      });
    }
    const curKeySet = new Set(cur.topLevelKeys || []);
    const missingKeys = (prev.topLevelKeys || []).filter((k) => !curKeySet.has(k));
    if (missingKeys.length > 0) {
      regressions.push({
        id: cur.id,
        kind: "SCHEMA_KEYS_REMOVED",
        message: `${cur.id} removed JSON response keys: ${missingKeys.join(", ")}`
      });
    }
  }
  return regressions;
}

async function runCollectionRegression(rootDir, opts = {}) {
  const execHttp = opts.executeHttpRequest || executeHttpRequest;
  const httpFiles = Array.isArray(opts.files) && opts.files.length > 0 ? opts.files : discoverHttpFiles(rootDir);
  const envName = opts.environment || "local";
  const baseEnv = loadLocalEnvVars(rootDir, envName);
  const entries = [];
  const errors = [];

  for (const filePath of httpFiles) {
    const relFile = path.relative(rootDir, filePath).replaceAll("\\", "/");
    const parsed = parseHttpDocument(fs.readFileSync(filePath, "utf8"));
    const mergedEnv = { ...baseEnv, ...parsed.fileVars };
    for (let i = 0; i < parsed.requests.length; i += 1) {
      const resolved = resolveRequest(parsed.requests[i], mergedEnv);
      try {
        const res = await execHttp(resolved, {
          timeoutMs: opts.timeoutMs || 15000,
          maxResponseBytes: opts.maxResponseBytes || 5242880,
          allowPrivateNetwork: opts.allowPrivateNetwork !== false
        });
        entries.push(buildContractEntry(relFile, i, resolved, res));
      } catch (err) {
        errors.push({
          id: `${relFile}#${i}:${resolved.method} ${resolved.url}`,
          file: relFile,
          error: String(err && err.message ? err.message : err)
        });
      }
    }
  }

  const snapshotPath = path.join(rootDir, ".neuramance-contract-snapshot.json");
  let baseline = null;
  if (fs.existsSync(snapshotPath)) {
    try {
      baseline = JSON.parse(fs.readFileSync(snapshotPath, "utf8"));
    } catch {
      baseline = null;
    }
  }
  const regressions = diffContractSnapshots(baseline, entries);
  const kernelMeta = getSharedKernel().metadata();
  const timestampUtc = opts.timestampUtc || new Date().toISOString();
  const report = {
    schema_version: "1.1.0",
    as_of_utc: timestampUtc,
    files_executed: httpFiles.length,
    requests_executed: entries.length,
    errors_count: errors.length,
    regressions_count: regressions.length,
    passed: errors.length === 0 && regressions.length === 0,
    policy_kernel_sha256: kernelMeta.sha256,
    entitlement_kernel_sha256: opts.entitlement ? opts.entitlement.kernelMeta.sha256 : "",
    entitlement_tier: opts.entitlement ? opts.entitlement.tier : "pro",
    entries,
    errors,
    regressions
  };
  report.receipt_sha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify(report))
    .digest("hex");

  const snapshot = {
    schema_version: "1.1.0",
    updated_at_utc: timestampUtc,
    policy_kernel_sha256: kernelMeta.sha256,
    entries
  };

  return { report, snapshot, snapshotPath };
}

function buildRegressionCiWorkflow(envName = "local") {
  return [
    "name: Neuramance Local API & MCP Contract Regression",
    "on:",
    "  push:",
    "    branches: [main]",
    "  pull_request:",
    "jobs:",
    "  api-contract-regression:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - uses: actions/setup-node@v4",
    "        with:",
    '          node-version: "24"',
    "      - name: Verify Saved Contract Snapshot Exists",
    `        env:\n          NEURAMANCE_API_ENV: "${envName}"`,
    "        run: |",
    '          test -f .neuramance-contract-snapshot.json',
    '          test -f api-regression-report.json',
    '          node -e "const r=require(\'./api-regression-report.json\'); if(!r.passed){process.exit(1)}"',
    ""
  ].join("\n");
}

module.exports = {
  discoverHttpFiles,
  diffContractSnapshots,
  runCollectionRegression,
  buildRegressionCiWorkflow
};
