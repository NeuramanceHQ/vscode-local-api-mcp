"use strict";

const DEFAULT_UPGRADE_URL = "https://buy.stripe.com/fZueVcgVJ0R78ms6SIeUU0h";
const PRICING_URL = "https://verify.neuramance.com/#pricing";

const STARTER_HTTP_TEMPLATE = [
  "@verifyBase = https://verify.neuramance.com",
  "",
  "### Health Check (Local-First REST)",
  "GET {{verifyBase}}/health",
  "Accept: application/json",
  "",
  "### MCP Initialize (Streamable-HTTP JSON-RPC 2.0)",
  "POST {{verifyBase}}/mcp",
  "Content-Type: application/json",
  "Accept: application/json, text/event-stream",
  "",
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"neuramance-local-api-mcp","version":"1.0.0"}}}',
  "",
  "### MCP Tools List",
  "POST {{verifyBase}}/mcp",
  "Content-Type: application/json",
  "Accept: application/json, text/event-stream",
  "",
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}',
  ""
].join("\n");

function formatHttpResponse(res, upgradeUrl = DEFAULT_UPGRADE_URL) {
  const lines = [
    `[Neuramance Local API] ${res.method} ${res.url}`,
    `Status: ${res.status} ${res.statusText} | Latency: ${res.durationMs} ms | Size: ${res.totalBytes} B${res.truncated ? " (TRUNCATED)" : ""}`,
    ...(res.policyAudit && res.contractAudit
      ? [
          `Wasm64 Guard: Policy=${res.policyAudit.decision} (${res.policyAudit.code}) | Contract=${res.contractAudit.verdict} (${res.contractAudit.code}) | 0-import SHA=${String(res.wasmKernel?.sha256 || "").slice(0, 12)}`
        ]
      : []),
    `Body SHA-256: ${res.bodySha256}`,
    `Receipt SHA-256: ${res.receiptSha256}`,
    "Response Headers:"
  ];
  for (const [k, v] of Object.entries(res.responseHeaders || {})) {
    lines.push(`  ${k}: ${v}`);
  }
  lines.push("Body:");
  if (res.json !== null && res.json !== undefined) {
    lines.push(JSON.stringify(res.json, null, 2));
  } else {
    lines.push(res.text.slice(0, 8000));
  }
  lines.push(`Compliance MCP & Signed Receipts: Instant Pass ($19): ${upgradeUrl} | Pro ($49/mo): ${PRICING_URL}`);
  return lines.join("\n");
}

function formatMcpInspection(summary, upgradeUrl = DEFAULT_UPGRADE_URL) {
  const name = summary.serverInfo?.name || "unknown";
  const ver = summary.serverInfo?.version || "";
  const lines = [
    `[Neuramance MCP Inspector] ${summary.url}`,
    `Server: ${name}${ver ? ` v${ver}` : ""} | Protocol: ${summary.protocolVersion || "unknown"} | Tools: ${summary.toolCount}`,
    `Latency: init=${summary.initDurationMs} ms, tools/list=${summary.listDurationMs} ms | SessionHeader: ${summary.sessionIdPresent}`,
    ...(summary.policyAudit && summary.contractAudit
      ? [
          `Wasm64 Guard: Policy=${summary.policyAudit.decision} (${summary.policyAudit.code}) | Contract=${summary.contractAudit.verdict} (${summary.contractAudit.code}) | 0-import SHA=${String(summary.wasmKernel?.sha256 || "").slice(0, 12)}`
        ]
      : []),
    `Catalog Receipt SHA-256: ${summary.receipt_sha256}`,
    "Discovered Tools:"
  ];
  for (const tool of summary.tools.slice(0, 50)) {
    lines.push(`  - ${tool.name}: ${tool.description}`);
  }
  lines.push(`Compliance MCP & Signed Receipts: Instant Pass ($19): ${upgradeUrl} | Pro ($49/mo): ${PRICING_URL}`);
  return lines.join("\n");
}

module.exports = {
  DEFAULT_UPGRADE_URL,
  PRICING_URL,
  STARTER_HTTP_TEMPLATE,
  formatHttpResponse,
  formatMcpInspection
};
