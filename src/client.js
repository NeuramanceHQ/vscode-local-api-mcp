"use strict";

const crypto = require("node:crypto");

const USER_AGENT = "NeuramanceLocalApiMcpVSCode/1.0.0 (+https://verify.neuramance.com)";
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|api-key)$/i;

function canonicalReceipt(obj) {
  function sortValue(v) {
    if (Array.isArray(v)) {
      return v.map(sortValue);
    }
    if (v && typeof v === "object") {
      const out = {};
      for (const k of Object.keys(v).sort()) {
        if (k !== "receipt_sha256") {
          out[k] = sortValue(v[k]);
        }
      }
      return out;
    }
    return v;
  }
  return crypto.createHash("sha256").update(JSON.stringify(sortValue(obj))).digest("hex");
}

function redactHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = SENSITIVE_HEADER_RE.test(k) ? "[REDACTED]" : String(v);
  }
  return out;
}

function sanitizeUrlForReceipt(rawUrl) {
  const parsed = new URL(rawUrl);
  for (const key of Array.from(parsed.searchParams.keys())) {
    if (/^(key|api_key|apikey|token|access_token|secret|auth)$/i.test(key)) {
      parsed.searchParams.set(key, "[REDACTED]");
    }
  }
  return parsed.toString();
}

function assertHttpOrHttps(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  return parsed.toString();
}

async function readBoundedResponse(resp, maxBytes) {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    const buf = Buffer.from(await resp.arrayBuffer());
    const truncated = buf.length > maxBytes;
    const sliced = truncated ? buf.subarray(0, maxBytes) : buf;
    return { buffer: sliced, totalBytes: buf.length, truncated };
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const step = await reader.read();
      if (step.done) {
        break;
      }
      const chunk = Buffer.from(step.value);
      if (total + chunk.length > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(chunk.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    reader.releaseLock();
  }
  return { buffer: Buffer.concat(chunks), totalBytes: total, truncated };
}

function parseSseJsonEvents(text) {
  const events = [];
  for (const block of String(text || "").split(/\r?\n\r?\n/)) {
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trim());
      }
    }
    if (dataLines.length === 0) {
      continue;
    }
    const payload = dataLines.join("\n");
    if (!payload || payload === "[DONE]") {
      continue;
    }
    try {
      events.push(JSON.parse(payload));
    } catch {
      events.push({ raw: payload });
    }
  }
  return events;
}

async function executeHttpRequest(req, opts = {}) {
  const safeUrl = assertHttpOrHttps(req.url);
  const timeoutMs = Number.isInteger(opts.timeoutMs) && opts.timeoutMs >= 1000 ? opts.timeoutMs : 15000;
  const maxResponseBytes = Number.isInteger(opts.maxResponseBytes) && opts.maxResponseBytes >= 1024 ? opts.maxResponseBytes : 5242880;
  const method = String(req.method || "GET").toUpperCase();
  const headers = { "User-Agent": USER_AGENT, ...(req.headers || {}) };
  const hasBody = method !== "GET" && method !== "HEAD" && req.body !== undefined && req.body !== "";

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const started = Date.now();
  try {
    const resp = await fetch(safeUrl, {
      method,
      headers,
      body: hasBody ? req.body : undefined,
      signal: ctrl.signal
    });
    const { buffer, totalBytes, truncated } = await readBoundedResponse(resp, maxResponseBytes);
    const durationMs = Date.now() - started;
    const responseHeaders = {};
    resp.headers.forEach((val, key) => {
      responseHeaders[key] = val;
    });
    const contentType = responseHeaders["content-type"] || "";
    const text = buffer.toString("utf8");
    const bodySha256 = crypto.createHash("sha256").update(buffer).digest("hex");
    let json = null;
    let sseEvents = null;
    if (contentType.includes("text/event-stream")) {
      sseEvents = parseSseJsonEvents(text);
      if (sseEvents.length > 0) {
        json = sseEvents[sseEvents.length - 1];
      }
    } else if (contentType.includes("json") || text.trim().startsWith("{") || text.trim().startsWith("[")) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    const sanitizedUrl = sanitizeUrlForReceipt(safeUrl);
    const receiptPayload = {
      method,
      url: sanitizedUrl,
      status: resp.status,
      statusText: resp.statusText || "",
      contentType: contentType.split(";")[0].trim().toLowerCase(),
      responseBodySha256: bodySha256,
      truncated
    };
    const receiptSha256 = canonicalReceipt(receiptPayload);
    return {
      ok: resp.ok,
      method,
      url: sanitizedUrl,
      status: resp.status,
      statusText: resp.statusText || "",
      durationMs,
      totalBytes,
      truncated,
      requestHeadersRedacted: redactHeaders(headers),
      responseHeaders: redactHeaders(responseHeaders),
      rawSessionId: responseHeaders["mcp-session-id"] || "",
      contentType,
      text,
      json,
      sseEvents,
      bodySha256,
      receiptSha256
    };
  } finally {
    clearTimeout(timer);
  }
}

async function inspectMcpServer(serverUrl, extraHeaders = {}, opts = {}) {
  const baseHeaders = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    ...extraHeaders
  };
  const initRes = await executeHttpRequest(
    {
      method: "POST",
      url: serverUrl,
      headers: baseHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "neuramance-local-api-mcp", version: "1.0.0" }
        }
      })
    },
    opts
  );
  if (!initRes.ok) {
    throw new Error(`MCP initialize failed with HTTP ${initRes.status}`);
  }
  const sessionId = initRes.rawSessionId;
  const listHeaders = sessionId ? { ...baseHeaders, "mcp-session-id": sessionId } : baseHeaders;
  const listRes = await executeHttpRequest(
    {
      method: "POST",
      url: serverUrl,
      headers: listHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/list",
        params: {}
      })
    },
    opts
  );
  if (!listRes.ok) {
    throw new Error(`MCP tools/list failed with HTTP ${listRes.status}`);
  }
  const serverInfo = initRes.json?.result?.serverInfo || {};
  const protocolVersion = initRes.json?.result?.protocolVersion || "";
  const tools = Array.isArray(listRes.json?.result?.tools) ? listRes.json.result.tools : [];
  const summary = {
    url: listRes.url,
    protocolVersion,
    serverInfo,
    sessionIdPresent: Boolean(sessionId),
    toolCount: tools.length,
    tools: tools.map((t) => ({
      name: String(t.name || ""),
      description: String(t.description || "").slice(0, 180)
    })),
    initDurationMs: initRes.durationMs,
    listDurationMs: listRes.durationMs,
    initReceiptSha256: initRes.receiptSha256,
    listReceiptSha256: listRes.receiptSha256
  };
  summary.receipt_sha256 = canonicalReceipt({
    url: summary.url,
    protocolVersion: summary.protocolVersion,
    serverInfo: summary.serverInfo,
    toolNames: summary.tools.map((t) => t.name)
  });
  return summary;
}

module.exports = {
  USER_AGENT,
  canonicalReceipt,
  redactHeaders,
  sanitizeUrlForReceipt,
  parseSseJsonEvents,
  executeHttpRequest,
  inspectMcpServer
};
