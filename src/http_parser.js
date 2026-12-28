"use strict";

const fs = require("node:fs");
const path = require("node:path");

const METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP\/[0-9.]+)?$/i;
const VAR_RE = /^@([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/;
const HEADER_RE = /^([A-Za-z0-9-]+)\s*:\s*(.*)$/;

function parseDotEnv(text) {
  const vars = {};
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const eq = line.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (key) {
      vars[key] = val;
    }
  }
  return vars;
}

function readJsonEnvFile(filePath, envName) {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!raw || typeof raw !== "object") {
      return {};
    }
    const shared = raw.$shared && typeof raw.$shared === "object" ? raw.$shared : {};
    const selected = raw[envName] && typeof raw[envName] === "object" ? raw[envName] : {};
    const merged = {};
    for (const [k, v] of Object.entries({ ...shared, ...selected })) {
      if (v !== null && v !== undefined && typeof v !== "object") {
        merged[k] = String(v);
      }
    }
    return merged;
  } catch {
    return {};
  }
}

function loadLocalEnvVars(workspaceRoot, envName = "local") {
  if (!workspaceRoot) {
    return {};
  }
  const vars = {};
  const dotEnvPath = path.join(workspaceRoot, ".env");
  if (fs.existsSync(dotEnvPath)) {
    try {
      Object.assign(vars, parseDotEnv(fs.readFileSync(dotEnvPath, "utf8")));
    } catch {
      Object.assign(vars, {});
    }
  }
  Object.assign(vars, readJsonEnvFile(path.join(workspaceRoot, "http-client.env.json"), envName));
  Object.assign(vars, readJsonEnvFile(path.join(workspaceRoot, "http-client.private.env.json"), envName));
  return vars;
}

function interpolateVariables(input, vars) {
  return String(input || "").replace(/\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}/g, (full, key) => {
    if (Object.prototype.hasOwnProperty.call(vars, key)) {
      return String(vars[key]);
    }
    return full;
  });
}

function isMcpRequest(url, body) {
  const lowerUrl = String(url || "").toLowerCase();
  if (lowerUrl.endsWith("/mcp") || lowerUrl.includes("/mcp?")) {
    return true;
  }
  const trimmed = String(body || "").trim();
  if (!trimmed.startsWith("{")) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && parsed.jsonrpc === "2.0" && typeof parsed.method === "string";
  } catch {
    return false;
  }
}

function parseBlock(lines, contentStartLine, blockStartLine, endLine, nameHint) {
  let reqLineIdx = -1;
  let method = "";
  let url = "";
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//") || VAR_RE.test(trimmed)) {
      continue;
    }
    const match = METHOD_RE.exec(trimmed);
    if (match) {
      reqLineIdx = i;
      method = match[1].toUpperCase();
      url = match[2];
      break;
    }
    return null;
  }
  if (reqLineIdx < 0) {
    return null;
  }
  const headers = {};
  let bodyStart = lines.length;
  for (let i = reqLineIdx + 1; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (trimmed === "") {
      bodyStart = i + 1;
      break;
    }
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      continue;
    }
    const hm = HEADER_RE.exec(trimmed);
    if (hm) {
      headers[hm[1]] = hm[2].trim();
    } else {
      bodyStart = i;
      break;
    }
  }
  const bodyLines = lines.slice(bodyStart);
  while (bodyLines.length > 0 && bodyLines[bodyLines.length - 1].trim() === "") {
    bodyLines.pop();
  }
  const body = bodyLines.join("\n");
  const requestLine = contentStartLine + reqLineIdx;
  return {
    name: nameHint || `${method} ${url}`,
    method,
    url,
    headers,
    body,
    startLine: blockStartLine,
    requestLine,
    endLine,
    isMcp: isMcpRequest(url, body)
  };
}

function parseHttpDocument(text) {
  const allLines = String(text || "").split(/\r?\n/);
  const fileVars = {};
  const blocks = [];
  let blockStart = 0;
  let contentStart = 0;
  let currentName = "";
  let currentLines = [];

  function flushBlock(endLine) {
    const parsed = parseBlock(currentLines, contentStart, blockStart, endLine, currentName);
    if (parsed) {
      blocks.push(parsed);
    }
  }

  for (let i = 0; i < allLines.length; i += 1) {
    const line = allLines[i];
    const trimmed = line.trim();
    const vm = VAR_RE.exec(trimmed);
    if (vm && currentLines.every((l) => !METHOD_RE.test(l.trim()))) {
      fileVars[vm[1]] = vm[2].trim();
    }
    if (trimmed.startsWith("###")) {
      if (currentLines.length > 0) {
        flushBlock(i - 1);
      }
      blockStart = i;
      contentStart = i + 1;
      currentName = trimmed.slice(3).trim();
      currentLines = [];
      continue;
    }
    currentLines.push(line);
  }
  if (currentLines.length > 0) {
    flushBlock(allLines.length - 1);
  }

  return { fileVars, requests: blocks };
}

function resolveRequest(block, vars) {
  const url = interpolateVariables(block.url, vars);
  const headers = {};
  for (const [k, v] of Object.entries(block.headers)) {
    headers[k] = interpolateVariables(v, vars);
  }
  const body = interpolateVariables(block.body, vars);
  return {
    ...block,
    url,
    headers,
    body,
    isMcp: isMcpRequest(url, body)
  };
}

function findRequestAtLine(requests, lineNumber) {
  for (const req of requests) {
    if (lineNumber >= req.startLine && lineNumber <= req.endLine) {
      return req;
    }
  }
  return requests[0] || null;
}

function formatBlockAsHttp(entry) {
  const lines = [`### ${entry.name || `${entry.method} ${entry.url}`}`, `${entry.method} ${entry.url}`];
  for (const [k, v] of Object.entries(entry.headers || {})) {
    if (k && v !== undefined && v !== null) {
      lines.push(`${k}: ${v}`);
    }
  }
  if (entry.body && String(entry.body).trim()) {
    lines.push("");
    lines.push(String(entry.body));
  }
  return lines.join("\n");
}

function collectPostmanItems(items, prefix, out) {
  for (const item of items) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const label = prefix ? `${prefix} / ${item.name || "Request"}` : item.name || "Request";
    if (Array.isArray(item.item)) {
      collectPostmanItems(item.item, label, out);
      continue;
    }
    const req = item.request;
    if (!req || typeof req !== "object") {
      continue;
    }
    const method = String(req.method || "GET").toUpperCase();
    const url = typeof req.url === "string" ? req.url : req.url?.raw || "";
    if (!url) {
      continue;
    }
    const headers = {};
    if (Array.isArray(req.header)) {
      for (const h of req.header) {
        if (h && !h.disabled && h.key) {
          headers[String(h.key)] = String(h.value ?? "");
        }
      }
    }
    const body = typeof req.body?.raw === "string" ? req.body.raw : "";
    out.push({ name: label, method, url, headers, body });
  }
}

function convertCollectionToHttp(jsonText) {
  const raw = JSON.parse(String(jsonText || ""));
  const entries = [];
  if (Array.isArray(raw.requests)) {
    for (const r of raw.requests) {
      if (!r || !r.url) {
        continue;
      }
      const headers = {};
      if (Array.isArray(r.headers)) {
        for (const h of r.headers) {
          if (h && !h.isDisabled && h.name) {
            headers[String(h.name)] = String(h.value ?? "");
          }
        }
      }
      const body = typeof r.body?.raw === "string" ? r.body.raw : "";
      entries.push({
        name: r.name || `${r.method || "GET"} ${r.url}`,
        method: String(r.method || "GET").toUpperCase(),
        url: String(r.url),
        headers,
        body
      });
    }
  } else if (Array.isArray(raw.item)) {
    collectPostmanItems(raw.item, "", entries);
  } else {
    throw new Error("Unsupported JSON format: expected Thunder Client (requests[]) or Postman v2.1 (item[]).");
  }
  if (entries.length === 0) {
    throw new Error("No HTTP requests found in collection JSON.");
  }
  return {
    format: Array.isArray(raw.requests) ? "thunder-client" : "postman-v2.1",
    count: entries.length,
    httpText: entries.map(formatBlockAsHttp).join("\n\n") + "\n"
  };
}

module.exports = {
  parseDotEnv,
  loadLocalEnvVars,
  interpolateVariables,
  parseHttpDocument,
  resolveRequest,
  findRequestAtLine,
  convertCollectionToHttp
};
