"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");

const DEFAULT_WASM_PATH = path.resolve(__dirname, "..", "wasm", "local_api_policy_kernel.wasm");
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|api-key)$/i;
const SENSITIVE_QUERY_RE = /^(key|api_key|apikey|token|access_token|secret|auth|password|passwd|jwt)$/i;
const METADATA_HOSTS = new Set(["metadata.google.internal", "metadata.goog", "instance-data", "metadata.azure.internal"]);

const SCHEME_CODES = Object.freeze({
  https: 0,
  http: 1,
  invalid: 2
});

const HOST_CLASSES = Object.freeze({
  public: 0,
  loopback: 1,
  rfc1918: 2,
  linkLocalMeta: 3,
  unspecified: 4
});

function classifyIpv4Octets(a, b, c, d) {
  if ([a, b, c, d].some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return HOST_CLASSES.unspecified;
  }
  if (a === 0) {
    return HOST_CLASSES.unspecified;
  }
  if (a === 127) {
    return HOST_CLASSES.loopback;
  }
  if (a === 169 && b === 254) {
    return HOST_CLASSES.linkLocalMeta;
  }
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) {
    return HOST_CLASSES.rfc1918;
  }
  return HOST_CLASSES.public;
}

function classifyIpv4(host) {
  const parts = host.split(".").map((n) => Number(n));
  if (parts.length !== 4) {
    return HOST_CLASSES.unspecified;
  }
  return classifyIpv4Octets(parts[0], parts[1], parts[2], parts[3]);
}

function parseIpv6Groups(rawHost) {
  let host = rawHost.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (!host) {
    return null;
  }
  const lastColon = host.lastIndexOf(":");
  if (lastColon !== -1 && host.slice(lastColon + 1).includes(".")) {
    const v4Part = host.slice(lastColon + 1);
    if (net.isIP(v4Part) !== 4) {
      return null;
    }
    const octs = v4Part.split(".").map((n) => Number(n));
    const hi = ((octs[0] << 8) | octs[1]).toString(16);
    const lo = ((octs[2] << 8) | octs[3]).toString(16);
    host = `${host.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = host.split("::");
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) {
    return null;
  }
  const rawGroups = [...left, ...Array(missing).fill("0"), ...right];
  if (rawGroups.length !== 8) {
    return null;
  }
  const groups = [];
  for (const g of rawGroups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      return null;
    }
    groups.push(parseInt(g, 16));
  }
  return groups;
}

function classifyIpv6(rawHost) {
  const g = parseIpv6Groups(rawHost);
  if (!g) {
    return HOST_CLASSES.unspecified;
  }
  const isAllZero = g.every((v) => v === 0);
  if (isAllZero) {
    return HOST_CLASSES.unspecified;
  }
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
    return HOST_CLASSES.loopback;
  }
  const isV4Mapped = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
  const isV4Translated = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0;
  const isNat64 = g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  const isV4Compat = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  if (isV4Mapped || isV4Translated || isNat64 || isV4Compat) {
    return classifyIpv4Octets((g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff);
  }
  const isAwsImdsV6 =
    g[0] === 0xfd00 && g[1] === 0x0ec2 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 0x0254;
  if (isAwsImdsV6 || (g[0] & 0xffc0) === 0xfe80) {
    return HOST_CLASSES.linkLocalMeta;
  }
  if ((g[0] & 0xfe00) === 0xfc00) {
    return HOST_CLASSES.rfc1918;
  }
  return HOST_CLASSES.public;
}

function classifyHost(rawHostname) {
  const clean = String(rawHostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean) {
    return HOST_CLASSES.unspecified;
  }
  if (METADATA_HOSTS.has(clean)) {
    return HOST_CLASSES.linkLocalMeta;
  }
  if (clean === "localhost" || clean.endsWith(".localhost")) {
    return HOST_CLASSES.loopback;
  }
  const ipVer = net.isIP(clean);
  if (ipVer === 4) {
    return classifyIpv4(clean);
  }
  if (ipVer === 6) {
    return classifyIpv6(clean);
  }
  if (clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".lan")) {
    return HOST_CLASSES.rfc1918;
  }
  return HOST_CLASSES.public;
}

function hasSecretInUrl(parsed) {
  if (parsed.username || parsed.password) {
    return true;
  }
  for (const key of parsed.searchParams.keys()) {
    if (SENSITIVE_QUERY_RE.test(key)) {
      return true;
    }
  }
  return false;
}

function hasSensitiveHeaders(headers) {
  for (const [k, v] of Object.entries(headers || {})) {
    if (SENSITIVE_HEADER_RE.test(k) && String(v || "").trim().length > 0) {
      return true;
    }
  }
  return false;
}

class LocalApiPolicyWasmKernel {
  constructor(wasmPath = DEFAULT_WASM_PATH) {
    const bytes = fs.readFileSync(wasmPath);
    this.wasmPath = wasmPath;
    this.sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
    this.sizeBytes = bytes.length;
    const mod = new WebAssembly.Module(bytes);
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length !== 0) {
      throw new Error(`Expected 0 Wasm imports, got ${imports.length}`);
    }
    this.importCount = imports.length;
    const sections = WebAssembly.Module.customSections(mod, "idris2ts");
    if (sections.length !== 1) {
      throw new Error(`Expected 1 idris2ts section, got ${sections.length}`);
    }
    this.idrcSectionBytes = sections[0].byteLength;
    this.exports = new WebAssembly.Instance(mod).exports;
    this.utf8 = new TextDecoder("utf-8", { fatal: true });
  }

  callU32Method(methodId, vals) {
    const buf = new ArrayBuffer(vals.length * 4);
    const view = new DataView(buf);
    for (let i = 0; i < vals.length; i += 1) {
      view.setUint32(i * 4, (vals[i] || 0) >>> 0, true);
    }
    const payload = new Uint8Array(buf);
    const handle = this.exports.begin(methodId, BigInt(payload.length));
    if (handle < 0) {
      throw new Error(`Wasm begin failed: ${handle}`);
    }
    const inputPtr = this.exports.input(handle);
    new Uint8Array(this.exports.memory.buffer, Number(inputPtr), payload.length).set(payload);
    const rc = this.exports.run(handle);
    if (rc !== 0) {
      this.exports.end(handle);
      throw new Error(`Wasm run failed: ${rc}`);
    }
    const outputPtr = this.exports.output(handle);
    const outputLen = this.exports.length(handle);
    const raw = new Uint8Array(this.exports.memory.buffer, Number(outputPtr), Number(outputLen)).slice();
    this.exports.end(handle);
    const strLen = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, true);
    return JSON.parse(this.utf8.decode(raw.subarray(4, 4 + strLen)));
  }

  auditPreflight(params) {
    return this.callU32Method(0, [
      params.schemeCode,
      params.hostClass,
      params.allowPrivate ? 1 : 0,
      params.secretInUrl ? 1 : 0,
      params.plainSecret ? 1 : 0,
      params.bodyBytes,
      params.maxBodyBytes
    ]);
  }

  verifyContract(params) {
    return this.callU32Method(1, [
      params.status,
      params.minStatus,
      params.maxStatus,
      params.latencyMs,
      params.maxLatencyMs,
      params.expectJson ? 1 : 0,
      params.isValidJson ? 1 : 0,
      params.requiredKeysTotal,
      params.requiredKeysPresent,
      params.truncated ? 1 : 0,
      params.responseBytes,
      params.maxResponseBytes
    ]);
  }

  memoryPages() {
    return Number(this.exports.memory.grow(0n));
  }

  metadata() {
    return {
      sha256: this.sha256,
      sizeBytes: this.sizeBytes,
      importCount: this.importCount,
      idrcSectionBytes: this.idrcSectionBytes
    };
  }
}

let sharedKernel = null;

function getSharedKernel() {
  if (!sharedKernel) {
    sharedKernel = new LocalApiPolicyWasmKernel();
  }
  return sharedKernel;
}

function evaluatePreflightRequest(req, opts = {}) {
  const kernel = opts.kernel || getSharedKernel();
  let parsed;
  try {
    parsed = new URL(String(req.url || ""));
  } catch {
    return kernel.auditPreflight({
      schemeCode: SCHEME_CODES.invalid,
      hostClass: HOST_CLASSES.unspecified,
      allowPrivate: opts.allowPrivateNetwork !== false,
      secretInUrl: false,
      plainSecret: false,
      bodyBytes: 0,
      maxBodyBytes: opts.maxRequestBodyBytes || 10485760
    });
  }
  const schemeCode =
    parsed.protocol === "https:"
      ? SCHEME_CODES.https
      : parsed.protocol === "http:"
        ? SCHEME_CODES.http
        : SCHEME_CODES.invalid;
  const hostClass = classifyHost(parsed.hostname);
  const urlSecret = hasSecretInUrl(parsed);
  const headerSecret = hasSensitiveHeaders(req.headers);
  const plainSecret = schemeCode === SCHEME_CODES.http && hostClass !== HOST_CLASSES.loopback && (urlSecret || headerSecret);
  const bodyBytes = req.body ? Buffer.byteLength(String(req.body), "utf8") : 0;
  const maxBodyBytes =
    Number.isInteger(opts.maxRequestBodyBytes) && opts.maxRequestBodyBytes > 0
      ? opts.maxRequestBodyBytes
      : 10485760;

  return kernel.auditPreflight({
    schemeCode,
    hostClass,
    allowPrivate: opts.allowPrivateNetwork !== false,
    secretInUrl: urlSecret,
    plainSecret,
    bodyBytes,
    maxBodyBytes
  });
}

function evaluateResponseContract(res, opts = {}) {
  const kernel = opts.kernel || getSharedKernel();
  const contract = opts.contract || {};
  const requiredKeys = Array.isArray(contract.requiredKeys) ? contract.requiredKeys : [];
  const expectJson =
    typeof contract.expectJson === "boolean"
      ? contract.expectJson
      : requiredKeys.length > 0 || String(res.contentType || "").toLowerCase().includes("json");
  const isValidJson = res.json !== null && res.json !== undefined;
  let presentCount = 0;
  if (isValidJson && typeof res.json === "object" && !Array.isArray(res.json)) {
    for (const k of requiredKeys) {
      if (Object.prototype.hasOwnProperty.call(res.json, k)) {
        presentCount += 1;
      }
    }
  }
  const minStatus = Number.isInteger(contract.minStatus) ? contract.minStatus : 200;
  const maxStatus = Number.isInteger(contract.maxStatus) ? contract.maxStatus : 299;
  const maxLatencyMs =
    Number.isInteger(contract.maxLatencyMs) && contract.maxLatencyMs > 0
      ? contract.maxLatencyMs
      : opts.timeoutMs || 15000;
  const maxResponseBytes =
    Number.isInteger(opts.maxResponseBytes) && opts.maxResponseBytes > 0
      ? opts.maxResponseBytes
      : 5242880;

  return kernel.verifyContract({
    status: res.status || 0,
    minStatus,
    maxStatus,
    latencyMs: Math.max(0, res.durationMs || 0),
    maxLatencyMs,
    expectJson,
    isValidJson,
    requiredKeysTotal: requiredKeys.length,
    requiredKeysPresent: presentCount,
    truncated: Boolean(res.truncated),
    responseBytes: Math.max(0, res.totalBytes || 0),
    maxResponseBytes
  });
}

module.exports = {
  DEFAULT_WASM_PATH,
  SCHEME_CODES,
  HOST_CLASSES,
  classifyHost,
  LocalApiPolicyWasmKernel,
  getSharedKernel,
  evaluatePreflightRequest,
  evaluateResponseContract
};
