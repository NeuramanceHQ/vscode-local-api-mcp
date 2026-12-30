# Neuramance Local API & MCP Client for VS Code & OpenVSX

**Zero-login, zero-dependency, 100% local-first REST (`.http`/`.rest`) and Streamable-HTTP MCP API client** directly inside VS Code, Cursor, and Windsurf.

No forced account creation, no cloud sync paywall on Git collections, no telemetry, and zero npm runtime dependencies.

## Why Developers Switch

- **Zero Login / 100% Git-Friendly Local Storage:** Requests live in plain `.http` / `.rest` files and local `.env` / `http-client.env.json` files inside your repository — never locked inside a vendor cloud.
- **Inline CodeLens Execution:** Click `Send Local Request` or `Run MCP Call` right above any `###` block in a `.http` or `.rest` file.
- **Native Streamable-HTTP MCP Client:** Perform `initialize` + `tools/list` handshakes against any Streamable-HTTP MCP server (handling both JSON and `text/event-stream` SSE payloads, plus `mcp-session-id` propagation).
- **1-Click Thunder Client & Postman Importer:** Convert existing Thunder Client or Postman v2.1 JSON exports into clean Git-friendly `.http` files instantly.
- **Secret-Redacted SHA-256 Receipts:** Automatically redacts `Authorization`, `Cookie`, and `X-Api-Key` headers before logging or computing deterministic response `receipt_sha256` hashes.
- **Air-Gapped 0-Import Wasm64 Policy & Contract Kernel:** Bundles a `%default total` QTT `0`-erased Idris 2 / LLVM Wasm64 kernel (`wasm/local_api_policy_kernel.wasm`, `0` host imports) enforcing pre-flight cloud-metadata SSRF blocking (`169.254.169.254` / `fe80::`), plaintext-HTTP credential leak prevention, optional private-network blocking, and deterministic HTTP status/latency/JSON-schema response contract verification.

## Commands

1. **Neuramance Local API: Send HTTP / MCP Request Under Cursor** (`neuramanceApi.sendRequest`)
2. **Neuramance Local API: Inspect Streamable-HTTP MCP Server** (`neuramanceApi.runMcpServer`)
3. **Neuramance Local API: Import Thunder Client / Postman JSON to .http** (`neuramanceApi.importCollection`)
4. **Neuramance Local API: Create Local REST + MCP Starter (.http)** (`neuramanceApi.newStarterHttp`)
5. **Neuramance Local API: Open Compliance Pass ($19) & Pro Plans** (`neuramanceApi.openUpgrade`)

## Settings

- `neuramanceApi.environment` (default: `"local"`)
- `neuramanceApi.timeoutMs` (default: `15000`)
- `neuramanceApi.maxResponseBytes` (default: `5242880`)
- `neuramanceApi.saveReceipts` (default: `false`)
- `neuramanceApi.blockPrivateNetwork` (default: `false`)
- `neuramanceApi.upgradeUrl` (default: `https://buy.stripe.com/fZueVcgVJ0R78ms6SIeUU0h`)

## Hosted Compliance MCP Servers & Enterprise Plans

Test live production MCP endpoints out of the box with `Create Local REST + MCP Starter (.http)`:

- `https://verify.neuramance.com/mcp` — HHS OIG LEIE, OFAC/BIS Sanctions, SEC EDGAR XBRL, openFDA, and formal Wasm64 verification tools.
- Upgrade for bulk enterprise rosters and signed compliance receipts (`$19` Instant Pass, `$49/mo` Pro, `$199/mo` Team) at [verify.neuramance.com/#pricing](https://verify.neuramance.com/#pricing).

## Free Pass & $19 9-in-1 Unified All-Access Pass

- **Live Browser Wasm64 Playground (Free, Zero Login):** [verify.neuramance.com/#wasm-playground](https://verify.neuramance.com/#wasm-playground)
- **$0 Free Pass (Instant Keyless/API Onboarding):** [edgetape.neuramance.com/go/free](https://edgetape.neuramance.com/go/free)
- **$19 9-in-1 Unified All-Access 30-Day Pass (One-Time, Zero Auto-Renewal — 1 Key Unlocks All 9 Live APIs & MCP Servers):** [verify.neuramance.com/go/all-access](https://verify.neuramance.com/go/all-access) (`EdgeTape`, `FilingPulse`, `InsiderTape`, `Verify`, `AccessTag`, `TaxPacket`, `E-Rate`, `BuildoutPulse`, `DirectATS`)
- **All Neuramance Trading, Compliance & Developer Tools (50% Affiliate Program on Whop):** [whop.com/neuramance/](https://whop.com/neuramance/)

## Disclaimer

Local developer tooling provided by Neuramance, LLC.
