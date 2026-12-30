# Neuramance Local API & MCP Client for VS Code & OpenVSX

**Zero-login, zero-dependency, 100% local-first REST (`.http`/`.rest`) and Streamable-HTTP MCP API client** directly inside VS Code, Cursor, Windsurf, and VSCodium.

No forced account creation, no cloud sync paywall on Git collections, no telemetry, and zero npm runtime dependencies. Powered by bundled **`0`-import `%default total` Idris 2 Wasm64 formal kernels** (`wasm/local_api_policy_kernel.wasm`, `12,873 B` + `wasm/entitlement_kernel.wasm`, `34,092 B`, compiled with `idris-llvm 0f9835ed`).

## Free Forever vs Pro Unlock

| Feature | Free Core (Zero Login) | Pro / All-Access Pass ($19) |
|---|---|---|
| Local `.http`/`.rest` runner + inline CodeLens + `.env` / `http-client.env.json` | Included | Included |
| Native Streamable-HTTP MCP server inspector (`initialize` + `tools/list`, JSON & SSE) | Included | Included |
| 1-click Thunder Client & Postman v2.1 JSON importer | Included | Included |
| `0`-import Wasm64 SSRF, plaintext-credential & response-contract guard + SHA-256 receipts | Included | Included |
| **Batch Workspace `.http`/`.rest` Contract Regression Runner** | — | **Included** |
| **Snapshot Drift Diffing** (status drift + removed JSON response keys + SHA-256 report) | — | **Included** |
| **GitHub Actions Regression CI Gate Export** (`.github/workflows/neuramance-api-regression.yml`) | — | **Included** |
| **1 Key Unlocks All 5 Neuramance Extensions + 9 Live APIs/MCP Servers** | — | **Included** |

All single-request, MCP inspection, collection import, SSRF guard, and SHA-256 receipt features remain 100% free forever with zero nagware and zero telemetry.

## Instant Pro Activation (Zero Account Required)

1. Get an instant key via **[$19 30-Day All-Access Pass (Stripe, One-Time)](https://verify.neuramance.com/go/pass)**, **[$19 All-Access Pass (Whop)](https://verify.neuramance.com/go/all-access)**, **[$49/mo Pro](https://verify.neuramance.com/go/pro)**, or **[$199/mo Team](https://verify.neuramance.com/go/team)**.
2. Run **`Neuramance Local API: Activate Pro License Key`** from the Command Palette and paste your `nv_live_...`, `nm_...`, `mem_...`, offline `nm1....`, or Stripe `cs_live_...` session ID.
3. Entitlement verification runs 100% locally inside `wasm/entitlement_kernel.wasm` (`0` host imports, `%default total` Idris 2 proof-erased).

## Commands

1. **Neuramance Local API: Send HTTP / MCP Request Under Cursor** (`neuramanceApi.sendRequest`)
2. **Neuramance Local API: Inspect Streamable-HTTP MCP Server** (`neuramanceApi.runMcpServer`)
3. **Neuramance Local API: Import Thunder Client / Postman JSON to .http** (`neuramanceApi.importCollection`)
4. **Neuramance Local API: Create Local REST + MCP Starter (.http)** (`neuramanceApi.newStarterHttp`)
5. **Neuramance Local API: Run Batch .http Contract Regression & Snapshot Diff (Pro)** (`neuramanceApi.runBatchRegression`)
6. **Neuramance Local API: Activate Pro License Key** (`neuramanceApi.activateLicense`)
7. **Neuramance Local API: Unlock Pro ($19 All-Access Pass)** (`neuramanceApi.openUpgrade`)

## Pricing & Ecosystem

- **$19 30-Day All-Access Pass (Stripe, One-Time):** [verify.neuramance.com/go/pass](https://verify.neuramance.com/go/pass)
- **$19 30-Day All-Access Pass (Whop):** [verify.neuramance.com/go/all-access](https://verify.neuramance.com/go/all-access)
- **$49/mo Pro Plan:** [verify.neuramance.com/go/pro](https://verify.neuramance.com/go/pro)
- **$199/mo Team Plan:** [verify.neuramance.com/go/team](https://verify.neuramance.com/go/team)

## Disclaimer

Local developer tooling provided by Neuramance, LLC.
