# Changelog

## 1.1.0 (2026-12-30)

- Recompiled `wasm/local_api_policy_kernel.wasm` (`12,873 B`, `0` imports) on `idris-llvm 0f9835ed`.
- Bundled offline `0`-import Wasm64 entitlement kernel (`wasm/entitlement_kernel.wasm`, `34,092 B`) supporting unified Neuramance Stripe/Whop keys, offline signed tokens, and one-step Stripe checkout claim.
- Added Pro workflow `Neuramance Local API: Run Batch .http Contract Regression & Snapshot Diff (Pro)` executing all workspace `.http`/`.rest` files with SSRF/contract checks, detecting HTTP status drift and removed JSON schema keys against `.neuramance-contract-snapshot.json`, and generating `api-regression-report.json` + `.github/workflows/neuramance-api-regression.yml`.
- Added `Activate Pro License Key` and `Unlock Pro ($19 All-Access Pass)` commands. All free core workflows remain 100% free and unchanged.

## 1.0.0 (2026-12-28)

- Initial release of Neuramance Local API & MCP Client for VS Code, Cursor, Windsurf, and OpenVSX.
- Added zero-login, zero-npm-dependency local `.http` / `.rest` runner with inline CodeLens execution and local `.env` / `http-client.env.json` variable interpolation.
- Added native Streamable-HTTP MCP server inspector (`initialize` + `tools/list` over JSON and SSE responses).
- Added 1-click Thunder Client and Postman v2.1 JSON collection importer to Git-friendly `.http` files.
- Added secret-redacted deterministic SHA-256 response receipts and bounded response-size/timeout safeguards.
