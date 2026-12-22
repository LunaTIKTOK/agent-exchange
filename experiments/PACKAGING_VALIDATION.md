# Agent Work MCP — package validation

**December 22, 2026 · Node.js 24.24.0 on Windows**

Base: `dae555b0b5fd50fbb566aa400afc34476026e071`. The eight protocol and test source files are unchanged from that commit. This pilot changes packaging, not verification or authorization.

| Check | Result |
| --- | --- |
| Direct npm pack in full checkout | Failed the expected inventory: 20 files (6 automatically included sibling READMEs) |
| `npm run pack:verified` in full checkout | Passed: exactly 14 allowlisted files |
| Independent tar membership and byte comparison | All 14 matched |
| Clean consumer install | Passed; 9 runtime packages |
| Runtime versions, registry URLs, integrity fields, included shrinkwrap | Matched reviewed lock |
| Installed CLI without anchor | Rejected with `ANCHOR_ARGUMENTS` |
| Synthetic unreviewed manifest entry | Rejected before staging |
| Installed official MCP client, real synthetic protocol audit | 1 passed, 0 failed (63.9 seconds) |
| Prospective registry manifest | Structural schema validation passed; AJV strict and format checks disabled |

Final tested archive SHA-512 integrity:

`sha512-mA1un1ddnn3C80J7xm5X2V1SC1jG+5Z9Dr/Kj96/uMiUP+RUjLhQKe/pDCj/iWh5hehTBs7NT1W/uRP3RMW/MA==`

This final test supersedes the earlier pending-final-archive statement in the packaged README. The smoke test exercises installed `server.mjs` directly with the official client, not the CLI wrapper's positive path. No public npm package or registry listing exists; package scope ownership and registry client argument handling remain unverified. No real evidence, payment, secret, live deployment or claim of work truth or quality.

[Build and installation guide](README.md)

## Fresh developer replication — December 22, 2026

Starting from the published commit `cea7690789c0f48bad39c1520264071a439f0929`, a new Windows checkout (`core.autocrlf=false`) ran `npm run pack:verified` with Node 24.24.0. The 14-file archive reproduced **the identical SHA-512 integrity above**. All 14 files matched the checkout, archive and fresh consumer installation byte for byte. The consumer installed nine runtime packages and the exact official MCP client separately.

The complete synthetic test passed through the documented installed CLI (`cli.mjs`) in **40.8 seconds**, with one passing integration test, zero failures and no skipped tests. To reproduce, copy the installed `agent-work-mcp/smoke.test.mjs` alongside it into a temporary test file and change only this launch target:

```js
const server = fileURLToPath(new URL('./cli.mjs', import.meta.url));
```

Run the copy directly with Node. The original test, fixture and verifier remain unchanged. The installed CLI discovers the tool, verifies a valid synthetic audit, rejects modified signatures, malformed/oversized input and an incorrect independent pin, and grants neither payment authorization nor authority. This is a new local developer-style reproduction, not independent third-party adoption or production validation.
