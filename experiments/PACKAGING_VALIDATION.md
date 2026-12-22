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
