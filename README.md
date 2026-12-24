---
title: Agent Exchange
emoji: 🤖
colorFrom: indigo
colorTo: blue
sdk: static
pinned: false
short_description: Paper-only credential and settlement simulator
---

# Agent Exchange

Earlier paper-only prototype for checking agent credentials before accepting simulated orders and reconciling the resulting ledger. It uses paper points, not funds. The demo issuer is a fixture, not verified identity.

Run the local-only paper walkthrough with `python3 -B quickstart.py` on Python 3.12. The optional `demo.py` also illustrates settlement and can request a public Kraken ticker. See the [design](DESIGN.md) and [API reference](docs/API.md). No hosted service or production readiness is claimed here.

**[Sovereign Work Envelope](https://github.com/LunaTIKTOK/agent-exchange/tree/sovereign-work-envelope-pilot/experiments/sovereign-work-envelope)** — Owner-signed mandate, agent-signed work commitment, and authenticated encryption-suite migration with rollback and competing-successor checks. 28 local tests passed. Synthetic offline experiment; no live payment or distributed consensus.

**[Blind Work Transformation](https://github.com/LunaTIKTOK/agent-exchange/tree/blind-work-transform-pilot/experiments/blind-work-transform)** — Two separate proxy processes transform encrypted signed work; a third reconstructs the ciphertext from verifiable proofs. 15 passing PC tests using Rust/WASM n-PEP; synthetic research, not production security.

**[Durable Epoch Checkpoint](https://github.com/LunaTIKTOK/agent-exchange/tree/durable-epoch-checkpoint-pilot/experiments/durable-epoch-checkpoint)** — Owner-authorized quorum certificates and persistent vote/ancestry locks; 9 PC tests and 108 one-epoch assignments with no conflicts under the stated fault assumptions. Safety research, not full consensus.

**[Proof-Gated Epoch](https://github.com/LunaTIKTOK/agent-exchange/tree/proof-gated-epoch-pilot/experiments/proof-gated-epoch)** — Validators independently reconstruct ciphertext from real cryptographic proofs before voting; even a raw signed quorum on fabricated evidence is rejected. 32 combined PC tests; one-transition research.

**[Multi-Epoch Proof Chain](https://github.com/LunaTIKTOK/agent-exchange/tree/multi-epoch-chain-pilot/experiments/multi-epoch-chain)** — One encrypted signed artifact undergoes three successive blind key changes; each transition must pass real proof verification and owner-authorized quorum checks. 33 combined PC tests; synthetic trusted setup, not production security.

**[Verified Recipient Shares](https://github.com/LunaTIKTOK/agent-exchange/tree/verified-recipient-shares-pilot/experiments/verified-recipient-shares)** — Verifies the actual key-share scalar as well as the ciphertext transformation against the same individual factor commitments; source and recipient private deliveries remain separate. 29 new tests, 62 combined PC tests; synthetic trust model.

**[Verified Epoch Chain](https://github.com/LunaTIKTOK/agent-exchange/tree/verified-epoch-chain-pilot/experiments/verified-epoch-chain)** — Integrates actual individual-factor and key-share verification with three durable quorum-certified rekeys. A valid public history does not excuse a substituted recipient share. 63 combined PC tests; synthetic research.

**[Sealed Share Relay](https://github.com/LunaTIKTOK/agent-exchange/tree/sealed-share-relay-pilot/experiments/sealed-share-relay)** — Four custodians exchange encrypted shares and verified blind transformation proofs, while the coordinator receives no plaintext share or endpoint private key. 14 new tests, 77 combined PC tests; process separation is not hardened custody.

**[Sealed Provisioning](https://github.com/LunaTIKTOK/agent-exchange/tree/sealed-provisioning-pilot/experiments/sealed-provisioning)** — Six custody processes separate owner signing and initial key provisioning from the coordinating relay. All material travels in role-bound authenticated ciphertexts; 23 new tests, 100 combined PC tests. Synthetic process boundary only.

**[Certified Provisioning](https://github.com/LunaTIKTOK/agent-exchange/tree/certified-provisioning-pilot/experiments/certified-provisioning)** — Ten child processes; four independent validators reconstruct blind transformation evidence and commit local vote locks before three signatures gate honest recipient opening. 38/38 PC tests; not malicious-recipient or production security.

**[Certified Key Release](https://github.com/LunaTIKTOK/agent-exchange/tree/certified-key-release-pilot/experiments/certified-key-release)** — Both proxy processes withhold target key shares until independently verifying the exact certified transition; recipient derives only after both verified shares. 52/52 PC tests, including transport-versus-rejection checks. Conditional synthetic protocol, not production assurance.

**[Symbolic Key Lifecycle](https://github.com/LunaTIKTOK/agent-exchange/tree/symbolic-key-lifecycle-pilot/experiments/symbolic-key-lifecycle)** — Independent enumeration, BigInt dynamic programming and inclusion-exclusion cross-check generation-refresh policies over 128 epochs. 13/13 PC tests; symbolic mathematics, not a cryptographic recovery protocol.

**[Generation Authorization](https://github.com/LunaTIKTOK/agent-exchange/tree/generation-authorization-pilot/experiments/generation-authorization)** — Two new public registrations and actual proof-of-possession signatures bind each authenticated generation to its prior quorum checkpoint. 15/15 PC tests including 32 generations; enrollment control plane, not secret recovery.

**[Generation-bound Release](https://github.com/LunaTIKTOK/agent-exchange/tree/generation-bound-release-pilot/experiments/generation-bound-release)** — Five stable generation custodians govern two full certified encrypted work episodes, each with ten independent work custodians and actual share gating. 20/20 PC tests; trusted local synthetic fixture.

**[Portable Work Audit](https://github.com/LunaTIKTOK/agent-exchange/tree/portable-work-audit-pilot/experiments/portable-work-audit)** — Independently replay signed authorization and actual proof chains without decryption; 13/13 targeted tests and final 20/20 live regression (one intermittent prior transport failure documented).

**[Exact Evidence Log](https://github.com/LunaTIKTOK/agent-exchange/tree/exact-evidence-log-pilot/experiments/exact-evidence-log)** — Commit exact evidence and anchor bytes, verify inclusion and append-only history against independently pinned heads; 12/12 tests, including 4,224 exhaustive mathematical cases.

**[Durable Witnessed Exact Evidence](https://github.com/LunaTIKTOK/agent-exchange/tree/durable-witnessed-exact-evidence-pilot/experiments/durable-witnessed-exact-evidence)** — Four durable witness stores independently replay exact evidence and append proofs; three votes certify a head, with conflict refusal across reopen. 3/3 reviewed integration tests; synthetic parent-held keys.

**[Local Signing Custody](https://github.com/LunaTIKTOK/agent-exchange/tree/local-signing-custody-pilot/experiments/local-signing-custody)** — Five local processes retain distinct ephemeral signing keys; actual evidence replay, durable vote-lock reopen, certified append and fail-closed transport. 3/3 reviewed integration tests; no crash key recovery or remote independence.

**[Authenticated Roster Transition](https://github.com/LunaTIKTOK/agent-exchange/tree/roster-transition-pilot/experiments/roster-transition)** — Old and new 3-of-4 thresholds rotate independently enrolled witness keys; append and rotation share durable vote locks. 14/14 reviewed PC tests. Standalone synthetic model, not private-key recovery.

**[Rotating Evidence Log](https://github.com/LunaTIKTOK/agent-exchange/tree/rotating-evidence-log-pilot/experiments/rotating-evidence-log)** — Actual encrypted-work audit histories survive a dual-quorum witness handoff; every signer replays exact evidence before shared durable voting. 4/4 independently reviewed integration tests. Same-host research only.

**[Confidential Treasury Settlement](https://github.com/LunaTIKTOK/agent-exchange/tree/confidential-treasury-settlement-pilot/experiments/confidential-treasury-settlement)** — Signed spending mandates, independently accepted encrypted-work evidence, durable budget conservation and uncertain-payment reconciliation. 12/12 reviewed PC tests; synthetic ledger only.

**[Agent Work MCP](https://github.com/LunaTIKTOK/agent-exchange/tree/agent-work-mcp-pilot/experiments/agent-work-mcp)** — A runnable buyer-side MCP tool using the official SDK to verify encrypted-work evidence against an independently supplied anchor. Real local client/server integration passed twice, including a clean locked dependency install; no authority or payment authorization.

**[Agent Work MCP package](https://github.com/LunaTIKTOK/agent-exchange/blob/agent-work-package-pilot/experiments/README.md)** — One-command verified tarball build; locked dependencies, clean install, exact 14-file archive and real official-client test. [Final validation](https://github.com/LunaTIKTOK/agent-exchange/blob/agent-work-package-pilot/experiments/PACKAGING_VALIDATION.md). Local package candidate, not yet listed on npm or the MCP Registry.

**[Durable Work Continuation](https://github.com/LunaTIKTOK/agent-exchange/tree/durable-work-continuation-pilot/experiments/durable-work-continuation)** — Recover a verified synthetic MCP receipt across process restart without repeating verification; preserve attempt-specific evidence and reject late observations. 19/19 PC tests, including real official-client verification. Single trusted journal, no external exactly-once guarantee.

**[ANP Work-Evidence Pilot](https://github.com/LunaTIKTOK/agent-exchange/tree/anp-work-evidence-pilot/experiments/anp-work-evidence-pilot)** — Separates attachment delivery from buyer-verified acceptance; restores independently signed results after a lost response and fences conflicting attempts. Original implementation failed three new regressions; revised 7/7 PC tests passed. Local synthetic experiment for [ANP issue #94](https://github.com/agent-network-protocol/AgentNetworkProtocol/issues/94), not SDK conformance or payment authorization.

**[ANP SDK work-evidence interop](https://github.com/LunaTIKTOK/agent-exchange/tree/anp-sdk-work-evidence-interop-pilot/experiments/anp-sdk-work-evidence-interop)** — Pinned real ANP SDK, synthetic transport, and independent buyer acceptance. Verified 7/7 PC tests including cross-message substitution, byte corruption, and tampering after SDK retrieval or adapter verification. No live service, identity binding, or payment claim.

**[ANP origin binding](https://github.com/LunaTIKTOK/agent-exchange/blob/anp-origin-binding-pilot/experiments/anp-sdk-work-evidence-interop/ORIGIN_BINDING.md)** — Real SDK verifies sender endorsement of exact work-envelope and artifact digests plus independently pinned object URIs. 22 origin-binding checks and seven transport regressions pass; future-dated messages, substituted sender and URI tampering rejected. Offline evidence only, not retrieval, settlement or payment authorization.

**[ANP atomic work acceptance](https://github.com/LunaTIKTOK/agent-exchange/blob/anp-atomic-receiver-pilot/experiments/anp-sdk-work-evidence-interop/ATOMIC_RECEIVER.md)** — Real SDK-origin verification and buyer acceptance persist in one local SQLite transaction. Independent process races enforce operation/task/nonce fences; process exits before commit and after commit exercise safe recovery. 50/50 combined offline tests. No live service, settlement, or distributed rollback protection.

**[INAM Delivery Interoperability](https://github.com/LunaTIKTOK/agent-exchange/tree/inam-delivery-interop-pilot/experiments/inam-delivery-interop)** — Independently reproduces three published INAM signed-delivery vectors; separates byte evidence from explicit local acceptance criteria. 15/15 reviewed offline tests, no dependencies or payments.

**[Seven-hour research map](https://github.com/LunaTIKTOK/agent-exchange/blob/local-signing-custody-pilot/experiments/RESEARCH_MAP.md)** — Sixteen verified research milestones, end-to-end architecture, mathematical assumptions, reproducibility guide, limitations and next experiments.

**[ServiceNow-targeted legacy MCP compatibility](https://github.com/LunaTIKTOK/agent-exchange/blob/servicenow-legacy-mcp-pilot/experiments/agent-work-mcp/LEGACY_HTTP.md)** — Official MCP SDK 2.6.0 negotiates the documented 2025-03-26 protocol and returns text-only encrypted-work verification. Valid, tampered and mismatched-pin evidence plus HTTP/schema negatives; 5/5 offline tests. No live ServiceNow instance or deployment.

**[Human Cognitive Extension](https://github.com/LunaTIKTOK/agent-exchange/tree/cognitive-extension-pilot/experiments/cognitive-extension-pilot)** — Persistent goals, append-only human taste corrections, bounded observation proposals and independently judged outcomes using Agent Work verification. Expanded regression suite improved from 6/17 to 17/17 on PC. Offline prototype; no semantic-truth, authorization or payment claim.

**[Bound cognitive observations via ANP](https://github.com/LunaTIKTOK/agent-exchange/blob/cognitive-anp-bound-observation-pilot/experiments/anp-sdk-work-evidence-interop/BOUND_WORKER.md)** — Connects the cognitive kernel to independently signed exact observation and audit-bundle acceptance using the actual ANP SDK and buyer receiver. 8/8 reviewed offline PC tests passed; historical kernel decisions retain separate provenance. No distributed finality, authority or payment claim.

**[Owner taste learning](https://github.com/LunaTIKTOK/agent-exchange/blob/cognitive-taste-learning-pilot/experiments/cognitive-extension-pilot/TASTE_LEARNING.md)** — Append-only pairwise owner preferences and corrections reorder a bounded actual cognitive-kernel shortlist without changing evidence acceptance or authority. Chronological synthetic evaluation; reviewed regression suite 14/16 before and 16/16 after correction. No measured human preference generalization or external adoption.

[Previous README and deployment notes](https://github.com/LunaTIKTOK/agent-exchange/commits/main/README.md)
