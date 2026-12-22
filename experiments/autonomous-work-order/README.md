# Petit Lapin · autonomous economic work-order pilot

A minimal executable slice of an agent economy: a buyer delegates a bounded job, a worker returns an artifact, a separate verifier independently evaluates it, and an atomic ledger records allocation and settlement exactly once.

```sh
node --test protocol.test.mjs
node demo.mjs
```

Requires Node 24+ with built-in SQLite. No npm dependencies, account, wallet, network, model calls, payment provider, external worker, or GPU is required. All quantities are **synthetic paper microdollars**, not USDC or fiat.

The fixture asks for a sum of three invented integers. Separate ephemeral Ed25519 keys sign the exact mandate, work result, and acceptance. The verifier reruns the sum rather than trusting the worker. The coordinator independently checks it again. It uses the JouleX capacity matching function to select an invented compatible offer, reserves the worker fee and estimated compute budget in a SQLite transaction, and refuses duplicate in-process inventory reservations. It records paper credits for the worker and compute provider only after acceptance. Replayed settlement returns the prior state without a second ledger credit. A missing/expired proof remains reserved for reconciliation, never silently auto-paid or released.

| Layer | What is implemented here | Production adapter still needed |
| --- | --- | --- |
| Authority / CF-KYA | Explicit signed fixed-purpose mandate, fixed principals, deadline and budget | Revocation, identity binding, real Aperture adapter |
| Compute / JouleX | Exact capacity matcher; synthetic local slot accounting | Signed offers, live scheduler admission and authoritative release |
| Delivery / Work Receipts | Independent deterministic acceptance and artifact binding | External verifier and real acceptance receipt adapter |
| Payment / x402 | Transactional local paper ledger / idempotent credits | Actual endpoint payment semantics, provider receipts, uncertainty reconciliation |

The capacity module is copied unchanged from [JouleX's tested pilot](https://github.com/LunaTIKTOK/JouleX/blob/d08c4e14d7d9aedaacacd770bebc28321bc2cca9/experiments/kubernetes-capacity/planner.mjs). Other interfaces are local reference implementations, not imports of deployed CF-KYA, Work Receipts or x402 services.

## Limits

This is one trusted local coordinator with a test key registry and a local database. The actors are simulated in one process, not independently operated network peers. The compute provider has not attested capacity or performed any inference; it is used solely to illustrate cost allocation. No external settlement or distributed consistency is claimed. The fixed arithmetic test is deliberately limited; this is not a general truth verifier. Signed mandates have an expiry but no early revocation; no production authorization or real funds should use this prototype. A reservation stays locked after an uncertain/expired attempt until a reconciliation procedure is designed and verified. All machine authority and payment restrictions are fail-closed in this pilot; a real provider requires separate authentication, approvals and independent reconciliation.

## Next hard test

Use two independently controlled processes with authenticated transport, frozen acceptance criteria, a real permitted public-data task, independent keys and a testnet payment endpoint. Prove that cancellations, duplicate requests, invalid results, ambiguous provider timeouts and concurrent budget usage cannot create unintended payments, and that accepted work can be recovered after crashes. Only then consider a consenting real buyer. This is not an operational service, a promise of revenue, or a change to the existing paper exchange.
