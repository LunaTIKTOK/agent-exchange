# Durable credit reconciliation | global owner-anchor x402 pilot

A signed assertion alone is insufficient authority for an economic effect. The independent receiving ledger must contain one committed credit and an opening/closing balance transition satisfying

    closing - opening = credited = owner-authorized expected amount

All arithmetic uses exact integer atomic units. Source account, asset, work and opening balance are owner-pinned. The actual independent receiver SQLite rows are read under a DELETE-journal transaction held throughout the native SDK's synthetic effect; its signed INAM receipt is verified against the pinned counterparties and reconstructed observation. The prior x402 guard still checks its own prior evidence and exact quote binding.

## Authority across operations

The local authority database records an immutable reservation and unique logical-credit, source-event and signed-receipt commitments in the same transaction as an AES-256-GCM authenticated audit event. A second owner operation cannot reuse that credit, even if the receipt was re-signed.

A per-operation expected head cannot authenticate the completeness of an entire database. This pilot therefore also requires a separate owner-controlled, durable global root of the actual schema, authority identity/generation, operation rows, claims and audit-record commitments, recomputed from bounded, validated SQLite rows in canonical order. The external owner anchor checks the exact root before any write. Each changed authority transition is staged while the authority is locked, then the anchor durably moves from STABLE to PENDING (prior root, next root, exact random transition id). Only the initiating writer can validate the committed next root and CAS its matching transition to STABLE. This is not a distributed transaction or distributed ledger.

Dispatch initiation requires the reservation to be globally STABLE and independently checked again. Native SDK work already initiated can finish after an unrelated transition enters PENDING; this is not continuous authentication or cancellation of in-flight work. A later uncertain result never reopens a consumed reservation. A process loss between pending and stabilization permanently freezes this pair, even if the authority matches the previous or next root. There is no automatic repair or recovery API. A bounded pre-action wait on an independently validated PENDING lets concurrent admissions or native pre-dispatch checks see ordinary stabilization without making or replaying effects. It releases both transactions before sleeping and cannot clear PENDING. Provision/finalization may fail closed during a concurrent pending state; an uncertain finalization requires external investigation and never dispatch replay.

## Reproduce

Node.js 24.24.0 (including node:sqlite) and the real @x402/core 2.35.0 are required. In a separate consumer directory:

    npm install --ignore-scripts --save-exact @x402/core@2.35.0

Set X402_SDK_PACKAGE to the absolute path of that installation's node_modules/@x402/core/package.json. From the repository root:

    node --test experiments/cognitive-durable-reconciliation/durable.test.mjs

The 47 tests include baseline-versus-defended behavior, independently authenticated wrong balances, duplicates, tamper, cross-grant receipt reuse, whole-authority rollback with an unchanged B expected head while A's external head is retained, schema and claim tampering, independent anchor identity/missing/invalid root, competing real native child processes for same and distinct credits, abrupt process loss before and after authority COMMIT while PENDING, process loss after native creation, and post-reservation anchor loss. Eight additional repeated runs of the three race tests passed. Tests are offline synthetic with ephemeral keys, local temporary files and a real SDK synthetic registered scheme. There are no external requests, real funds, real wallets, live transaction signatures or settlement.

## Host API and trust limits

The trusted owner explicitly calls initializeAuthority({path, anchorPath, authorityId, generation}) on two absent normalized absolute paths. Every provision, runDurable, inspect and readAudit must use that exact pinned configuration plus operation owner data. There is no implicit creation, migration, or reconstruction from an observed authority. Bootstrap interruption leaves partial files and fails closed. Continue to retain per-operation expectedHead independently; it is necessary for operation audit but is not a substitute for the global root. The caller retains the external encryption key; only event details are encrypted, operational metadata and commitment indexes remain visible.

The owner must independently administer and protect the anchor from rollback, replacement and unauthorized writes, with a backup/restore domain separate from the authority DB. The fixture uses distinct local files; that demonstrates the protocol, not operational separation of real hardware or administrators. The trusted host is responsible for absolute path selection, immutable owner configuration, known receiver identity, trusted SDK and clock, file identity, no concurrent raw file replacement, and secure storage. The independent receiver owns its source database and signing keys. This pilot does not protect against a compromised host, colluding or dishonest source, joint rollback of both stores, loss of the independent anchor, distributed writers or remote compromise. It is not production payment or wallet infrastructure, remote identity assurance, a new cipher, or settlement/finality proof. UNKNOWN is never retried. No assertion is made about the cause of, or preventing, any reported exchange incident.
