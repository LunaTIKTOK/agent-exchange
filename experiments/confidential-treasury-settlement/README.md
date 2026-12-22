# Confidential Treasury Settlement

SPDX-License-Identifier: MIT

Synthetic Node.js 24 ESM research pilot extending the existing encrypted-work audit. It authorizes and accounts for simulated USDC atomic units. There is no wallet, real money, payment transport, blockchain, network service or new cryptographic primitive.

**Test status — 12/12 passed on Windows with Node.js 24.24.0 (41.12 seconds).** The first eight tests also passed before independent GPT-6.3 Astra review. The revised test suite exercises explicit initialization, expiry recheck and injected transaction rollback. Peak memory is unmeasured. No process race, forced crash, power-loss or independent-host test has been performed.

## Placement and execution

Place `treasury.mjs`, `treasury.test.mjs` and this `README.md` in `experiments/confidential-treasury-settlement/`. Keep `../portable-work-audit/` and `../exact-evidence-log/` unchanged with their existing dependencies installed. Use Node 24 with `node:sqlite` available.

From the repository root run

```sh
node --test --test-concurrency=1 experiments/confidential-treasury-settlement/treasury.test.mjs
```

The test file generates exactly one real two-episode synthetic audit sequentially in a shared `before` hook. It calls `serializeAudit` and the sibling `evidenceHash`. Subsequent admission attempts reuse the serialized document strings. Attempts that pass preliminary checks invoke the sibling evidence verifier again. Tests use ephemeral Ed25519 authorities and temporary local SQLite files. No credentials are required. The suite deliberately avoids parallel audit generation and large fixture collections for an 8 GB host. It does not establish an 8 GB memory bound.

## Scope and trust

The pilot draws on job escrow, constrained mandates, reproducible receipts and confidential policy verdicts discussed in ERC-8183, AP2, ERC-8404 and ERC-8354. It makes no conformance or interoperability claim.

A trusted bootstrap operator chooses one absolute, dedicated local database path and one independently authenticated static policy. The operator separately provisions three distinct, properly generated Ed25519 public keys and the exact trusted work anchor. The owner controls treasury authority independently of any agent model. The buyer evaluator signs acceptance. The payment simulator signs outcomes. The existing work protocol continues to authenticate its own work authorities.

The module accepts raw public keys encoded as hexadecimal strings for authority enrollment. It has no signing API, private key or agent override. The test harness holds ephemeral signing keys outside the module to exercise each role. Same-host separation models the intended trust boundary without proving independent custody.

The trusted parent must protect the process, database, path, clock, bootstrap channel and signing authorities. Public key enrollment must establish valid keys and intended ownership independently. Distinct key encodings alone cannot establish independent people or organizations.

## Canonical wire

All protocol inputs are primitive strings. Use the exact compact JavaScript `JSON.stringify` representation, denoted by `J`, with no BOM, whitespace or trailing newline. Protocol tuples have fixed lengths. Identifiers contain 1–64 ASCII letters, digits, underscores or hyphens. Amounts, budgets and expiry times are positive safe integers up to `9007199254740991`. Expiry is Unix time in milliseconds and authorization requires `Date.now() < expiry`.

Public key IDs are lowercase hexadecimal encodings of the 32 raw Ed25519 public key bytes. Signatures are 128 lowercase hex characters. Digests are 64 lowercase hex characters. The module reconstructs the standard Ed25519 SPKI representation for verification.

Define the following operations.

```text
prefix = PetitLapin/confidential-treasury/v1/
B(d,v) = UTF8(prefix || d || NUL || J(v))
H(d,v) = lowercase_hex(SHA256(B(d,v)))
S(k,d,v) = J([v,lowercase_hex(Ed25519.Sign(k,B(d,v)))])
```

`NUL` is one zero byte. Domain names are exactly those below. The signature uses ordinary Ed25519 over the framed message. The domain and array structure separate message types and field boundaries.

The trusted policy is `J(P)` where

```text
P = [treasury, policyName, budget, ownerId, buyerId, providerId, anchorText]
pin = H('policy', P)
work = H('anchor', anchorText)
```

`anchorText` is the original canonical anchor string from the trusted control channel. The policy is bounded to 8 MiB including escaping. The anchor is bounded to 1 MiB. Bootstrap checks its JSON encoding. The sibling verifier establishes its semantic relationship to the audit at admission. Invalid trusted configuration can prevent progress.

Every signed wire is bounded to 2,048 UTF-8 bytes. The treasury protocol uses arrays exclusively. The embedded sibling documents retain their original canonical schema and limits. Bound incoming streams before assembling strings.

### Owner mandate

```text
M = [treasury, policyName, pin, orderId, payee, amount,
     'SIM-USDC', 'synthetic-local', expiry, work]
mandateWire = S(owner,'mandate',M)
m = H('mandate-id',M)
```

The owner authorizes the order identifier, payee, amount, denomination, deadline, policy and work anchor. The owner mandate does not independently bind a specific evidence digest or a separate job specification. The buyer chooses the exact admissible evidence by signing its association with the mandate. The trusted evaluator must establish that the evidence merits compensation for that order. A signed amount cannot exceed the configured budget. The policy digest also binds the three authorities and aggregate budget. The order ID is permanently unique within this ledger. Mandate identity commits to the signed body, independent of signature encoding.

### Buyer acceptance

```text
e = evidenceHash(bundleText, independentlyPinnedAnchorText)
acceptanceWire = S(buyer,'accept',[m,e])
```

The evaluator should independently verify the complete evidence before signing. The ledger verifies it again using the unchanged `../exact-evidence-log/evidence-log.mjs` implementation and the anchor retained at bootstrap. No caller-provided hash, anchor, proof flag or model assertion can replace historical verification.

The evidence commitment covers both complete canonical documents with the sibling's existing framing. A unique database constraint permanently associates an admitted digest with at most one order, including after cancellation or definitive failure. This is exact-document uniqueness. It does not identify equivalent work represented by other valid documents or prevent reuse in another database.

### Intent and provider outcome

```text
i = H('intent',[pin,m,e,orderId,payee,amount,'SIM-USDC','synthetic-local'])
O = [i,payee,amount,'SIM-USDC','synthetic-local',outcome]
outcomeWire = S(provider,'outcome',O)
receipt = H('receipt',JSON.parse(outcomeWire))
```

The only outcomes are `paid`, `failed` and `unknown`. The intent is deterministic and can be computed before preparation by anyone with the necessary inputs. A valid signature establishes provider authorization of the outcome, without establishing when it was signed. The simulator must independently require a committed pending intent before executing or attesting to settlement. A final `failed` asserts that the trusted simulator has conclusively established that nothing moved and that this intent can never subsequently settle. A timeout, missing response, unsigned error or ambiguous result cannot establish this condition. An `unknown` outcome leaves the reservation unchanged.

The final receipt commitment includes the signature. Preserve the original signed outcome externally for independent checking. The simulator must enforce durable idempotency by intent ID and must never issue contradictory final results. The module rejects contradictions after the first committed final receipt. It cannot establish the truth of a dishonest provider's signed assertion or reverse an incorrectly released reservation.

### Revocation

```text
revocationWire = S(owner,'revoke',[pin])
```

Revocation is permanent and policy-wide. This small pilot has no key rotation, policy updates or individual signed cancellation facility.

## API

```js
import { openTreasury } from './treasury.mjs';

const ledger = openTreasury(absoluteDatabasePath, trustedPolicyWire);
try {
  ledger.reserve(mandateWire);
  ledger.accept(mandateWire, bundleText, acceptanceWire);
  const pending = ledger.prepare(orderId);
  // The external synthetic simulator identifies the operation by pending.intent.
  // Only use a signed outcome corresponding to that committed intent.
  const result = ledger.reconcile(orderId, outcomeWire);
  console.log(result.state, ledger.balance());
} finally {
  ledger.close();
}
```

For one-time trusted provisioning, call `openTreasury(absoluteDatabasePath, trustedPolicyWire, true)` and close the resulting handle. Ordinary operation and recovery must omit the third argument. Never automatically retry a failed recovery in initialization mode. The example assumes an already provisioned ledger and independently supplied, signed inputs. See the test helpers for complete ephemeral wire construction. All methods are synchronous. Invalid inputs and rejected transitions throw.

| Entry point | Effect |
| --- | --- |
| `openTreasury(path, policyWire)` | Require an initialized ledger and validate its persisted policy identity. SQLite may create an empty file before an unsuccessful open rejects it. |
| `openTreasury(path, policyWire, true)` | Explicitly provision a dedicated database with no existing application schema objects. |
| `ledger.pin`, `ledger.work` | Public immutable policy and anchor commitments. |
| `reserve(mandateWire)` | Reserve the exact amount or return the existing identical mandate's current row. |
| `accept(mandateWire, bundleText, acceptanceWire)` | Admit verified evidence against a live reservation and buyer signature. |
| `prepare(orderId)` | Commit one deterministic pending intent before returning it. |
| `reconcile(orderId, outcomeWire)` | Apply a matching simulator outcome even after expiry or revocation. |
| `revoke(revocationWire)` | Permanently revoke the policy and atomically release only pre-intent reservations. |
| `expire(orderId)` | Release an expired pre-intent reservation. |
| `status(orderId)` | Read a frozen row including mandate, evidence, intent and final receipt commitments when present. |
| `balance()` | Read one consistent aggregate snapshot of budget, reserved, spent and available. |
| `close()` | Close the connection idempotently. |

The ledger stores bounded order and payee identifiers, amounts, expiry, state, policy commitment, revocation flag and fixed-size commitments. It does not persist the audit, anchor document, signed mandate, plaintext work or signing keys. Row count grows with distinct orders. There is no pruning or reset API.

## State machine

| Current state | Condition | Next state | Budget effect |
| --- | --- | --- | --- |
| Absent | Valid live owner mandate with capacity | `reserved` | Reserve amount |
| `reserved` | Live mandate and verified buyer acceptance | `accepted` | Unchanged |
| `accepted` | Live policy and unexpired mandate | `pending` | Unchanged |
| `reserved` or `accepted` | Owner revocation or explicit expiry | `cancelled` | Release reservation |
| `pending` | Unknown or absent result | `pending` | Unchanged |
| `pending` | Matching signed final confirmation | `paid` | Transfer reservation to spent |
| `pending` | Matching signed definitive failure | `failed` | Release reservation |

`paid`, `failed` and `cancelled` are terminal. Replaying an identical mandate reads existing state without reauthorizing it. A conflicting mandate for that order always fails. Repeated acceptance and preparation fail closed. Retrieve an existing intent through `status`. An identical final receipt is idempotent. Any other receipt after finality is rejected, including a late unknown response.

An expired reservation remains counted until explicitly expired or revoked. A pending intent remains reserved indefinitely without a definitive signed result. Revocation and expiration cannot cancel an intent that was already committed. The trusted payment simulator must reconcile that exact operation without issuing a replacement payment. There is no automatic dispatch, timeout release or background retry.

## Transactions and recovery

Each connection requests WAL journaling, full synchronous durability and a five-second busy timeout. Every mutation and initialization uses `BEGIN IMMEDIATE` with explicit commit and rollback. A lock timeout fails the operation. The caller should inspect durable state before retrying an operation with an uncertain result.

Admission verifies the buyer signature and performs a preliminary reservation check. The expensive sibling audit replay occurs outside the write transaction. Inside the immediate transaction the ledger rechecks the persisted policy identity, revocation, exact mandate commitment, reservation fields, state, evidence uniqueness and live expiry. A competing cancellation, acceptance or revocation therefore prevents stale admission. SQLite uniqueness constraints provide an additional check.

Preparation commits the deterministic intent before the caller can receive it. If the caller loses the response, reopening the same database and querying the order recovers the committed intent. A crash before commit should leave the preceding state under SQLite's durability assumptions. A crash after commit and before any external operation is indistinguishable locally from a crash after external execution. Both cases remain pending until authoritative reconciliation. No database transaction spans an external payment operation.

This is a local serialization and accounting design. Correct external execution additionally requires a simulator that durably deduplicates the same intent and can conclusively reconcile uncertain attempts. There is no distributed atomic commit or guarantee of exactly-once external effects.

## Conservation argument

Let `B` be the immutable positive safe-integer budget, `R` the sum of amounts in `reserved`, `accepted` and `pending`, and `S` the sum in `paid`. Initially both sums are zero.

```text
0 <= R
0 <= S
R + S <= B <= 2^53 - 1
available = B - S - R
```

Reservation checks `amount <= B - S - R` under the serialized write lock. Acceptance, preparation, unknown responses and idempotent reads preserve both sums. Confirmation moves an existing amount from `R` to `S`. Definitive failure and safe cancellation subtract an existing amount from `R`. No terminal transition reopens an order. Induction over committed transactions establishes the gross bound assuming the database starts valid and every writer uses this implementation.

SQLite stores integer amounts and computes integer sums. Every reachable subtotal is no larger than the budget. JavaScript checks safe integer results and uses subtraction for capacity checks to avoid overflowing candidate additions. No floating-point currency conversions occur. Aggregate reads scan historical rows, which is appropriate only for this small pilot.

## Evidence and confidentiality limits

The public audit includes the actual encrypted artifact, generation history, signed transformation proofs, certificates, commitments and target receipts supplied by the existing protocol. It excludes plaintext work, private keys and secret provisioning material. The pilot relies on the sibling verifier's existing checks and limitations. Historical work expiry is distinct from live treasury mandate expiry.

The settlement policy, payee, amount and outcome are visible to participants handling the relevant wires. SQLite is unencrypted. Digests reveal equality and can support guessing of predictable values. No zero-knowledge proof, confidential balance, hidden payment amount, secure erasure or proof of actual plaintext execution is provided.

The security argument assumes SHA-256 collision and second-preimage resistance, Ed25519 signature unforgeability under properly enrolled keys, correct sibling verification, honest authoritative finality, a trustworthy host clock and reliable SQLite locking and storage. The live time check occurs inside the transaction immediately before authorization. There is no trusted timestamp or guarantee against clock rollback or a pause between checking time and committing.

The persisted policy commitment rejects a changed treasury, policy name, budget, authority or anchor on reopen. It cannot detect replacement by an earlier matching database, cloning, deletion, alternate database paths or malicious direct database edits. Preserve one authoritative database and its SQLite recovery files with external rollback protection. An empty database is rejected during ordinary recovery. Explicit provisioning creates a fresh ledger and cannot establish that no earlier ledger existed. Protect provisioning authority separately. Reopening checks selected schema columns, policy identity, revocation encoding and aggregate bounds. It does not authenticate the schema or validate every historical row. There is no external monotonic checkpoint service.

## Test coverage and outstanding validation

The supplied tests cover real audit admission, malformed and altered evidence, incorrect signer and order bindings, incorrect evidence commitments, canonical encoding, policy identity on reopen, independent open connections sharing a budget, conflicting reservations, signed unknown outcomes, recovery by close and reopen, receipt replay, contradictory finality, expiry and revocation on both sides of preparation, permanent evidence consumption, definitive failure, confirmation and the maximum safe-integer budget boundary.

The independent connections are exercised through interleaved synchronous calls. The revised suite includes a trigger-induced statement failure to exercise rollback and a mocked clock transition during acceptance. These tests do not establish behavior under simultaneous processes, contention during proof verification, failed commits, storage faults or actual crashes. Date mocking exercises treasury expiry without regenerating the historical audit. The fixture derives both documents from one audit invocation. It exercises the separately supplied anchor interface without demonstrating independent anchor provenance. The mocked clock transition assumes the historical verifier tolerates the mocked clock and does not independently establish its time semantics. Production reliability, resource consumption and adversarial operational behavior remain unverified.
