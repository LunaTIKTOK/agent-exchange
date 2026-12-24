# Atomic origin and work acceptance

SPDX-License-Identifier: MIT

Research-only, synthetic, offline pilot. These three files belong in `anp-sdk-work-evidence-interop/`. The existing origin verifier, work-evidence profile and ANP SDK remain unchanged.

## Run

Use a recent Node.js 24 release with built-in `node:sqlite` and the existing project's installed `@awiki/anp-typescript-sdk` dependency. No additional packages, credentials, network services or paid dependencies are required.

From the repository root, run

```sh
cd experiments/anp-sdk-work-evidence-interop
npm ci --ignore-scripts
node --test atomic-receiver.test.mjs origin-binding.test.mjs pilot.test.mjs ../anp-work-evidence-pilot/profile.test.mjs
```

The original receiver suite passed 10/10 tests. After independent GPT-6.3 Astra review, the expanded suite and existing origin, transport and work-evidence suites passed 50/50 tests on Windows, Node.js 24.24.0 (2026-12-23; 13.44 seconds). The new receiver accounts for 14 of those test results, including the parent test.

The SQLite experimental warning may appear on supported Node versions. Tests generate ephemeral Ed25519 keys, a synthetic DID document, genuine SDK origin proofs and local temporary databases. Concurrency tests start independent Node processes and wait for both to load the receiver before releasing their inputs. Two crash tests deliberately exit without returning a response. The parent removes the temporary directory after testing.

## Caller contract

```js
import { receive } from './atomic-receiver.mjs';
import { encode, wire } from '../anp-work-evidence-pilot/profile.mjs';

const policyBytes = wire([
  trustedOriginPolicy,
  buyerId,
  buyerPublicPem,
  encode(independentlyExpectedBytes),
  validFrom,
  validUntil,
  revoked
]);
const receiptBytes = await receive(
  databasePath, policyBytes, buyerPrivatePem,
  packetBytes, artifactBytes, envelopeBytes, trustedUnixSeconds
);
```

`atomic-receiver.test.mjs` contains the complete executable fixture and caller example.

The database path, policy, clock and buyer signing key belong to the trusted local caller. Never obtain them from the submitted evidence. Use a dedicated persistent SQLite file on a local filesystem. The optional final fault argument is reserved for isolated subprocess tests and must never be exposed to evidence submitters.

The policy is a canonical profile JSON tuple. Its first member is exactly the independently provisioned origin policy consumed by `verifyOriginBinding`, including the DID document, sender and recipient, operation and message IDs, both attachment IDs and URIs, worker public PEM and complete expected execution statement. The expected execution includes the actual artifact manifest. Its criterion digest must independently match the locally supplied expected bytes. Provision these values through a trusted synthetic fixture, even for a deliberately failing work example.

Buyer and worker identities and Ed25519 keys must differ. Public PEMs use canonical Node SPKI export. The buyer private key uses a PEM string or Buffer. New decisions require a matching private key. Historical lookup authenticates the persisted signature with the independent buyer public pin and does not sign again.

Packet, execution envelope and policy are canonical UTF-8 JSON Buffers under the existing profile serialization. The artifact is a raw Buffer. Each input Buffer is limited to 1 MiB. Policy encoding overhead reduces the maximum embedded criterion size. All inputs are copied before asynchronous verification. Times are nonnegative safe integer Unix seconds. Mandate and proof intervals are half-open.

## Receipt format

The result is the exact canonical byte encoding of the profile's `[statement, signature]` envelope. The Ed25519-signed statement has these ordered fields.

| Index | Value |
|---|---|
| 0 | `anp-work-evidence/atomic-origin-receipt/v1` |
| 1 | Buyer ID |
| 2 | Sender DID |
| 3 | Operation ID |
| 4 | Task ID |
| 5 | Attempt |
| 6 | SHA-256 of exact packet bytes |
| 7 | SHA-256 of exact artifact bytes |
| 8 | SHA-256 of exact execution envelope bytes |
| 9 | SHA-256 of exact trusted policy bytes |
| 10 | Authenticated origin key ID |
| 11 | Authenticated origin nonce |
| 12 | Signed proof creation second |
| 13 | Signed proof expiration second |
| 14 | `accepted` or `rejected` |
| 15 | Historical verification second |

Digests use the profile's unpadded base64url encoding. The policy digest commits to the complete local configuration, including criterion bytes and validity. Changing serialization or any policy pin prevents exact recovery.

The existing verifier returns only `true`. Consequently the receiver reads the verified packet's signature input again using the SDK's `parseImSignatureInput`. It accepts exactly one of the SDK-style `signatureInput` or wire-style `signature_input` properties and rejects ambiguous representations. This relies on the installed SDK interpreting the same signature input consistently during verification and parsing. The receiver never extracts a nonce from message metadata or supplies a replacement nonce. This pilot restricts nonces to nonblank printable ASCII of at most 512 characters.

## Transaction and recovery

A single strict SQLite row persists the verified origin identifiers, all four digests, verification time and signed receipt. The operation primary key, unique task and unique sender/nonce pair enforce three independent fences. Both verdicts consume all three fences. Operation and task identifiers are global within the database. Nonces are scoped to the sender DID.

The receiver first reads a possible historical row and checks the request and policy digests. It verifies the original evidence at the saved verification second, checks the mandate at that second and authenticates every signed receipt field against the supplied evidence and pins. A saved timestamp later than the caller's clock is refused. Consequently an overlapping identical caller with an earlier clock sample can fail if a later timestamp commits first.

For fresh work the receiver verifies at the caller's current second. Only authentic, fully correlated work can receive a verdict. Exact equality with the independent criterion produces acceptance. A different authenticated artifact produces rejection. Malformed or untrusted evidence raises an error and earns no receipt.

After asynchronous verification, `BEGIN IMMEDIATE` serializes the final lookup and insertion. No asynchronous work occurs under the write lock. If a concurrent writer has inserted the operation, the receiver releases the lock and repeats historical verification when necessary. A matching historical row is authenticated again under the lock. A conflicting row fails closed. The buyer signs only inside the fresh insertion branch. Commit precedes returning receipt bytes.

The database uses `synchronous=FULL`, a five-second busy timeout and a durable journal mode. Connections are explicitly closed on normal and exceptional paths. The subprocess fault tests cover an exit after insertion before commit and an exit after commit before response. The former leaves no committed fences. The latter permits byte-identical recovery after expiry.

The process-race regressions exercise identical submissions and independent conflicts on operation, task and sender/nonce. They verify the surviving signed receipt, precise conflict outcome and historical recovery. The startup barrier permits concurrent scheduling but cannot force a particular SQLite lock interleaving.

The receipt-tampering regressions exercise damaged signatures, signatures from a different key, independently re-signed changes to each statement field and inconsistent stored nonce or verification time.

## Limitations and defects

- Historical recovery describes a previous decision. It grants no current mandate, authorization, execution permission or settlement right. A changed revocation flag or other policy change blocks matching recovery. Keep trusted historical policy snapshots separately if recovery is required.
- Exact byte equality is the only work criterion. There is no proof of meaning, quality, execution provenance beyond the signed statements, actual URI retrieval, delivery, payment or settlement.
- The pinned DID document and execution are trusted local inputs. The pilot performs no live DID resolution, revocation lookup, transport, clock synchronization or remote access. It relies on the existing verifier and installed SDK for proof verification.
- The signed verification second is a buyer assertion. There is no external timestamp authority. Freshness is evaluated at the supplied verification second, without a second clock sample at commit.
- SQLite provides local transactional durability subject to filesystem, hardware and SQLite guarantees. Process exit tests do not simulate power loss. Database deletion, rollback to an old backup, schema replacement or malicious administrative access can defeat persistent replay protection. Signed rows detect inconsistent evidence during authenticated recovery but cannot prove database completeness or protect unrelated fence lookups from database tampering.
- The task fence is deliberately permanent and global to the database. There is no retry-attempt authorization, expiry cleanup, key rotation, migration, distributed consensus or cross-database replay protection. A busy database can return an error requiring caller retry.
- The public API includes process-exit hooks solely to make the crash boundary testable. Remove those hooks before adapting this research code to any service.
