# Bound observation worker

SPDX-License-Identifier: MIT

This offline synthetic research bridge connects the existing cognitive kernel, ANP atomic receiver and signed origin verifier. The underlying pilots remain unchanged.

## Run on Windows

Use Node.js 24 with the repository dependencies for the cognitive kernel, portable work audit and ANP SDK interoperability pilots, including `@awiki/anp-typescript-sdk` and built-in `node:sqlite`.

Place these three files in `experiments/anp-sdk-work-evidence-interop`. Run from the repository root in PowerShell.

```powershell
node --test --test-concurrency=1 experiments/anp-sdk-work-evidence-interop/bound-worker.test.mjs
```

Execution is pending an actual PC run. SDK compatibility, fixture execution and runtime remain unverified. The tests call the SDK directly, generate ephemeral keys, use temporary SQLite files and share a synthetic audit fixture.

## Owner integration

```js
import { openBoundKernel, observationArtifact } from './bound-worker.mjs';

const policies = new Map();
const kernel = openBoundKernel({
  path: 'observations.sqlite',
  trustedAnchorText: anchor,
  lookupPolicy: taskId => policies.get(taskId),
  clock: () => Math.floor(Date.now() / 1000)
});

// The owner retains kernel.owner, kernel.close and policies.
const worker = kernel.worker;
const proposals = worker.propose();
// Independently provision policy and obtain a buyer receipt before submission.
const outcome = await worker.submit({ packet, artifact, envelope, receipt, bundle });
```

The application supplies the trusted anchor, goals, policies and evidence. The test fixture illustrates issuance.

Provision the exact seven-element receiver policy Buffer independently for each task. The origin object pins the DID document, endpoints, attachment roles, worker public PEM and expected execution. The remaining elements specify buyer identity, canonical buyer public PEM, encoded criterion bytes, mandate start, exclusive end and revocation flag. Retain trusted policy records across restarts.

For the synthetic reference of 42 ms, construct `observationArtifact(expectedMeasurement, bundle)` using the independently established measurement and expected audit bytes. Never derive trust pins or criteria from worker submissions. The separate buyer receiver holds the signing key and issues receipts through `receive`.

## Exact binding

The canonical UTF-8 JSON artifact is

```text
["cognitive-extension/anp-observation/v1", measurement, bundleDigest]
```

Measurement fields follow kernel order `taskId`, `goalId`, `version`, `specDigest`, `metric`, `unit`, `value`. The bundle digest is unpadded base64url SHA-256 of the exact UTF-8 string bytes, including whitespace. The kernel separately verifies its evidence digest.

The bridge snapshots input buffers, authenticates the 16-element receipt against the pinned buyer key, requires acceptance and exact criterion equality, and revalidates the origin packet, artifact and execution envelope at the signed verification second. It compares the complete statement reconstructed from policy pins, four byte digests and SDK-parsed signature metadata.

## Policy and recovery

The trusted clock and policy lookup must be local, synchronous, pure and non-reentrant. Use whole Unix seconds. Both the receipt verification second and current use must satisfy the unrevoked mandate `[start, end)`. Future receipts fail. Origin validity is checked at the receipt second, subject to additional installed SDK checks.

The bridge compares policy bytes before and after asynchronous origin verification, inside the synchronous kernel acceptance callback for fresh decisions, and before returning. Missing, revoked, expired or changed policy at these checkpoints fails closed. Equality checks cannot detect a transient policy change followed by restoration of identical bytes. Policy storage and SQLite do not share a transaction.

The kernel retains goal revision, range, audit anchor and evidence uniqueness checks. Its exact historical match path skips the acceptance callback. Every successful bridge submission still verifies the supplied buyer receipt independently.

| Returned field | Meaning |
| --- | --- |
| `accepted` | Kernel decision, potentially historical |
| `proof: 'VERIFIED'` | Kernel audit verification status |
| `buyer_receipt_verified: true` | This submission verified the supplied buyer receipt |
| `kernel_decision: 'evaluated'` | This submission ran the kernel acceptance callback |
| `kernel_decision: 'historical-match'` | An existing kernel outcome matched the measurement and evidence digest |
| `kernel_decision: 'kernel-history-only'` | Owner history read without buyer receipt verification |

Every non-null owner history outcome carries `buyer_receipt_verified: false`. This means the history read performed no receipt verification. The database does not establish whether the original decision involved a buyer. Legacy permissive decisions remain visible and can consume evidence or suppress proposals. A matching submission cannot retroactively establish their provenance.

A policy change after commitment can cause submission to return an error despite a stored outcome. Inspect owner history to determine kernel state. Retain the original submission and trusted policy separately for revalidation when allowed. Expired or revoked mandates block replay. Receiver receipt recovery alone cannot establish current eligibility or kernel commitment.

## Scope

A permissive kernel can accept 41 with the same synthetic audit used for 42. Independent buyer acceptance binds the exact supplied observation and bundle to a local criterion. It cannot establish semantic truth. An incorrect trusted reference can approve an incorrect observation.

The owner, runtime, policy storage, clock, anchor and database integrity are trusted. Inputs are ordinary data without hostile executable proxies or shared-memory races. Keep raw kernel and database access private. The frozen worker exposes only `propose` and `submit`.

Receiver and kernel transactions are separate. Receiver acceptance can survive failed kernel submission. Evidence consumption is scoped to one kernel database. No distributed exactly-once guarantee, authority, payment authorization or settlement follows.

The regression suite includes SDK-backed issuance, synthetic audit verification, receipt mutations, time bounds, legacy history, policy changes during both verification stages, replay, restart, goal changes and competing evidence consumption.

## Verified PC test result

Node 24.24.0 on Windows, real pinned ANP SDK 0.9.5 and existing synthetic audit verifier: 8/8 tests passed in 25.129 seconds. The first implementation passed its initial six tests; the expanded review suite passed five of eight before the provenance fix. A subsequent fixture-isolation error was corrected before the final run. No external operator or live deployment was tested.
