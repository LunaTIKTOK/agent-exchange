# Human Cognitive Extension
**Petit Lapin · local research pilot · MIT**

A persistent cognitive loop: human intent → missing evidence → bounded task proposal → independent measurement check → durable outcome. Taste is a separate, revisable input to attention, not a substitute for truth or consent.

## Run locally

This experiment belongs beside the existing `agent-work-mcp` and `portable-work-audit` modules in this branch. Install the adjacent modules' locked dependencies following their READMEs. No new packages are required by this kernel. From this directory, use Node 24.24:

```sh
node --test kernel.test.mjs
```

The test exercises the actual Agent Work verifier and public synthetic audit fixture; no service is contacted, no funds move, and no private user data is used. On Windows Node 24.24.0, the independently reviewed regression suite went from 6/17 passing on the initial implementation to 17/17 after correction (37.7 seconds).

## Model

| Layer | This implementation |
| --- | --- |
| Intent | Owner-authored immutable goal versions and revocation |
| Taste | Append-only preference corrections, ranking weights, examples |
| Attention | Deterministic proposals for missing observations |
| Evidence | Existing encrypted-work verifier and owner-pinned digest |
| Judgment | Independently supplied acceptance predicate and exact numeric criterion |
| Memory | Atomic SQLite history, consistent across reopening |
| Authority | Always false; no execution or payments |

Only an accepted measurement closes a pending task. A rejection leaves it available for correction. Each accepted evidence digest is consumed once per database; identical retries of the active task return the accepted receipt. Conflicting submissions, stale versions, revoked tasks, tampered proofs, and an already consumed digest cannot create a second accepted outcome. Owner predicate failures roll back. Taste corrections survive restart, and only the latest weight ranks proposals.

```js
import { openKernel } from './kernel.mjs';
import { createVerifier } from '../agent-work-mcp/verifier.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';

const fixture = await runAudit();
const { bundle, anchor } = serializeAudit(fixture.bundle, fixture.anchor);
const proof = createVerifier(anchor)(bundle);
if (proof.status !== 'VERIFIED') throw new Error('Unexpected fixture');

const kernel = openKernel({
  path: ':memory:',
  trustedAnchorText: anchor,
  // Synthetic independent test oracle, not proof from the measurement itself.
  accept: (goal, result) => goal.id === 'response' && result.value === 42
});
try {
  const { owner, worker } = kernel;
  owner.setGoal({
    id: 'response', version: 1, description: 'Observe synthetic response time',
    criterion: { metric: 'latency', unit: 'ms', min: 40, max: 45 },
    expectedDigest: proof.evidence_digest
  });
  owner.setTaste({ tag: 'latency', weight: 20, examples: ['Prefer responsive interactions'] });

  const [task] = worker.propose(1);
  const { taskId, goalId, version, specDigest, criterion: { metric, unit } } = task;
  const observation = { taskId, goalId, version, specDigest, metric, unit, value: 42 };
  console.log(await worker.submit(observation, bundle));
  console.log(owner.history('response'));
  console.log(owner.taste('latency'));
} finally {
  kernel.close();
}
```

## Trust and limits

The owner retains initialization, the SQLite file, trusted anchor, exact expected evidence digest, acceptance predicate and owner interface. The observation producer receives only the worker interface. This is an application boundary within one trusted process, not a sandbox for hostile JavaScript or an independently administered distributed system. Database-local uniqueness is not global finality or tamper protection. The acceptance predicate must be independently trusted, synchronous, pure and non-reentrant, and must establish the observation using independently authenticated information rather than plausibility alone.

The proof verifies the encrypted-work protocol against an independent pin. It **does not** establish that an arbitrary measurement is true, that the proof commits the task or result, or that a payment or action is authorized. An accepted record represents the local owner's judgment at that time. The synthetic fixture is intentionally not an attestation of the numeric measurement. A future version needs a separately authenticated, exact task/result commitment and independent verifier. No authority is granted by any proposal, evidence digest, taste or receipt.

Examples are inert and are not instructions. Taste is explicitly supplied by the human, not inferred automatically by a model. Weights rank the latest goals by metric; the latest correction supersedes earlier weights without hiding the history. It does not alter evidence, the criterion, the goal, or authorization. Proposals are bounded and read-only; there is no continuous autonomous loop, external execution, model training, or production deployment. Rejected experimental results are returned to the caller but not persisted by this first kernel. The owner may create a new goal version after a rejection. Raw encrypted-work bundles are not stored: retain them separately if replay is needed. A migration from the unreleased initial prototype preserves the previous taste entry as revision one and permits correction of legacy rejections; duplicate accepted evidence fails the migration atomically.

## Next research milestone

Bind independently signed observation data to the exact goal/task/measurement, then learn the human's developing taste from explicit pairwise choices and correction history, with independent evaluation. Expose the worker interface to real agent runtimes under an operator-owned mandate without granting new permissions. Measure cross-process recovery, actual independent reproduction and utility before claiming a production cognitive extension.
