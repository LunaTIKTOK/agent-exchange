# Owner taste learning pilot

MIT licensed. Copyright 2026 taste-learning contributors.

An isolated Node.js 24.24 ESM pilot using built-in `node:sqlite`. No new dependencies, network service, model API or kernel modification are required. The real integration test uses the existing adjacent Agent Work dependencies.

## Boundary

The trusted owner opens a dedicated local SQLite database and retains the pilot object. Give the agent only the result of `wrapWorker(kernel.worker)`.

```js
import { openTasteLearning } from './taste-learning.mjs';

const pilot = openTasteLearning({
  path: tasteDatabasePath,
  manualWeights: { quality: 1, speed: 3, clarity: 2 }
});

const agentWorker = pilot.wrapWorker(kernel.worker);
```

Use a distinct, owner-designated database path. Never point this at the kernel database or an unrelated existing database. SQLite may create its normal journal and locking files alongside the designated database. `:memory:` is supported for ephemeral use. URI filenames are rejected. Paths are trusted owner input, not a filesystem sandbox.

The module does not read credentials, environment variables or unrelated files. It makes no external calls. Its only kernel operations are forwarding `propose` and the existing `submit` method when invoked. It never calls `setGoal`, `setTaste`, or an acceptance verifier itself. It cannot initiate payments or grant authority.

The wrapper exposes only `propose` and bound `submit`. Same-process capability isolation assumes the agent cannot independently access the owner object, import arbitrary privileged modules, inspect process memory or open the database. This is not an adversarial JavaScript sandbox.

## Owner labels

```js
const first = pilot.owner.compare({
  id: 'observation-1',
  left: 'quality',
  right: 'speed',
  label: 'left'
});

pilot.owner.compare({
  id: 'correction-1',
  left: 'quality',
  right: 'speed',
  label: 'right',
  supersedes: first.id
});

console.log(pilot.owner.history());
console.log(pilot.owner.inspect('quality'));
```

Labels are `left`, `right` or `tie`. A new ID without `supersedes` is an independent observation, including repeated comparisons of the same tags. The owner is responsible for ensuring these are genuine independent judgments. A revision must name the exact current ID of an observation chain and compare the same unordered pair. Reversing left and right is supported. A chain cannot branch. IDs cannot be reused, including superseded IDs.

The database assigns increasing sequence numbers inside SQLite write transactions. Each row records the original chain ID, canonical ordered tags `a` and `b`, signed outcome and optional predecessor. A positive sign favors `a`, a negative sign favors `b`, and zero records a tie. Historical rows remain intact. Database triggers reject ordinary updates and deletes. These controls do not protect against an administrator modifying the database or schema directly.

Tags are case-sensitive ASCII identifiers of 1–64 characters. IDs allow 1–96 characters. Both begin with an alphanumeric character and otherwise allow alphanumerics, underscores, dots, colons and hyphens. The pilot bounds label history at 100,000 rows including revisions and observed tags at 256. Manual weights have a separate maximum of 256 entries and must be finite numbers between -1000 and 1000 inclusive.

## Ranking

Only `proposal.criterion.metric` is a feature. Descriptions, task IDs, evidence, amounts, units and goal thresholds are excluded from training.

The model uses a regularized signed comparison average. Each active judgment contributes +1 to the preferred tag and -1 to the other, or zero to both for an explicit tie. The score is the signed sum divided by the observation count plus two. Scores remain bounded between -1 and 1. Each judgment has bounded influence. A correction replaces the contribution of its predecessor when computing the current model.

`inspect(tag)` returns `score`, `evidence` and `status`. An unseen tag is `unknown`. One or two observations produce `low-evidence`. Three or more produce `familiar`. This threshold is a simple evidence heuristic. Scores are preference indices, not probabilities or calibrated confidence intervals. Repeated ties increase evidence while contributing zero preference.

The wrapper calls the original `worker.propose(32)` once per request. It sorts contiguous runs of familiar tags by descending score, preserving original order for equal scores. Unknown, invalid and low-evidence tags remain in their original positions and act as barriers. Familiar proposals cannot cross those barriers. This deliberately conservative rule avoids changing the original relative order of any comparison involving an uncertain tag.

The returned array contains the original proposal references. The wrapper does not edit, clone, filter, deduplicate or manufacture proposal payloads. It applies the requested limit after ranking, defaulting to eight and accepting integers from zero through 32. Both synchronous and promise-returning kernel proposals are supported. Submission arguments, return values and receiver are forwarded unchanged.

Ranking is restricted to the kernel's existing shortlist of at most 32 proposals. Goals outside that subset cannot be recovered or promoted. The kernel remains responsible for eligibility, versions, acceptance, authority and payment flags. The wrapper assumes the public kernel honors its stated contract.

## Chronological synthetic evaluation

Supply the fixed manual baseline when creating a database, before any labels exist. The baseline is persisted and cannot be replaced through the API. Reopening may omit it or supply identical weights. The baseline is independent of the kernel's current manual taste settings.

```js
const cutoff = pilot.owner.history().at(-1)?.seq ?? 0;
// Append explicitly synthetic held-out judgments after recording the cutoff.
const report = pilot.owner.evaluateSynthetic(cutoff);
console.log(report);
pilot.close();
```

Use a separate synthetic database for evaluation. The function labels its report synthetic-only and cannot independently establish the provenance of owner-entered observations. It does not persist a cutoff or prevent a caller from selecting one retrospectively. Choose the cutoff and manual weights before examining held-out outcomes.

Training reconstructs the latest revision of every observation as of the exact sequence cutoff. The model is frozen for the entire test interval. Held-out cases are independent original observations after the cutoff. Later corrections are excluded from evaluation, including corrections to held-out cases. They cannot rewrite historical training data or test targets. Their count is reported separately. Live ranking uses all current observations, so it can differ from the historical evaluation model.

The manual predictor compares fixed weights and abstains for missing or equal weights. The learned predictor abstains for unfamiliar tags or equal scores. An explicit owner tie has no directional winner. Neither an abstention nor a directional prediction on an owner tie earns correctness credit. Coverage counts directional predictions divided by all cases. Accuracy counts correct predictions divided by all cases, including abstentions. Covered accuracy uses directional predictions as its denominator. Undefined ratios are returned as `null`.

The synthetic improvement test deliberately supplies a manual baseline favoring speed and generated observations favoring quality. In the executed fixture, learned accuracy was 10/12 versus 0/12 manually, with 11/12 coverage for both. This illustrates adaptation to a programmed preference. It provides no evidence of improvement on human labels, unseen populations or realistic owner behavior. There are no true human labels in this pilot. Pair frequency, opponent selection, inconsistent judgments and changing preferences can bias the simple sign model. It does not estimate opponent strength or preference drift.

## Tests

Install the existing adjacent Agent Work dependencies as described in their READMEs. Run the suite with Node.js 24.24 from the directory containing both modules.

```sh
node --test taste-learning.test.mjs
```

The standard suite uses in-memory SQLite, a contract-shaped worker fixture and the actual adjacent cognitive kernel and Agent Work verifier. It exercises inserts and revisions, replay rejection, malformed inputs, isolation, stable ranking, bounded proposal limits, forwarding, abstentions and chronological leakage prevention.

The persistence test is opt-in because it needs permission to create a database file. Set `TASTE_TEST_DB` to a fresh disposable owner-designated SQLite path. The test leaves the database in place and refuses to append if it already contains observations.

```sh
TASTE_TEST_DB=./taste-restart-test.sqlite node --test taste-learning.test.mjs
```

On PowerShell, set `$env:TASTE_TEST_DB` before running the same Node command.

The actual integration test runs automatically using `runAudit()` and `serializeAudit(fixture.bundle, fixture.anchor)`, and the real work verifier and `openKernel`. It changes attention order through four synthetic owner choices and reverses those choices with append-only corrections. The independent kernel predicate rejects a plausible but wrong measurement (41), before and after ranking is reversed, and accepts the correct value (42). The underlying task payloads and authority flags are unchanged.

On Windows Node 24.24.0, the expanded independently reviewed suite with a fresh restart database passed 14/16 before the fixes (accessor labels and sparse proposal lists failed), then **16/16** in 19.99 seconds after correction. No service was contacted. The two defects were reproduced and corrected; no real human preference or external adoption has been measured.

## Operational limitations

The implementation refits from stored history on demand and is intended for a compact local experiment. It does not provide encryption, cryptographic audit protection, database recovery tooling, concurrency beyond SQLite transactions, background training, telemetry, automatic goal editing or automatic task submission. Close the pilot when finished. Keep owner labels private and separate from kernel state.

## MIT License

Copyright (c) 2026 taste-learning contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
