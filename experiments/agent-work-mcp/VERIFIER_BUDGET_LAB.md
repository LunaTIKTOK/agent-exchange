# Bounded verifier work — defensive economics experiment

This is a synthetic offline extension of the existing adaptive crypto and portable work verification research. It does not change the main branch or the existing verifier.

## Reproduce

From this branch, with Node 24 and the repository's pinned dependencies installed, run:

```sh
node experiments/agent-work-mcp/verifier-budget-lab.mjs
```

The script generates one synthetic work fixture, validates the independently pinned verifier receipt and a deliberately changed signature, runs deterministic budget assertions and reports its measurements as JSON. No live service, credentials, wallet or customer data is needed.

## Invariant

For one trusted owner retaining a single instance with cap \(C\) per construction-anchored half-open monotonic window, each admitted synchronous verifier call reserves one unit before invocation. A rejection or exception never refunds it. Therefore at most \(C\) invocations start in each observed window. A clock rollback fails closed until the high-water mark is reached. Exhaustion is checked before the full-string UTF-8 scans and before invoking the verifier.

This is a local invocation bound, not cryptographic proof or an absolute CPU, aggregate byte, or distributed quota. A request can consume capacity; valid work can be denied. Unexhausted malformed input may still incur bounded per-input scans. The process owner must control instance lifetime and supply a trustworthy monotonic clock and synchronous verifier. Windows permit bursts across boundaries, and the budget is not durable across restarts. Admission is not authorization or proof of truth.

## Observations

One Windows Node v24.24.0 run, 12 sequential observations per path, nearest-rank p50/p95. The measured cap was 24 calls in a frozen synthetic window, not 24 real-time calls per second. All assertions passed and exactly 50 real verifier invocations occurred, including two correctness controls. Unit: wall-clock **microseconds**.

| Path | p50 | p95 |
|---|---:|---:|
| Direct valid verification | 740,380 | 844,538 |
| Budgeted valid verification | 844,909 | 877,661 |
| Direct tampered verification | 431,962 | 903,071 |
| Budgeted tampered verification | 447,483 | 483,788 |
| Empty input rejected | 0.6 | 2.4 |
| Exhausted capacity, valid-shaped proof rejected | 1.1 | 5.7 |

The exhausted path invoked the verifier zero times. This demonstrates a cost-saving admission boundary in this fixture, but the sequential timing comparison does **not** isolate admission overhead: CPU scheduling, JIT, process activity and measurement overhead may differ. Twelve samples make p95 the maximum observed sample. Adaptive selection p50 was 41.8 us for classical and 26.0 us for hybrid policy evaluation; one policy extension took 375.5 us. These are policy computations, **not** TLS handshake or key exchange benchmarks.

Conditional compartment arithmetic in the script illustrates that separate independent compartments can require multiple independent compromises if all are required; a shared dependency can collapse that advantage to one. The example units are hypothetical, not measured attack costs.

The next step is to test an authenticated, durable capacity and key-epoch policy under controlled process interruptions and common-mode failure, with real cryptographic operation timings and fair admission for legitimate requests. No conclusion that real attackers pay more than defenders follows from this experiment.

Source SHA-256: `c0b1a56d32e21fd822df688cc280bfcdd536b2b2c91c61497e20bc75d55bc299`.
