# Certified Key Release — symbolic lifecycle verification

This offline demonstration studies a possible future recovery policy for Certified Key Release. It separates three questions.

1. How do symbolic labels persist across generation boundaries?
2. When does a proposed two-party replacement rule classify a generation pair as fresh?
3. Does a separate, ordinary AES-GCM authenticated roundtrip work?

The first two questions concern policy semantics. The third checks a standard library operation. None establishes a recovery protocol, cryptographic continuity, or a security guarantee.

## Run locally

Requires Node.js 20 or newer. No external packages are required.

```sh
node --test model.test.mjs
```

The demonstration uses fixed test cases and deterministic symbolic counts. The separate encryption test obtains fresh randomness from Node's built-in cryptographic library. There is no application-level file access, network access, command-line input parsing, environment configuration, key logging, or persistent storage. The references below are documentation links only.

## Scope and interface

| Function | Result |
|---|---|
| `summarize()` | Exhaustive six-epoch counts for all three policies, using exact small Numbers |
| `countHistories(policy, epochs)` | Exact BigInt counts using dynamic programming |
| `staticClosedForm(epochs)` | Independent BigInt inclusion-exclusion counts for static retention |
| `freshnessExamples()` | Five fixed Boolean policy examples |

The counting functions accept only bounded in-process parameters. Policy names must be primitive strings exactly equal to `static`, `simultaneous`, or `staggered`. Epoch counts must be primitive Number integers from 1 through 128 inclusive. Invalid policies raise `TypeError`. Invalid epoch counts raise `RangeError`. No coercion, custom policy definitions, schedules, or external data sources are accepted.

BigInt counts remain exact beyond `Number.MAX_SAFE_INTEGER`. Consumers that need JSON serialization should convert count values to decimal strings explicitly.

## Symbolic semantics

There are two parties, A and B. Each has a current symbolic generation and a Boolean label. Both labels are initially false.

A history of length n is a word in `{none, A, B}ⁿ`. Each epoch receives exactly one symbol. The symbol `none` represents no labeled event, so **at most one labeled event occurs per epoch**. A label is an abstract bookkeeping marker. It carries no key material and represents no cryptographic operation.

At each epoch, perform the following steps in order.

1. Apply any scheduled replacement before processing the symbol.
2. Clear the labels of replaced generations and retain the others.
3. Set the label indicated by the symbol, if any.
4. Record whether both current labels are true.

`everBoth` is a sticky historical flag. Once true, it remains true even when subsequent replacement clears one or both current labels. `neverBoth` denotes the complementary class of histories.

A context change alone leaves both generation labels unchanged.

## Fixed policies

Epochs are numbered starting at 1. There is no replacement before epoch 1.

| Policy | Replacement before epoch t, for t ≥ 2 |
|---|---|
| Static | Neither generation |
| Simultaneous | Both generations |
| Staggered | A when t is even, B when t is odd |

The staggered schedule therefore begins with replacement of A before epoch 2 and B before epoch 3.

## Exhaustive six-epoch result

Every six-symbol history has a unique six-digit base-three representation, including leading zero digits. The exhaustive implementation processes the least significant digit first. This is a bijection between integers from 0 through 728 and the 729 histories.

| Policy | Total | everBoth | neverBoth |
|---|---:|---:|---:|
| Static | 729 | 602 | 127 |
| Simultaneous | 729 | 0 | 729 |
| Staggered | 729 | 281 | 448 |

These are combinatorial counts. Dividing by `3ⁿ` gives a probability only under a uniform distribution over length-n histories. Independent, uniformly distributed symbols are one way to obtain that distribution. The model assigns no empirical event frequencies, dependence structure, or operational risk estimates.

## Independent static count by inclusion-exclusion

Under static retention, both labels have coincided by the end of a history exactly when both A and B occur somewhere in that history.

Let U be the set of all length-n histories. Let X contain histories with no A and Y contain histories with no B.

- `|U| = 3ⁿ`.
- `|X| = 2ⁿ`, since only `none` and B are available.
- `|Y| = 2ⁿ`, since only `none` and A are available.
- `|X ∩ Y| = 1`, since the all-`none` history is unique.

By inclusion-exclusion,

```text
neverBoth(n) = |X ∪ Y|
             = 2 × 2ⁿ − 1
             = 2ⁿ⁺¹ − 1

everBoth(n)  = 3ⁿ − 2ⁿ⁺¹ + 1
```

At n = 6 this gives 127 and 602 respectively. The closed-form function uses no transition simulation or enumeration.

Under simultaneous replacement, every epoch begins with both labels clear. The single-event assumption then implies `everBoth(n) = 0` and `neverBoth(n) = 3ⁿ` for every positive n.

## Arbitrary-prefix invariant

Fix any policy and any finite admissible history. For each party P and prefix length k ≥ 1, let `g_P(k)` be the first epoch of P's current generation after processing that prefix. It equals 1 if P has never been replaced, otherwise it is the most recent epoch at whose beginning P was replaced.

For every prefix of length k, the following statements hold.

1. For k ≥ 1, P's current label is true exactly when some epoch j with `g_P(k) ≤ j ≤ k` carries symbol P.
2. The historical flag is true exactly when some completed epoch i with `1 ≤ i ≤ k` had both current labels true immediately after its symbol was applied.

**Base case.** At the empty prefix both labels and the historical flag are false. No symbol has occurred and no completed epoch exists. The current-generation intervals are empty.

**Inductive step.** Assume the statements hold for an arbitrary prefix of length k. Append any admissible symbol at epoch `t = k + 1`.

For each party P, consider its status before the new symbol is applied.

- If P is replaced, its new generation begins at t and its label is cleared. No symbol has yet occurred in that generation.
- If P is retained, its generation start is unchanged and its previous label already describes precisely the occurrences in that generation through k.
- For the first epoch, the initial generation begins at 1 with an empty preceding interval.

Applying the symbol takes the Boolean OR of the retained label and the proposition that the symbol equals P. This extends the occurrence statement through t, including the replacement epoch itself.

The historical flag becomes the OR of its previous value and the conjunction of the two updated current labels. By the induction hypothesis, this is exactly the existence of a completed epoch with coincident labels in the extended prefix.

The prefix and appended symbol were arbitrary. Induction therefore establishes both statements for every admissible finite prefix. The implementation restricts counting to 128 epochs, while the invariant itself follows from the transition rules for arbitrary finite lengths.

## Exact dynamic programming

The dynamic program groups histories by the abstract state `(a, b, h)`, where a and b are the current labels and h is the historical flag. Three bits encode at most eight states. The state `(1, 1, 0)` is unreachable because coincident current labels immediately set h.

Let `D_k(s)` count length-k prefixes ending in state s. Initially,

```text
D_0((0, 0, 0)) = 1
D_0(s)          = 0 for every other state
```

Let `T_t(s, x)` apply the policy's retention rule at epoch t, then the symbol x, then the historical update. For every target state q,

```text
D_t(q) = Σ_s Σ_{x ∈ {none,A,B}} D_{t−1}(s) · [T_t(s,x) = q]
```

Here `[condition]` equals 1 when the condition holds and 0 otherwise. Distinct symbols that reach the same target contribute separately.

**Counting proof.** The initial table counts the unique empty history. Assume the table counts every length-k history exactly once in its terminal state. Every length-`k + 1` history has a unique length-k prefix and final symbol. The recurrence extends that prefix by that symbol exactly once and adds its contribution to the unique resulting state. Thus the next table counts every extended history exactly once.

Summing over all states yields `3ⁿ`. Summing states with h true gives `everBoth`. Summing states with h false gives `neverBoth`.

The implementation uses two eight-element tables and at most 24 transition contributions per epoch. It performs O(n) BigInt arithmetic operations and retains a constant number of BigInt counters. Counter bit lengths grow linearly with n, so this arithmetic-operation bound does not imply constant bit cost per addition.

The exhaustive implementation uses Boolean variables and base-three schedule decoding. The dynamic program uses bit masks and weighted state transitions. The static closed form uses only integer exponentiation and arithmetic. These distinct implementations provide cross-checks while sharing the stated mathematical assumptions.

## Additional consistency properties

For every policy, each history already classified as `everBoth` has three extensions that retain that classification. Consequently,

```text
everBoth(n + 1) ≥ 3 × everBoth(n)
```

Every staggered history with coincident labels contains occurrences of both A and B. The same history therefore qualifies under static retention. For n ≥ 2, a history beginning with B then A and continuing with `none` qualifies under staggered retention. A history beginning with A then B and continuing with `none` qualifies under static retention only. Hence for n ≥ 2,

```text
0 = simultaneous.everBoth
  < staggered.everBoth
  < static.everBoth
```

The tests check these properties, exact partitions, the static formula across all supported lengths, agreement with six-epoch enumeration, large BigInt results, and strict parameter validation.

## Certified Key Release and future recovery policy

A future Certified Key Release design could require evidence that both parties independently established replacement generations relative to a designated baseline before authorizing a subsequent release.

The demonstration represents that proposed rule by the predicate

```text
fresh = independentlyReplacedA AND independentlyReplacedB
```

| Example | Fresh under this rule |
|---|---|
| Unchanged generations | No |
| Context change only | No |
| Only A replaced | No |
| Only B replaced | No |
| Both independently replaced | Yes |

Independent replacement is an assumed property of the example inputs. The predicate cannot establish independence, validate certificates, authenticate participants, or verify that previous material was erased. The freshness examples are separate from the historical label counts.

A future design would need to specify the evidence required for release, the baseline against which replacement is evaluated, the treatment of incomplete updates and rollback, and the authorization rules for historical records. Whether historical data remains accessible after replacement is a separate design decision requiring an explicit mechanism and security review.

This demonstration makes no claim that replacement preserves an existing secret, transfers access to historical ciphertext, revokes previously issued material, or provides cryptographic continuity.

## Proactive secret sharing and related work

[Herzberg, Jarecki, Krawczyk and Yung, *Proactive Secret Sharing or: How to Cope With Perpetual Leakage*, CRYPTO 1995](https://www.cs.cornell.edu/courses/cs754/2001fa/339.PDF) introduces proactive renewal of secret shares while preserving the underlying shared secret under the protocol's assumptions.

Generating an independent new AES key changes the encryption key. It does not by itself refresh shares of an existing secret or preserve access to ciphertext encrypted under a previous key.

[The n-PEP paper, Section 6](https://jobdoesburg.nl/docs/n-PEP-STM2026.pdf) provides related context for reasoning about the security properties of a distributed cryptographic architecture. Its protocol-specific arguments require their own definitions and assumptions.

Neither proactive secret sharing nor n-PEP is implemented here. The two-party Boolean model does not inherit the security properties of either construction.

## Ordinary encryption smoke test

The separate test generates one fresh random 256-bit AES key and one fresh 96-bit IV. It encrypts a fixed synthetic message with AES-256-GCM, obtains the authentication tag, performs authenticated decryption with the same key, and checks equality with the original message.

The test performs no cross-key experiment, recovery operation, or compromise simulation. The key buffer is overwritten in a `finally` block as best-effort cleanup. This cannot guarantee erasure of copies held by the runtime or native cryptographic library.

## Limitations and verification status

- The symbolic model contains no real keys, secret shares, derivation, reconstruction, or recovery procedure.
- The single-event restriction excludes simultaneous labeled events within an epoch.
- Exhaustive enumeration covers six epochs. Dynamic programming covers lengths 1 through 128 inclusive.
- Agreement among counting methods supports implementation consistency under the specified assumptions. It does not establish those assumptions in a deployed system.
- The model omits distributed coordination, partial failures, rollback, retained copies, certificate validation, and secure-erasure guarantees.
- Neither freshness nor absence of coincident labels establishes confidentiality, forward secrecy, post-compromise security, or recoverability.
- On Dec. 22, 2026, the reviewed suite passed 13/13 tests on Windows using Node.js 24.24.0 in 0.454 seconds. Exact enumeration and BigInt DP agreed, and the independent static formula matched every tested length through 128. The initial design and review used GPT-6.3 Astra. The model is symbolic, not an implementation of proactive cryptography.
