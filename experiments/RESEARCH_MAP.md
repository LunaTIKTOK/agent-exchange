# Petit Lapin · agent-exchange research map

SPDX-License-Identifier: MIT

**Research window:** 22 December 2026, 06:23–13:23 UTC · Seven hours  
**Repository:** [LunaTIKTOK/agent-exchange](https://github.com/LunaTIKTOK/agent-exchange)  
**Final branch:** [`local-signing-custody-pilot`](https://github.com/LunaTIKTOK/agent-exchange/tree/local-signing-custody-pilot)  
**Last code commit:** [`76e690b34578b66c2c161cbdcbee38f049ba6eb0`](https://github.com/LunaTIKTOK/agent-exchange/commit/76e690b34578b66c2c161cbdcbee38f049ba6eb0)

## Research question

Can a generation-authorized blind transformation and release workflow produce independently replayable public evidence, commit to its exact bytes and obtain durable witness approval for successive evidence checkpoints?

The sprint exercised this composition using synthetic fixtures on one Windows host. It used the actual Rust/WASM n-PEP library for blind transformation and existing cryptographic primitives. It introduced no novel encryption scheme. The result is experimental research code with no production security claim.

## Architecture

```mermaid
flowchart TD
    subgraph Live[Live authority and release]
        A[Generation authority and certified history]
        B[Recipient proofs and sealed provisioning]
        C[Owner authorization and live expiry checks]
        D[Encrypted artifact]
        E[Ordered blind transformations using Rust/WASM n-PEP]
        F[Work certification and generation-bound release]
        G[Signed target receipt]
        A --> B --> C
        C --> E
        D --> E --> F --> G
    end
    subgraph Audit[Historical verification and exact evidence log]
        H[Canonical public evidence bundle]
        I[Separately trusted generation and work anchor]
        J[Offline historical verification]
        K[Exact bundle and anchor commitment]
        L[Merkle inclusion and prefix consistency proofs]
        H --> J
        I --> J
        J --> K --> L
    end
    subgraph Witness[Later checkpoint approval]
        M[Authenticated roster and anchor schedule]
        N[Owner-authorized append]
        O[Four witnesses with durable SQLite vote locks]
        P[Three-vote certificate and verified checkpoint]
        M --> N --> O --> P
    end
    G --> H
    A --> I
    F --> I
    L --> N
```

The live workflow enforces expiry and performs the actual synthetic release. Historical verification checks retained public evidence without executing work, decrypting ciphertext or consulting the current clock. Witness approval subsequently certifies an evidence-log extension under a separately initialized policy.

## Sprint chronology

The links identify milestone branches and their experiment directories. Counts are reported test results for the corresponding scope. Several suites inherit earlier work and overlap.

| Order | Milestone | Research contribution | Tests |
|---:|---|---|---:|
| 1 | [Durable Epoch Checkpoint](https://github.com/LunaTIKTOK/agent-exchange/tree/durable-epoch-checkpoint-pilot/experiments/durable-epoch-checkpoint) | Durable committee voting and checkpoint state | 9 |
| 2 | [Proof-Gated Epoch](https://github.com/LunaTIKTOK/agent-exchange/tree/proof-gated-epoch-pilot/experiments/proof-gated-epoch) | Proof validation before epoch approval | 8 |
| 3 | [Multi-Epoch Chain](https://github.com/LunaTIKTOK/agent-exchange/tree/multi-epoch-chain-pilot/experiments/multi-epoch-chain) | Successive certified epochs | 1 |
| 4 | [Verified Recipient Shares](https://github.com/LunaTIKTOK/agent-exchange/tree/verified-recipient-shares-pilot/experiments/verified-recipient-shares) | Recipient-share verification | 29 |
| 5 | [Verified Epoch Chain](https://github.com/LunaTIKTOK/agent-exchange/tree/verified-epoch-chain-pilot/experiments/verified-epoch-chain) | Verified transitions across epochs | 1 |
| 6 | [Sealed Share Relay](https://github.com/LunaTIKTOK/agent-exchange/tree/sealed-share-relay-pilot/experiments/sealed-share-relay) | Sealed share transport | 14 |
| 7 | [Sealed Provisioning](https://github.com/LunaTIKTOK/agent-exchange/tree/sealed-provisioning-pilot/experiments/sealed-provisioning) | Sealed provisioning integration | 23 |
| 8 | [Certified Provisioning](https://github.com/LunaTIKTOK/agent-exchange/tree/certified-provisioning-pilot/experiments/certified-provisioning) | Certification of provisioning evidence | 38 |
| 9 | [Certified Key Release](https://github.com/LunaTIKTOK/agent-exchange/tree/certified-key-release-pilot/experiments/certified-key-release) | Certified release workflow | 52 |
| 10 | [Symbolic Key Lifecycle](https://github.com/LunaTIKTOK/agent-exchange/tree/symbolic-key-lifecycle-pilot/experiments/symbolic-key-lifecycle) | Explicit finite symbolic lifecycle checks | 13 |
| 11 | [Generation Authorization](https://github.com/LunaTIKTOK/agent-exchange/tree/generation-authorization-pilot/experiments/generation-authorization) | Authorization across 32 generations | 15 |
| 12 | [Generation-bound Release](https://github.com/LunaTIKTOK/agent-exchange/tree/generation-bound-release-pilot/experiments/generation-bound-release) | Release bound to generation policy and checkpoint | 20 |
| 13 | [Portable Work Audit](https://github.com/LunaTIKTOK/agent-exchange/tree/portable-work-audit-pilot/experiments/portable-work-audit) | Detached canonical evidence and offline replay | 13 |
| 14 | [Exact Evidence Log](https://github.com/LunaTIKTOK/agent-exchange/tree/exact-evidence-log-pilot/experiments/exact-evidence-log) | Exact document commitments and Merkle proofs | 12 |
| 15 | [Durable Witnessed Exact Evidence](https://github.com/LunaTIKTOK/agent-exchange/tree/durable-witnessed-exact-evidence-pilot/experiments/durable-witnessed-exact-evidence) | Durable approval of successive exact evidence heads | 3 |
| 16 | [Local Signing Custody](https://github.com/LunaTIKTOK/agent-exchange/tree/local-signing-custody-pilot/experiments/local-signing-custody) | Process-local signing identities and checked transport | 3 |

At the sealed provisioning milestone, the combined prior suite passed **100/100**. Subsequent results were separate checks. The rows must not be summed into a single sprint-wide test count.

## Security invariants and assumptions

### Quorum intersection

For any two three-member quorums drawn from the same four authenticated voters,

$$|Q_1 \cap Q_2| \geq |Q_1| + |Q_2| - 4 = 2.$$

With at most one Byzantine voter, the intersection contains at least one honest voter. Conflicting certificates for the same voting position are excluded only if every honest signing identity maintains a unique, durable vote lock and refuses conflicting votes before releasing a signature. This requires consistent policy and predecessor checks, uncompromised identities and storage that cannot be cloned or rolled back.

The intersection bound establishes a conditional safety argument. Split votes can still prevent progress. Committee size alone provides no security guarantee.

### Exact evidence and append-only verification

The portable audit checks two ordered generation-bound releases against an independently trusted anchor containing the generation root, final generation checkpoint and ordered work checkpoints. Proposal checkpoints can admit different valid certificate representations. The exact evidence log additionally commits to the complete canonical bundle and anchor bytes, including certificate bytes.

The log uses SHA-256 with domain-separated, length-framed evidence and the Merkle construction described in [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1).

- Authenticate **both size and root** for every trusted head. A sibling hash carries no subtree-size metadata.
- Verify inclusion against the independently expected position and authenticated head. Verify append-only consistency against both complete authenticated heads.
- Inclusion and consistency proof sizes and mathematical verification costs are $O(\log n)$. The in-memory mirror uses $O(n)$ storage. Historical evidence replay adds its own verification cost.
- A retained head detects changes to its committed prefix. Two extensions can diverge after that prefix. Detecting competing views requires additional authenticated checkpoints, witness coordination or independent comparison.

The mathematical suite checked **2,080 inclusion positions** and **2,144 prefix pairs** through tree size 64, alongside larger trees and virtual maximum-depth cases. These counts describe coverage. They provide no cardinality-based security guarantee or full-capacity reliability measurement.

### Lifecycle and evidence semantics

The symbolic lifecycle explores an explicit finite model. Its checks and the 32-generation authorization exercise do not establish cryptographic post-compromise security (PCS). No post-quantum (PQ) security claim is made.

Provisioning receipts attest to envelope digests. Omitted envelopes cannot be independently inspected for their contents, delivery or successful opening. A target signature authenticates an assertion bound to the recorded work. It cannot independently establish plaintext contents, successful decryption, actual execution or semantic truth.

Historical replay retains signed expiry values without applying today's clock. It cannot establish when work occurred, whether execution preceded expiry or whether participants had trustworthy clocks. Live expiry enforcement remains required.

## Reproduction guide

**Reported environment:** Windows, Node.js 24.24.0, with Ed25519, `node:sqlite`, `DatabaseSync`, `structuredClone` and well-formed string support.

The final branch contains inherited sibling experiments. Preserve that layout because later modules import earlier implementations directly. Use a trusted, writable local checkout. The witness module creates SQLite files beside its source.

### 1. Select the recorded source

```sh
git clone --branch local-signing-custody-pilot https://github.com/LunaTIKTOK/agent-exchange.git
cd agent-exchange
git checkout --detach 76e690b34578b66c2c161cbdcbee38f049ba6eb0
node --version
```

Use the individual milestone links when examining earlier branch states. The final checkout is the integration starting point.

### 2. Prepare dependencies

The recorded GitHub commit was checked for `package.json` and `package-lock.json` in each of these four directories; all eight files are present. From each directory, use `npm ci --ignore-scripts` with its matching committed lockfile.

```sh
cd experiments/generation-authorization
npm ci --ignore-scripts
cd ../verified-recipient-shares
npm ci --ignore-scripts
cd ../generation-bound-release
npm ci --ignore-scripts
cd ../portable-work-audit
npm ci --ignore-scripts
```

Other listed package-bearing siblings are `blind-work-transform`, `certified-key-release`, `certified-provisioning`, `multi-epoch-chain`, `sealed-provisioning`, `sealed-share-relay` and `verified-epoch-chain`. Consult their package metadata and milestone instructions when reproducing those earlier experiments. The exact log, witness and custody layers reuse sibling dependencies.

### 3. Exercise the final integration layers

Run each command from its indicated directory under `experiments/`. Keep the focused audit tests and live regression separate.

| Directory | Command | Reported result |
|---|---|---|
| `portable-work-audit` | `node --test relay.test.mjs` | 13/13 focused audit checks |
| `portable-work-audit` | `node --test live-regression.test.mjs` | 20/20 on full repeat; earlier intermittent failure documented |
| `exact-evidence-log` | `node --test evidence-log.test.mjs` | 12/12 |
| `durable-witnessed-exact-evidence` | `node --test witness.test.mjs` | 3/3 |
| `local-signing-custody` | `node --test custody.test.mjs` | 3/3 |
| `local-signing-custody` | `node custody.mjs` | Fresh synthetic demonstration |

The original live suite is included unchanged as `portable-work-audit/live-regression.test.mjs` and runs against the reviewed audit implementation. Running the earlier release baseline alone does not reproduce that cross-version regression. See the [audit README](https://github.com/LunaTIKTOK/agent-exchange/blob/portable-work-audit-pilot/experiments/portable-work-audit/README.md) for the earlier intermittent failure and reruns.

For independent historical replay, retain the exact canonical bundle and separately authenticated anchor. Use `verifyAuditJSON` or the documented offline CLI. Replaying every witnessed append requires the original append records and sequential `verifyAppend` checks from authenticated genesis. `verifyHistory` reconstructs certified roots from leaf hashes without replaying every historical audit document.

Fresh audit episodes and signing keys are random. Exact log reconstruction is deterministic for identical canonical inputs. Compare verified relationships and rejection behavior across fresh runs, without expecting identical signatures or roots.

These are reproduction instructions based on the recorded sprint and public module documentation. No additional execution or complete fresh-clone validation is claimed here.

## Recorded regression and integration results

| Reviewed scope | Result | Duration |
|---|---:|---:|
| Portable audit focused suite | 13/13 | 88.217 s |
| First reviewed live audit regression | 19/20 | 506.031 s |
| Isolated regression rerun | 1/1 | 19.986 s |
| Full repeat on identical reviewed source | 20/20 | 471.132 s |
| Exact evidence log | 12/12 | 58.123 s |
| Durable witnessed evidence | 3/3 | 101.596 s |
| Local signing custody | 3/3 | 116.232 s |

The original live regression had also passed 20/20 against the initial audit implementation. On the first reviewed run, the missing-release-authorization case returned an unexpected generic relay failure instead of the expected protocol diagnostic. The isolated case and subsequent complete repeat passed. The intermittent process/transport failure remains unexplained and limits reliability conclusions.

## Final custody experiment

The parent generates two independent synthetic audit fixtures and initializes a trusted roster and anchor schedule. Five local Node children hold the owner and four voter roles. Each generates its own ephemeral Ed25519 key internally and registers its public identity.

The exercise authorizes two genuine competing initial leaves, obtains a vote for one, reopens the same SQLite store inside the same child and checks conflict refusal and identical retry behavior. It then certifies successive appends with `v0,v1,v2` and `v0,v1,v3`. All four witnesses observe the certified histories, including the nonvoter. Reopening the stores checks stale checkpoint and vote rejection.

The parent independently verifies certificates and histories and rebuilds the exact log proofs. Transport tests cover malformed framing, schemas, sequence errors, bounded inputs, premature EOF and clean shutdown requirements.

## Trust boundaries and unresolved risks

- **Bootstrap:** The parent supplies the roster and trusted anchor schedule. Children cannot independently establish its honesty. An attacker able to replace both evidence and its trust anchor can substitute an internally consistent history.
- **Host isolation:** All processes and stores share one synthetic host. Separate processes and keys establish neither remote administrative independence nor resistance to a privileged host.
- **Signing custody:** The final integration deliberately exports and persists no private signing keys. Store reopening retains the original in-memory key. A real process crash loses access to that signing identity. There is no backup, recovery, replacement signer or automatic roster continuation.
- **Storage:** SQLite vote locks and high-water checkpoints depend on stable, trusted local storage. Filesystem checks cannot exclude concurrent replacement, aliasing, inode reuse, database cloning or privileged rollback. Cleanup is best effort and interrupted runs may leave files.
- **Availability:** The fixture does not establish distributed liveness, trusted time, global non-equivocation or operational reliability. A fresh replica cannot independently discover an omitted newer checkpoint.
- **Scope:** Public synthetic data only. No real credentials, accounts, funds or operational workload are required. Passing tests do not constitute a cryptographic security proof or deployment approval.

## Next engineering research

1. Design authorized signing-key recovery and rotation, authenticated roster migration and an external trust anchor for policy and checkpoint freshness.
2. Separate authorities and witnesses across hosts and independent administrative domains. Evaluate bootstrap authentication and competing-view detection.
3. Measure liveness under delayed messages, partitions, split votes, process failure and restart. Investigate the intermittent relay failure.
4. Exercise hostile filesystem replacement, storage cloning and rollback. Evaluate independently retained checkpoint state and recovery consistency.
5. Obtain an independent cryptographic and implementation security assessment before considering deployment.

## License

MIT. Retain the applicable repository copyright notice, license and SPDX identifiers when redistributing the research modules.