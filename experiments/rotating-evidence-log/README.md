# Rotating Evidence Log

Synthetic, same-host integration of Portable Work Audit, Exact Evidence Log and authenticated roster transitions. The three sibling modules remain unchanged. This experiment adds no cryptographic primitive, encryption scheme, network service or deployment.

## Reproduce on Windows with Node 24

Place these files in `experiments/rotating-evidence-log/`. Keep the sibling directories `portable-work-audit`, `exact-evidence-log` and `roster-transition` alongside it. Install the existing sibling dependencies using their repository instructions.

From the repository root in PowerShell run

    node --version
    node --test --test-concurrency=1 experiments/rotating-evidence-log/rotating-log.test.mjs

Use Node 24 with `node:sqlite` available. The test entry point generates exactly two sequential `runAudit()` fixtures in one shared `before` hook. It serializes both through `serializeAudit` and independently computes their validated evidence hashes. Subsequent signing and verification deliberately repeat evidence verification, without regenerating audits. The tests use temporary local SQLite databases and ephemeral Ed25519 keys.

**Execution status** — Initial suite: 4/4 passed on Windows with Node 24.24.0 (78.923 seconds). Following independent Astra 6.3 review, the strengthened suite passed 4/4 (137.203 seconds), including both actual audit fixtures and exact replay. No memory measurement or independent-host deployment was attempted.

## Trusted bootstrap

Provision `createRotatingLog(trustedPolicy)` with an independently authenticated, immutable canonical JSON string encoding `[initialFour, enrolled, anchors]`.

- `initialFour` contains exactly four strictly sorted, distinct lowercase Ed25519 public-key IDs.
- `enrolled` contains 4–64 strictly sorted distinct IDs, including every initial member and every permissible future voter. Enrollment must independently establish properly generated keys and their intended custody. A threshold of signatures cannot enroll the fourth member.
- `anchors` contains 1–16 exact canonical anchor strings in append order. Each string is bounded to 1 MiB. The policy wire is bounded to 8 MiB. Repeated anchors are allowed, while duplicate evidence leaves are rejected.

The policy is static for the entire experiment. The test harness provisions it from synthetic fixtures before opening any signer. A verifier must obtain its policy independently of the supplied evidence and roster history. The existing audit verifier supplies work-certificate owner verification within this scope. There is no additional owner-authorization protocol.

The constructor checks JSON encoding of every anchor. Semantic validation of an anchor against an actual audit occurs at its scheduled position through `evidenceHash`. An unusable future anchor can block progress.

## Commitment and replay

Let `J` be JavaScript `JSON.stringify` and `H(d,v)` be SHA-256 of the UTF-8 bytes of `PetitLapin/rotating-evidence-log/v1/` followed by the domain `d`, one NUL byte and `J(v)`, encoded as lowercase hexadecimal.

    P = H('policy', parsedPolicy)
    D(size, root) = H('commitment', [P, size, root])
    genesis = J([D(0, emptyTreeRoot), initialFour])

The empty root and subsequent roots come directly from `createHashTree`. Each append admits exactly one `evidenceHash(bundleText, anchors[position])`. The existing evidence module verifies the actual audit and commits to exact bundle and anchor bytes. Its tree rejects duplicate leaves. The roster digest at each append equals `D(size, root)`. Rotation preserves digest, root, size and height while changing the authenticated roster head and generation.

The two independent history wires are

- `history` — the existing canonical roster certificate array, bounded to 1 MiB and 256 transitions.
- `evidence` — a canonical array of exact serialized audit bundle strings, bounded to 8 MiB including JSON escaping. Each individual audit remains subject to the evidence module's 1 MiB document limit.

Every verification and signing path replays the existing roster verifier from trusted genesis to the independently supplied checkpoint, then reconstructs the tree and checks every intermediate commitment and height. Each append consumes one bundle. Rotations consume none. Missing and extra bundles fail. The wrapper accepts no externally supplied leaf hash, root, digest or candidate anchor as evidence.

## Public entry points

All policy, request, certificate and history wires are primitive strings. Returned state summaries and their key arrays are frozen.

- `log.startHead` is the genesis checkpoint derived from the trusted policy. Initial history and evidence are both `'[]'`.
- `log.verify(history, evidence, expectedHead)` returns the checked roster state plus `size` and `root`.
- `log.propose(history, evidence, expectedHead, request)` returns the canonical roster proposal string computed from validated evidence.
- `log.openSigner(absoluteDatabasePath, privateKey)` returns only `old`, `fresh` and `close`. The trusted parent retains key and path custody.
- `signer.old(history, evidence, expectedHead, request)` validates history and candidate before calling the unchanged `Voter.signOld`. Append and rotation use its same committed SQLite lock.
- `signer.fresh(history, evidence, expectedHead, request)` validates inherited history and the rotation before invoking the existing `proveNew` possession vote.
- `log.advance(history, evidence, expectedHead, request, certificate)` checks exact proposal equality and delegates certificate verification to `extend`. It returns `{history, evidence, state}` for the validated successor.

Requests are exactly `JSON.stringify(['append', serialized.bundle])` or `JSON.stringify(['rotate', sortedNewFour])`. Vote results are canonical JSON strings. Parse each vote, sort each role's array by voter ID, and encode the certificate as `[parsedProposal, oldVotes, newVotes]`. Appends require an empty new-vote array. Rotations require independent old and new 3-of-4 quorums and disjoint adjacent committees.

The caller must separately retain a trusted monotonic checkpoint. Advance it only after accepting a validated successor. Coordinate persistence of the checkpoint and both wires externally. Never compute `expectedHead` from an untrusted history for verification. A stale checkpoint paired with its matching stale history still verifies. The signer database records old votes by parent, generation and height. It does not track the latest accepted head. An exact historic vote can be reproduced, and an unused historic slot can still be signed if the trusted parent supplies a stale checkpoint. The parent must enforce current-head selection on every signing and advancement call. A historic signature cannot authorize a different proposal. Equivalent valid quorum subsets may certify the same proposal head, as specified by the existing roster module.

## Safety and limits

At the first divergent parent, both conflicting successors require old quorums from the same four-member committee. Two sets of at least three members intersect in at least `3 + 3 - 4 = 2` members. With at most one Byzantine member at that parent, at least one shared member is honest. Its durable lock permits only one proposal for that parent, generation and height, across both operation kinds. Under the existing signature and hash assumptions, this prevents both conflicting successors from obtaining valid old certificates. New possession votes do not replace old authority.

This argument requires honest voters to retain and use one durable, non-rollback SQLite database per key across restarts. The parent must prevent alternate signing paths, database replacement, key cloning and rollback. The wrapper is an API boundary inside a trusted process. It does not isolate a malicious process that already controls the keys. The adversarial certificate test deliberately uses synthetic parent-held keys outside the wrapper to demonstrate rejection of a roster-valid false commitment.

Split partial locks can prevent progress. Two unavailable members can prevent a quorum. There is no automatic recovery, key recovery, cross-host coordination, production custody, encrypted storage or external checkpoint service. The test suite exercises the public wrapper entry points and the unchanged sibling APIs. Its four cases cover real append–rotate–append replay, policy and wire rejection, durable lock conflicts in both orders, and a signed false evidence commitment.