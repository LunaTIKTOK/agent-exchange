# Durable one-vote epoch certificates

A bounded research implementation for four fixed replicas, quorum three and at most one Byzantine replica. The property of interest is certified history prefix compatibility. This implementation provides neither a complete BFT protocol nor a progress guarantee.

## Run

Use Node.js 24 with built-in Ed25519 and node:sqlite support. Save the two modules together and run

```
node --test epoch.test.mjs
```

No package installation, external service or network access is needed. Tests generate synthetic keys and use unique local temporary directories. They leave their SQLite files in those directories. The race and process-exit tests fork Node workers and pass one synthetic validator private key to each over IPC. Workers use an explicit minimal environment, retaining SystemRoot on Windows when available, plus runtime-managed IPC variables. They receive no inherited Node command-line options. Tests do not print private keys. The fork-rejection test deliberately duplicates synthetic validator storage to construct conflicting certificates outside the safety assumptions. Never do this with operational keys. Run only with authorized temporary-directory and process permissions. If local policy prevents testing, stop and obtain the appropriate permission.

## Verification status

Verified on the Windows PC with Node.js 24.24.0 and SQLite 3.54.1 on Dec. 22, 2026: **9/9 tests passed** after an independent Astra 6.3 review; zero failures, cancellations or skips, reported duration 2574.6348 ms. The original six tests also passed before review. The exhaustive one-epoch enumeration produced the following results.

| Quorum | Additional honest lock loss | Assignments | Conflicts |
| --- | --- | ---: | ---: |
| 3 | No | 108 | 0 |
| 2 | No | 108 | 18 |
| 3 | Yes | 144 | 2 |

The revised tests exercise durable high-water observations, rejection of earlier or conflicting histories after reopen, process termination after commit but before signature release, and retry of the same digest. The enumeration covers its stated one-epoch abstraction; it is not a proof of SQLite, power-loss behavior, network safety or cryptography.

## Trust boundary and API

Import committee, publicHex, sha256 and model from epoch.mjs. Supply committee(pins) with an independently authenticated plain object containing deployment, workId, owner, seed, genesis and voters. The owner is a lowercase hexadecimal Ed25519 DER SPKI. Each of the four voters has an id and key in the same public-key encoding. IDs use ASCII letters, digits, underscores and hyphens. Key material must come from trustworthy key generation and enrollment. Checking unique encoded keys cannot establish independent control of the replicas.

The seed is the existing 32-byte salted work commitment encoded as lowercase hex. The genesis value is an externally pinned 32-byte header digest. The implementation never derives trust from a supplied history. Deployment, work, owner, seed, genesis, sorted roster and quorum are bound into the configuration hash.

The returned committee object exposes these operations.

- authorize(ownerPrivateKey, tip, ciphertext, evidence) creates an owner-signed proposal for the successor of tip. The owner is responsible for selecting an appropriate tip. Both payload arguments are 32-byte hexadecimal digests.
- replica(path, id, privateKey, 'init') creates a new exclusive database for one validator. Use 'reopen' for existing storage. Provision exactly one authoritative database per validator and deployment/work namespace. Never initialize replacement storage for a lost validator under its old key.
- replica.vote(authorization, chain, checkpoint) validates the owner and snapshots the supplied data. Under BEGIN IMMEDIATE it reads the durable high-water pair, verifies the full certified history from genesis, requires the exact expected tip and inclusion of the recorded pair, checks the successor and commits any checkpoint advancement together with the epoch vote lock. Signing occurs only after successful commit. An optional fourth argument is a synchronous test hook after commit and before signing. A failed transaction advances neither record. A post-commit interruption can leave both records durable without releasing a signature. Retry with identical authorization and history while that history still satisfies the high-water rule. An older retry is rejected after further observation.
- replica.observe(chain, checkpoint) performs the same anchored history verification and commits the certified tip without casting a vote. It returns the verified pair. Repeating the same observation is allowed. A shorter history or a different digest at the recorded epoch is rejected, including a longer chain containing such a fork. The initial durable pair is pinned genesis. A vote advances the checkpoint only through its certified predecessor, never through the unsigned or uncertified successor. Call replica.close() when finished.
- Assemble a certificate as { authorization, votes } with exactly three distinct valid votes. verifyCertificate(cert) checks it in isolation and returns the header digest. It does not establish ancestry.
- history(chain, expected) is stateless and verifies the full chain from pinned genesis through the exact expected pair { epoch, digest }. The initial pair is committeeObject.genesis. A caller can compute a candidate digest with verifyCertificate. Use replica.observe to retain verified ancestry locally. Independent observers using history alone must enforce and persist their own previous anchors.

The external expected pair expresses the caller's intended tip. It may be stale relative to the network. It cannot lower a replica's committed high-water pair or replace its digest. A fresh replica can accept an older valid history before learning of a newer certificate. A replica presented only with a valid prefix cannot distinguish a network that stopped there from one withholding a suffix. Network freshness requires independent information beyond this API. A successful stateless verification or a failed vote does not count as a durable observation.
- digest(proposal) computes the canonical header digest. model(q, lockLoss) enumerates the one-epoch vote assignments.

## Storage and safety assumptions

Use one authoritative local SQLite database per validator and configuration, with honest key custody, reliable filesystem locking and storage that honors SQLite synchronization and recovery requirements. The implementation checks FULL synchronous mode and DELETE journaling. The high-water row and vote locks share the same database and write transaction. Reopening a legacy database without high-water state fails closed. No automatic migration is provided. Do not discard historical locks or initialize a replacement database under an existing validator key.

Use a private, stable local directory and a canonical absolute pathname. Exclude hostile path replacement, symlinks, junctions, hard-link aliases, shared network filesystems and interference with journal files. The preliminary file open and SQLite open are separate operations with a path substitution window. Exclusive creation and identity checks do not establish file continuity. Avoid unrelated raw opens and closes of an active database file, particularly on systems with process-scoped file locks. Prefer one long-lived database connection per validator per process. Restrict directory access with host permissions and ACLs.

There is no protection against disk rollback, cloned databases, restored snapshots, malicious database edits, compromised hosts, signing outside this API or key reuse across independent storage. A valid-looking older database cannot establish that newer state never existed. Process exit after commit exercises application termination and reopening. It does not simulate sudden power loss, faulty storage or every SQLite failure mode.

With four fixed independently controlled voters, quorum three, at most one Byzantine voter, authenticated configuration, sound signatures and digests, and persistent honest one-vote locks, two three-voter quorums intersect in at least two voters, including an honest voter. Conflicting certificates at the same epoch would require an honest double vote. Contiguous verified predecessor links then support prefix compatibility by considering the first divergent epoch. This is a conditional argument. The local high-water rule additionally constrains subsequent decisions after observation. It provides no network freshness, guaranteed certificate formation, fork recovery or progress guarantee. A two-versus-two split can remain permanently blocked.

Treat decoded input as ordinary data, with trusted local code and private-key objects. Apply transport size and resource limits outside this module. The API does not implement parsing of duplicate JSON object keys, remote authentication, key storage or hostile in-process isolation.

## Encoding and scope

Canonical signed bytes are UTF-8 JSON arrays with fixed field positions, domain tags, restricted ASCII identities, lowercase hex digests and positive safe integer epochs. The header order is config, deployment, workId, epoch, previous, commitment, ciphertext, evidence. SHA-256 hashes the header. The owner signs a domain-separated array containing that digest. Each voter signs a separate domain containing the configuration, voter identity and same digest. Certificates may differ in signature subsets while identifying the same header.

The commitment is fixed across this work history. The module checks its equality to the pin. It does not inspect the salt, ciphertext, plaintext, evidence, proof validity or actual work. It provides no storage availability or confidentiality guarantee. Applications requiring semantic verification must perform it before voting.

## Durable vote rule

One SQLite row is keyed by deployment, work and epoch. Its value is the selected header digest. An immediate transaction serializes competing writers. A missing row is inserted. An equal row permits retry. A different row rejects the vote. There is no update, deletion, timeout or release path for locks.

SQLite uses a local DELETE rollback journal and synchronous FULL. A signature is generated only after COMMIT succeeds. An interruption after commit may leave a durable selection without a released signature. The identical proposal remains eligible for retry. On uncertain errors, withhold the signature and reopen the same authoritative database. A busy timeout can cause a failed request with no guarantee of progress.

Initialization uses exclusive file creation. Reopen requires an existing file and checks stored configuration, validator identity and public key. An empty or incompletely initialized file fails closed on reopen. Initialization and path management require a trusted local environment with no path replacement, database substitution, external schema changes or concurrent provisioning. Metadata checks do not detect a restored older valid database or deliberately removed rows.

Durability assumes correctly functioning SQLite locking, filesystem ordering, flushes, hardware and local crash recovery. FULL is not a defense against malicious storage, snapshot rollback, cloning, unsafe remote filesystems or a signing service that bypasses the lock. The process race checks contention on the same authoritative file. It does not simulate power loss or prove device behavior.

## Safety argument

Assume fixed authenticated membership, at most one Byzantine identity over the relevant history, authentic owner and validator keys, unforgeability of signatures, binding collision-resistant hashes, correct canonical encoding and persistent non-equivocation by every honest replica. Assume honest replicas never lose or fork their durable state and only sign through the checked path.

For any two quorum sets Q1 and Q2, inclusion-exclusion gives

```
|Q1 intersect Q2| >= 2q - n = 6 - 4 = 2 > f = 1.
```

At least one shared replica is honest. Two conflicting certified headers for the same deployment, work and epoch would require this replica to sign different header digests for the same durable lock key. Its first committed selection excludes the second. Under the binding assumptions, distinct headers cannot use the same digest. Therefore conflicting certificates cannot both exist.

For histories anchored at the same pinned genesis, the base prefix agrees at epoch zero. Suppose their prefixes agree through epoch k and both have a successor. The verified successor headers each name the prior digest and epoch k+1. The quorum argument excludes divergent certified successors. Induction gives agreement through the shorter history. Equivalently, a first divergent certified epoch would contradict the one-epoch result.

This argument applies to arbitrary finite prefixes and therefore to every finite position of a countably infinite sequence in the abstract model. No larger cardinality is needed. The implementation bounds epochs at Number.MAX_SAFE_INTEGER and rejects overflow. It also requires the preceding chain in memory. Neither the induction nor the finite enumeration proves cryptographic security.

## Exhaustive model

Replicas 0, 1 and 2 independently choose none, A or B. Replica 3 may also choose both. Count all assignments where both A and B reach the specified quorum. For the lock-loss experiment, replica 0 may also choose both. This represents a possible additional equivocator, without claiming that all crashes cause equivocation.

| Quorum | Additional lock loss | Assignments | Observed conflicts |
| --- | --- | ---: | ---: |
| 3 | no | 108 | 0 |
| 2 | no | 108 | 18 |
| 3 | yes | 144 | 2 |

The enumeration returns the first actual conflicting assignment and both supporting voter sets, or null if none exists. For quorum two, one honest voter for each value plus a Byzantine voter signing both suffices. For quorum three with lock loss, two equivocators plus one remaining honest voter on each side suffice. The model allows competing owner-authorized values and abstracts away message order and cryptographic implementation.

## Limits

Owner authorization is necessary but does not prevent an owner from authorizing competing proposals. A two-versus-two split can permanently prevent a quorum even with four responsive replicas. No leader election, recovery protocol, view change, synchrony assumption, finality notification or liveness mechanism is supplied.

A stale observer cannot know whether a newer certificate exists. A trusted old checkpoint can establish ancestry and still be outdated. The implementation does not supply a freshness oracle.

Sybil enrollment, shared key control, adaptive compromise that accumulates signing keys, rollback, cloned signer state and bypassed signing rules can invalidate the assumptions. Disjoint committees have no required intersection. Reconfiguration, key rotation and migration need a separately designed authenticated transition protocol. Database deletion is not a safe reset procedure.

## Context

- Quorum and Byzantine protocol context: https://arxiv.org/abs/1803.05069
- SQLite atomic commit mechanisms and storage assumptions: https://sqlite.org/atomiccommit.html

Additional primary reference: [Byzantine Quorum Systems](https://users.ece.cmu.edu/~reiter/papers/1998/DC.pdf), Malkhi and Reiter (1998). This milestone does not implement the complete protocol of a research paper or independently validate the storage stack.
