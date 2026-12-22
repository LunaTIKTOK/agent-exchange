# Generation Authorization for Certified Key Release

A bounded, authenticated control-plane experiment for joint enrollment of two proxy identities with history-relative public-value non-repetition. A successful verification establishes a certified sequence of public registrations relative to an authenticated root and an independently trusted checkpoint.

The experiment performs no encryption, decryption, rekeying, recovery, share issuance or key release. It has no network interface and uses synthetic test identities.

## Verification status

On Dec. 22, 2026, the independently reviewed full suite passed 15/15 tests on Windows Node.js 24.24.0 (213.16 seconds), using the pinned dependencies below. The complete 32-generation boundary test passed in 191.63 seconds; repeated historical verification is intentionally costly in this bounded pilot. The implementation and separate source review used GPT-6.3 Astra. This is functional synthetic verification, not a third-party security audit or a cryptographic proof.

## Environment

The reported test environment uses Node.js 24.24.0 with built-in `node:sqlite`, the unchanged sibling `../durable-epoch-checkpoint/epoch.mjs`, `@noble/curves@2.5.2` and its dependency `@noble/hashes@2.5.1`. The supplied lockfile pins both packages and records MIT licenses and integrity values. Preserve these exact versions for reproducibility. The additional dependency supplies public-point validation beyond DER parsing. No dependency installation is performed here.

Place the generation files in a directory adjacent to `durable-epoch-checkpoint`. Run the following command from that directory in an environment with a trusted, isolated temporary directory.

```sh
node --test generation.test.mjs
```

Every fixture uses `mkdtempSync` and separate SQLite databases. Tests close handles and retain fixtures. Repeated runs consume storage. The suite generates keys in memory and contains no key-printing calls.

## Fixed policy

| Parameter | Value |
| --- | --- |
| Domain | `astra.certified-key-release.generation.v1` |
| Deployment | `astra-certified-key-release-local-v1` |
| Work | `generation-authorization-pilot-v1` |
| Owner | One authenticated Ed25519 SPKI |
| Validators | Four authenticated Ed25519 SPKIs, `v0` through `v3` |
| Quorum | Exactly three distinct validators |
| Proxy roles | `p0`, `p1` |
| History bound | 32 generations |
| Signing identities | Canonical Ed25519 SPKI DER, lowercase hex |
| Transport identities | Canonical X25519 SPKI DER, lowercase hex |
| Public labels, challenge and context | 32 bytes each, lowercase hex |

`generation(root)` snapshots the authenticated owner and validator roster. Validator ordering is normalized by identifier. The root policy hash commits to the fixed domain, deployment, work, owner, ordered roster, quorum and history bound. A separate domain-separated hash derives genesis from that policy.

The existing committee receives the policy hash as its immutable seed. Its configuration additionally binds the committee's own configuration format. A generation cannot change the root policy, owner or validator membership.

## Public representation

Every manifest contains exactly the following fields in canonical reconstruction order.

```text
domain, deployment, workId, owner, policy,
generation, previous, context, challenge, p0, p1
```

Each registration contains exactly `role`, `label`, `signing` and `transport`. The role must match its enclosing manifest position. Both labels, both signing keys and both transport keys must be fresh relative to their applicable history. Signing keys must also differ from every root signing identity. Contexts and challenges cannot repeat within their respective histories.

The transport check requires canonical SPKI, interprets the 32 coordinate bytes as an unsigned little-endian integer, requires `u < p` and excludes `u = p - 1`. It uses the Montgomery-to-Edwards map `y = (u - 1)/(u + 1)` from [RFC 7748 §4.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-4.1), strict Edwards decoding, identity exclusion and a torsion-free check. The two possible Edwards signs have the same subgroup membership. This registration policy intentionally accepts a narrower population than general X25519 input processing. It performs no key agreement and establishes no transport private-key possession.

The implementation accepts ordinary in-process data records and dense arrays. It rejects extra fields, accessors, proxies, sparse arrays, nonstandard prototypes and malformed primitive values. Canonical records are rebuilt from own data properties before signatures and hashes are evaluated. Returned manifests, candidates, votes and checkpoints are recursively frozen.

A future transport parser would also need frame limits and duplicate JSON-member rejection before object construction. The current interface receives JavaScript values and cannot identify duplicate members already discarded by a parser.

## Canonical bindings

Let `D` be the fixed domain. Let `H(tag, ...values)` mean lowercase hexadecimal SHA-256 over UTF-8 JSON encoding of `[D, tag, ...values]`. Records are reconstructed in fixed field order. Strings entering signed structures are checked against fixed values, canonical hex encodings or fixed role identifiers.

| Committee field | Generation meaning |
| --- | --- |
| `config` | Configuration from the unchanged committee |
| `deployment` | Fixed deployment |
| `workId` | Fixed pilot work |
| `epoch` | Sequential generation number |
| `previous` | Exact previous committee proposal digest |
| `commitment` | Immutable root policy hash |
| `ciphertext` | `H('manifest', manifest)` |
| `evidence` | `H('proofs', {p0, p1})` |

The inherited `ciphertext` field contains a public enrollment commitment. There is no ciphertext in this pilot. The evidence commitment covers the actual two full Ed25519 signatures in role order.

Proxy role `r` signs the UTF-8 JSON representation of `[D, 'possession', r, manifest]`. Each signature therefore covers the complete root binding, generation number, predecessor, context, challenge, both registrations and the signing role. A proof from another registration, challenge, position or generation fails verification.

The X25519 public registration is signed as part of the manifest. Only the Ed25519 private signing key demonstrates possession. No claim is made about possession of the corresponding X25519 private key.

## Interface and trust boundaries

| Operation | Behavior |
| --- | --- |
| `generation(root)` | Construct an independent verifier from authenticated stable public pins |
| `api.genesis` | Immutable epoch-zero checkpoint derived from the root |
| `api.prepare(chain, pin, data)` | Verify history and construct the next canonical manifest |
| `prove(privateKey, role, manifest)` | Produce one role-separated Ed25519 possession signature |
| `api.authorize(ownerKey, chain, pin, enrollment)` | Revalidate history and both proofs, then obtain committee authorization |
| `api.candidateTip(chain, pin, enrollment)` | Compute the proposal digest of a locally approved enrollment |
| `api.replica(path, id, key, mode)` | Open a durable validator using explicit `init` or `reopen` |
| `replica.vote(chain, pin, candidate)` | Validate full history, enrollment and exact proposal, then invoke durable voting |
| `replica.observe(chain, pin)` | Revalidate full packages before advancing durable high water |
| `api.verifyHistory(chain, pin)` | Independently verify every enrollment and certificate against an exact external pin |

The root shape is `{owner, voters}`. Each voter is `{id, key}`. Preparation data is `{context, challenge, p0, p1}`. An enrollment is `{manifest, proofs}`, with proofs shaped as `{p0, p1}`. An authorization candidate is `{enrollment, authorization}`. A certified history entry is `{enrollment, certificate}`, with the unchanged committee certificate format `{authorization, votes}`.

Every expected checkpoint has exactly `{epoch, digest}`. The checkpoint supplied to preparation, owner authorization and validator voting identifies the previously approved history. Recipient verification receives the independently trusted final checkpoint.

`candidateTip` is a construction helper for a trusted approval workflow. Computing it on an arbitrary received enrollment does not authenticate that enrollment or establish freshness. The recipient must obtain its expected checkpoint through an independently authenticated channel or trusted local state. Never construct that expectation from the received certificate chain.

## Transition procedure

1. Provision independent authenticated root pins to the owner, validators and recipient controller. Initialize the trusted checkpoint to the derived genesis.
2. Generate two fresh synthetic signing and transport key pairs, two fresh public labels, a setup context identifier and a challenge.
3. Construct the next manifest against the trusted predecessor. Each proxy reviews the entire intended enrollment and signs its role-specific possession message.
4. The owner independently verifies every historical package and certificate, requires the exact predecessor checkpoint and verifies both new possession signatures. Only then does it call `committee.authorize`.
5. Each validator independently reconstructs the manifest and evidence commitments, compares every candidate proposal field and passes the corresponding verified certificate history and predecessor tip to its durable replica.
6. The committee validates the owner signature, checks durable high water and commits its per-epoch vote lock before producing a signature.
7. Assemble exactly three distinct registered votes into a certificate. Deliver the full history of enrollment packages and certificates for independent verification against the approved final checkpoint.
8. Validators can observe the completed certified history to advance their durable checkpoint. A recipient's successful result is a public checkpoint only.

## Replay, restart and freshness

A manifest cannot be appended twice. Sequential numbering, exact predecessor linkage, historical identity exclusion and challenge uniqueness reject that operation. A skipped generation or mixed historical enrollment also fails.

The unchanged committee intentionally allows an identical vote retry for a previously locked proposal when its high-water condition still permits the predecessor. This provides idempotence. A different proposal at the same locked height fails, including after reopening the existing SQLite file. Once a validator observes a later certified checkpoint, a history omitting that checkpoint fails its durable check.

A correctly certified historical prefix remains historically valid with its matching pin. A caller falsely presenting that old pin as current can obtain successful stateless verification and construct or authorize another candidate against the old prefix. A verifier supplied with an independently authenticated newer pin rejects that prefix. A durable validator also rejects histories omitting its persisted high-water checkpoint. Neither mechanism discovers an unknown newer checkpoint. Establishing currentness requires an independent newest anchor or an equivalent trusted freshness mechanism. The pilot supplies no clock, freshness oracle or network synchronization mechanism.

Different valid three-voter subsets may certify the same proposal digest. The checkpoint identifies the proposal and consequently its enrollment and evidence commitments. It does not select a particular serialization of the voter subset.

## Conditional first-divergence argument

Assume a common authenticated root, four fixed validator identities, at most one Byzantine validator throughout the relevant history, authentic signatures, collision-resistant commitments, correct verification and durable non-equivocation by every honest validator. Assume honest voting keys remain bound to their single persistent replica state.

**Base case.** All accepted histories begin at the same policy-derived genesis. There is exactly one accepted height-zero digest under these fixed pins.

**Inductive hypothesis.** Two accepted histories agree in their proposal digests and committed enrollment contents through height `k`.

**Inductive step.** Suppose both histories extend to height `k + 1` and first diverge there. Both proposals point to the same accepted predecessor and use the same deployment, work and height. Their respective signer sets `A` and `B` each contain three distinct members of a four-member roster.

```text
|A ∩ B| ≥ |A| + |B| − 4 = 2
```

At most one intersecting member is Byzantine. At least one honest validator must therefore have signed both proposals. That validator commits a unique digest lock for the deployment, work and height before signing. Its durable implementation rejects a different digest at that height. Two different certified proposal digests contradict this assumption.

If proposal digests agree while the committed manifest or proof contents differ, a collision in the applicable canonical commitments would be required. Distinct valid voter subsets for an identical proposal do not constitute a divergence.

Thus any two accepted histories agree throughout their overlapping certified prefix, conditionally on the assumptions above. The argument applies inductively at every supported generation. It establishes neither availability nor the existence of a next certificate.

The intersection principle follows the reliable Byzantine quorum framework of Malkhi and Reiter, [Byzantine Quorum Systems, Distributed Computing 11, 1998](https://users.ece.cmu.edu/~reiter/papers/1998/DC.pdf). This local pilot implements a fixed quorum and persistent vote locks. It does not implement a complete replicated-state-machine consensus protocol.

## Related specifications

[The Update Framework specification §5.3](https://theupdateframework.github.io/specification/latest/#update-the-root-role) describes authenticated successive root versions, including authorization under the previous and incoming root policies. This pilot keeps its root fixed and authenticates successive enrollment proposals. It implements no TUF root rotation or metadata update procedure.

[RFC 9420, Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420.html) provides related context for authenticated group epochs, transcript binding and epoch authentication. This pilot implements no MLS group protocol, key schedule, secret evolution or post-compromise recovery. Neither specification establishes the security of this experiment.

## Test coverage

The supplied suite exercises sequential generations, independent verification, alternate voter subsets, immutable snapshots, duplicate and historical identities, canonical public keys, possession-proof substitution, genuinely signed incorrect owner commitments, forged signatures, malformed quorum membership, corrupted historical evidence, checkpoint mismatch, replay, SQLite restart, persisted locks and durable high water.

The existing committee model is also checked for zero conflicting assignments under its three-of-four durable-lock assumptions and positive conflict counts under its supplied weaker configurations. These are bounded consistency checks. They do not constitute a cryptographic proof or a runtime verification result.

## Limits and integration status

The security argument depends on authenticated bootstrap, trusted checkpoint distribution, protected signing keys, correct cryptographic libraries and a stable local SQLite directory. Database deletion, rollback, cloning, replacement or independent replicas using the same signing identity violate the durability assumptions. Exclusive initialization alone cannot prevent those conditions.

The checks establish exact public-encoding non-repetition within the accepted history and the applicable namespaces. Ed25519 signing SPKIs and X25519 transport SPKIs carry different algorithm identifiers. Comparing complete SPKIs does not detect related keys across algorithms or prove distinct underlying secret material. Labels, contexts and challenges have separate uniqueness sets. Distinct values can be deterministic, predictable or coordinated. The verifier establishes neither fresh entropy nor independent randomness, independent operators, physical separation, secure erasure, absence of retained material or continuing exclusive control of private keys. Fresh enrollment alone does not authenticate a real-world proxy operator. The owner must independently approve the intended participants and setup context.

The experiment contains no real credentials, historical-secret reconstruction, key transformation, ciphertext migration, recovery procedure or data-plane release. It establishes no data continuity, revocation of previously disclosed material, forward secrecy or cryptographic post-compromise security.

Integration with Certified Key Release remains a separate future experiment. The generation policy hash and enrollment commitments have deliberately different semantics from the existing release experiment's data commitments. No compatibility or integration result is claimed.