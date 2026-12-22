# Durable witnessed exact evidence checkpoints

SPDX-License-Identifier: MIT

An isolated, public, synthetic integration of the existing portable audit, exact evidence log and durable epoch committee. No prior module changes are required.

## Layout and execution

Place these files in a new sibling directory named `durable-witnessed-exact-evidence`.

```text
durable-epoch-checkpoint/epoch.mjs
exact-evidence-log/evidence-log.mjs
portable-work-audit/relay.mjs
durable-witnessed-exact-evidence/witness.mjs
durable-witnessed-exact-evidence/witness.test.mjs
durable-witnessed-exact-evidence/README.md
```

Use a Node.js release supporting `node:sqlite`, `DatabaseSync`, Ed25519, `structuredClone` and `String.prototype.isWellFormed`, along with the existing audit dependencies. Run from the new directory in a trusted, writable local workspace.

```sh
node --test witness.test.mjs
```

**Verification status:** On Windows with Node.js 24.24.0, the initial fixture passed 2/2 tests (99.926 s); the independently reviewed final version passed 3/3 (101.596 s), including the two separate audit fixtures, four durable replicas, conflicting vote refusal across store reopen, certified intermediate-root reconstruction, and bounded schema tests. Local synthetic integration only.

## Trust initialization

`witnessPolicy({ owner, voters, anchors })` accepts independently authenticated public committee identities and an ordered schedule of allowed canonical anchor strings. Every position requires one to four trusted anchors. Use a singleton array per position when exactly one anchor is permitted.

The schedule is copied at initialization. This wrapper limits it to 256 positions, four alternatives per position, 1 MiB of UTF-8 per anchor and 8 MiB of UTF-8 across all scheduled anchor occurrences. Repeated anchors count at every position. Each submitted bundle is limited to 1 MiB and each proof to 1,536 UTF-8 bytes. Histories cannot exceed the authenticated schedule length. These are conservative fixture limits for local use, without a measured peak-memory guarantee.

The wrapper validates known fields through own data descriptors and copies the accepted schema into fresh records and arrays before calling the committee. Proxies, accessors, sparse arrays, extra own properties, symbols and hidden fields are rejected. Private signing keys remain trusted local Node.js key objects. Limit incoming serialized bytes before parsing at any external transport boundary. The wrapper cannot undo allocations already made by a caller or guarantee a constant-memory enumeration of an existing object with arbitrarily many own properties. Its ordered sets of SHA-256 anchor digests are committed into the committee seed under `astra/durable-witnessed-exact-evidence/v1`. The deployment is `astra-exact-witness-v1` and the work ID is `exact-evidence-append-v1`. The genesis digest also binds the policy seed and the evidence log's `EMPTY_ROOT`.

An append contains only `bundle`, `anchorId`, `index`, `size`, `root`, `inclusion` and `consistency`. The anchor ID selects a previously trusted string for that position. Compute it with `sha256(Buffer.from(anchor, 'utf8'))` using the committee helper. The submitter cannot supply an anchor string or extend the schedule. The existing audit verifier checks canonical anchor and bundle validity when the evidence is actually admitted.

The test permits both independently generated anchors at both positions. This deliberately allows a genuine competing first append and a duplicate second submission to reach the relevant checks. It does not imply unrestricted anchor admission.

## Checkpoint protocol

A checkpoint is `{ epoch, digest, root }`. Epoch is the exact tree size. Digest is the committee proposal digest, or the configured genesis digest at zero. Root is the certified evidence tree root, or `EMPTY_ROOT` at zero.

| Committee proposal field | Application meaning |
| --- | --- |
| `commitment` | Fixed application policy seed |
| `previous` | Previous certified proposal digest |
| `epoch` | Previous tree size plus one |
| `ciphertext` | New exact evidence tree root |
| `evidence` | Exact canonical evidence leaf hash |

The existing field names are retained for compatibility. The root occupies the committee's digest-sized `ciphertext` field. The actual encrypted work evidence remains in the separately verified portable audit bundle.

1. Initialize each witness and the independent verifier from authenticated policy inputs. Start with `policy.genesis` only for a genuinely new deployment.
2. Obtain the complete prior certificate chain and the independently expected prior checkpoint. A received history cannot choose its own trusted checkpoint.
3. Construct an append using `createEvidenceLog().append`, `inclusion(index, size)` and `consistency(index, size)`. Keep the anchor trust distribution separate from the submitted record.
4. Call `policy.authorize(ownerKey, chain, checkpoint, append)` to produce the owner authorization.
5. Each witness calls `witness.vote(chain, checkpoint, append, authorization)` independently. Each call verifies the certified prior history, exact prior root, next index and size, consistency proof, actual canonical audit evidence, duplicate exclusion, inclusion proof and proposal binding. The committee then verifies owner authorization and durably locks the vote before releasing its signature.
6. Assemble `{ authorization, votes }` with exactly three distinct valid votes from the four configured voters.
7. An independent verifier calls `policy.verifyAppend(chain, checkpoint, append, certificate)`. It checks the actual append and certificate against the supplied prior expectation and returns the new checkpoint. Preserve that result through an authenticated checkpoint channel.
8. Extend the history with the certificate. Call `witness.observe(extendedChain, newCheckpoint)` on every replica, including replicas that did not vote. Close with `witness.close()`.

`policy.verifyHistory(chain, checkpoint)` verifies the committee history and certified leaf uniqueness, reconstructs every intermediate tree root from the ordered certified leaf hashes, and checks the exact expected root. It does not replay historical audit documents. Each new append inspection calls `evidenceHash` once with the submitted bundle and independently pinned anchor, then checks that result with `verifyHashInclusion`. Hash-only verification is confined to evidence already validated in that inspection or to certified historical hashes. To independently replay every append, retain the original append records and call `verifyAppend` sequentially from authenticated genesis.

## Durable state

Open a witness with `policy.openWitness(id, privateKey, 'init')` exactly once. Use `'reopen'` with the same local key and policy thereafter. The wrapper accepts no external database path. Each pinned voter public key determines a separate `witness-<digest>.sqlite` file beside the module.

The committee maintains its existing SQLite identity, vote locks and high-water checkpoint using its transaction and durability settings. The persisted epoch and proposal digest authenticate the complete certified head, including its root and leaf. On reopen the wrapper recovers the root from the authenticated history and checks it against the external checkpoint. The wrapper does not maintain a second mutable checkpoint database.

An exact retry of a previously locked vote before advancement is idempotent, as specified by the committee. A conflicting proposal is rejected across reopen. Once a higher checkpoint has been observed, older histories and voting attempts are rejected. Re-observing the exact current history is safe.

The tests generate ephemeral synthetic keys and remove their own successfully initialized database files after closing them. An interrupted test may leave SQLite files behind. Never delete or replace a live witness database to recover from a conflict.

## Test coverage

The integration test constructs two separate `runAudit()` and `serializeAudit()` fixtures and two successive evidence heads. It exercises four separate SQLite replicas, owner authorization, three-vote certificates, independent append verification, reopening with the same keys, observation by a nonvoter, durable conflict rejection, stale history, replay, duplicate evidence, wrong anchor selection, malformed proofs, incorrect roots and positions, invalid signatures, missing or duplicate votes, and a valid foreign committee certificate. A separate test covers policy snapshots and malformed trust schedules.

## Scope and assumptions

- This is a same-host synthetic fixture. The parent holds the synthetic private keys. Separate SQLite stores demonstrate durable replica state without establishing process, administrative or remote independence. The fixture makes no distributed-security or trusted-time claim.
- The wrapper exposes checked voting only. A party controlling a private key or able to invoke the underlying committee independently remains outside that boundary.
- Safety inherits the committee's three-of-four quorum assumptions, including at most one Byzantine voter and durable, unique storage per honest signing identity. Split votes can prevent progress.
- Authenticated policy distribution, correct anchor selection by the trust distributor, external checkpoint freshness, uncompromised keys and trusted stable local storage remain assumptions. A fresh replica cannot discover an omitted newer history by itself.
- Database deletion, cloning, rollback by a privileged operator, filesystem substitution and key compromise are outside the demonstrated protection.
- The policy schedule is fixed. Extending or replacing it requires a separately authenticated deployment and migration design.
- The wrapper reuses existing signature, hashing, audit verification and Merkle proof APIs. It introduces no new cryptographic primitive, private key storage, network protocol, real user data, payments or funds movement.

## License

MIT. Retain the SPDX identifiers and the repository's applicable MIT license and copyright notice when distributing these files.
