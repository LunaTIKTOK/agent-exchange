# Petit Lapin MIT — standalone roster transition model

Synthetic research model using Node.js 24 built-in Ed25519, SHA-256 and SQLite. No dependencies or real credentials are required.

Save `roster.mjs` and `roster.test.mjs` together. Run with Node.js 24 using `node --test roster.test.mjs`.

The tests create temporary SQLite databases under the operating system temporary directory and remove them afterward. They generate ephemeral Ed25519 keys. No test execution results are claimed here.

## Scope and inspiration

The dual authorization rule is inspired by [TUF specification section 5.3, Update the root role](https://theupdateframework.github.io/specification/latest/#update-the-root-role). A rotation requires authorization under both the previous and proposed committee thresholds, with exactly one generation increment. This model does not implement TUF metadata or its complete update procedure.

This is a standalone state machine. It has no integration with the prior witness log, process transport, private-key storage, election protocol or evidence-verification system. It provides neither private-key recovery nor production Byzantine consensus.

## Trust inputs and API

The caller independently provisions a trusted canonical genesis string, a trusted enrollment list and a trusted current head outside the untrusted history. Never obtain these trust inputs solely from the history supplier.

`enrolledIds` is an array of 4 through 1028 distinct lowercase hexadecimal public key IDs provisioned by a trusted authority. It must contain every historical and proposed roster member needed for the operation. For this synthetic model, generate keys using Node's Ed25519 key generation and enroll the exact IDs derived from those trusted keys. Keep historical IDs available for replay. The list is an admission policy, not a revocation protocol. Reopen a voter with the updated trusted list to admit additional keys.

The authority must independently establish proper key generation, canonical encoding, valid public keys, acceptable custody and the assumed fault bound. Arbitrary submitted bytes must never be added merely because Node accepts an SPKI container. This implementation has no general-purpose Ed25519 point validator and makes no claim that SPKI import or round-trip export supplies one. Exact membership checks cover all four positions, including nonsigners. They cannot compensate for a compromised or incorrectly populated enrollment list.

- `keyId(privateKey)` returns the lowercase hexadecimal raw Ed25519 public key.
- `genesisHead(genesis, enrolledIds)` derives the initial checkpoint from an already trusted genesis.
- `inspect(genesis, history, expectedHead, enrolledIds)` replays every certificate and checks the resulting head.
- `extend(genesis, history, expectedHead, certificate, enrolledIds)` verifies the pinned history and one additional certificate, returning `{history, state}`. The caller must durably and atomically advance its trusted checkpoint and associated history using a conditional update against the previously trusted head. This function stores neither value.
- `new Voter(filename, privateKey, trustedGenesis, enrolledIds)` opens the old voter's durable SQLite lock database and snapshots enrollment. `signOld(genesis, history, expectedHead, proposal)` returns a canonical vote string. `close()` closes the database.
- `proveNew(privateKey, genesis, history, expectedHead, proposal, enrolledIds)` returns a canonical new-role possession vote string for a valid rotation.

Genesis, history, certificates and proposals are canonical JSON strings. The expected head is a lowercase 64-character hexadecimal string. Enrollment is a trusted local array, separate from the wire format. Private keys are trusted Node.js KeyObjects. Returned state objects are informational snapshots. They are never accepted as authoritative input by the transition or signing APIs.

An independently trusted checkpoint is essential. A valid shorter history paired with its own old checkpoint remains internally valid. The model cannot detect rollback of both the external trust store and history. A signer must receive its actual trusted current checkpoint, never an arbitrary checkpoint selected by a requester.

## Wire format

All structures use positional arrays. Canonical encoding is exactly `JSON.stringify` of the parsed value, without whitespace. The schema admits only fixed operation names, bounded integers and lowercase hexadecimal fields. Inputs with alternate encodings, extra fields or wrong types are rejected.

- Genesis is `[initialDigest, keys]`.
- History is an array of certificates, initially `[]`.
- Proposal is `[kind, parentHead, outputGeneration, outputHeight, outputDigest, outputKeys]`.
- Vote is `[publicKeyId, signature]`.
- Certificate is `[proposal, oldVotes, newVotes]`.

Each roster has exactly four strictly increasing, distinct public key IDs. Each vote list is strictly increasing by voter ID. A threshold list contains three or four distinct authorized signatures. Append requires an empty new-vote list. Digests, heads and public key IDs are 32 bytes encoded as hexadecimal. Ed25519 signatures are 64 bytes encoded as hexadecimal.

Genesis starts at generation zero and height zero. Each append preserves the committee and generation, increments height by exactly one and supplies an arbitrary synthetic digest. Each rotation increments generation by exactly one, preserves height and digest, and replaces all four keys with an adjacent-disjoint roster. The model does not require historical disjointness beyond adjacent committees. Callers generate fresh keys and must enforce any stronger lifetime non-reuse policy externally.

There is no Merkle proof, evidence availability check or validation of the meaning of a digest. Repeated digest values on append are allowed.

## Signed statements and heads

Domain-separated messages are UTF-8 encodings of `PetitLapin/roster/v1/` followed by the domain, one zero byte and the canonical JSON payload.

- `genesis` hashes the trusted genesis using SHA-256.
- `head` hashes the complete proposal using SHA-256, including its parent head.
- `old` signs the complete proposal with Ed25519 under the parent roster.
- `new` signs the same complete proposal under the proposed roster in a distinct domain.

Heads commit to the transition chain, independently of which valid quorum subset assembled a certificate. Every replay still verifies every supplied signature. The new threshold demonstrates possession by three proposed voters. It does not demonstrate possession of the fourth key, validate the enrollment process or establish independent physical custody.

## Safety argument and durable vote discipline

The first database initialization binds the voter ID and trusted genesis head in a committed singleton row. Subsequent opens require the same identity and genesis. A database containing unbound legacy votes is rejected. Provision the initial binding through a trusted local workflow. Opening an empty replacement database would lose prior locks. The database does not track the latest trusted head or authenticate enrollment updates.

A voter stores one proposal per `(voter ID, trusted parent head, parent generation, parent height)`. Both append and rotate use this same primary key. The operation name is deliberately absent from the lock key. For a valid replay from the same genesis, the parent head determines the parent generation and height under the hash assumptions, so those additional columns cannot legitimately create separate slots.

The signer first replays the pinned history and checks the candidate transition and its own authority. A SQLite `BEGIN IMMEDIATE` transaction inserts the canonical proposal if absent, checks exact equality against the stored proposal and commits before signing. WAL mode and synchronous FULL are required. An exact retry can sign again after reopen. A conflicting proposal fails. A crash between commit and signing can leave a lock without a delivered signature.

For any two subsets of at least three members of a four-member parent roster, the intersection contains at least two members. With at most one Byzantine parent voter, at least one intersection member is honest. That member cannot sign two conflicting proposals for the same parent under the durable shared-lock assumption. Consequently two different children cannot both obtain valid old thresholds under these assumptions. New-role votes alone provide no authority to bypass this argument.

For quorum sets X and Y, inclusion-exclusion gives |X ∩ Y| ≥ |X| + |Y| − 4 ≥ 2. To extend the single-parent result to histories, consider the first differing proposal after a common proposal prefix from the same trusted genesis. The prefix determines the same parent state, even if its certificates contain different valid vote subsets. Two different next proposals would contradict the single-parent result. Thus valid proposal histories are prefix-comparable under collision resistance, signature authenticity and the stated durable-lock and fault assumptions for every parent roster. A strict prefix remains possible, so this argument supplies no freshness guarantee. The fault assumption must cover the entire period during which signatures for each parent could be obtained, including later compromise of retired keys.

The tests enumerate all 25 ordered quorum pairs against all five fault sets of size zero or one. A separate deliberately unsafe fixture demonstrates two individually valid conflicting certificates when the operation name is included in the lock key, even with no Byzantine voters.

This argument assumes uncompromised standard cryptographic operations, properly generated and enrolled Ed25519 keys, stable voter identity, durable storage honoring SQLite synchronization, and one authoritative non-rollbackable lock database per honest voter. The model does not protect against database deletion, cloning, rollback, malicious filesystem access, bypassing the signing API or independent use of an exported private key. The tests exercise reopen behavior, not physical power-loss durability or multiprocess scheduling.

## Local storage boundary

Use a stable absolute path in a private, access-controlled directory on a trusted local filesystem supporting SQLite WAL and synchronization. Protect the database, WAL, shared-memory files and directory together. The filename check rejects relative paths, embedded NULs and ordinary SQLite memory or URI names. It does not establish locality, ownership, permissions, safe symlink resolution or protection against path substitution. Never accept a database path from a remote requester. Never delete or restore an active voter's lock store as a recovery shortcut.

Tests register cleanup immediately after creating their own unique temporary directory. Recursive cleanup is restricted to that directory and assumes a trusted temporary-directory environment. Cleanup can still fail after process termination or persistent filesystem errors.

## Availability and limits

Three available old keys can authorize a rotation to a fresh roster with three available new keys. Two available old keys cannot authorize any successor. There is no automatic recovery, threshold downgrade, emergency override or self-authorizing replacement committee. One lost key permits progress only if the remaining voters cooperate on the same proposal and have compatible existing locks.

Conflicting partial votes can stall progress permanently. For example, if two honest voters lock proposal X and the other two lock proposal Y, neither proposal nor any third proposal can achieve three votes. Even one unavailable voter and one incompatible lock can prevent progress. An authorized request for a syntactically valid but undesirable proposal can consume a lock. Honest signers need external proposal-selection and admission policies before calling `signOld`. There is no unlock, timeout, view change or guarantee of eventual agreement. New-role possession votes do not acquire old-role locks. After rotation only the new roster can authorize successors of the rotated head.

The implementation limits history to 256 certificates and 1 MiB of canonical JSON, genesis and proposals to 1024 bytes each, certificates to 4096 bytes, and generation and height to 1,000,000 each. For reachable histories, generation plus height equals the certificate count, so each is at most 256. The larger numeric limits are defensive schema checks. Each valid certificate fits the standalone certificate bound by its fixed schema, and even 256 maximum-sized valid certificates fit the history byte limit. There is no compaction or checkpoint-only verification mode. Replay performs up to eight signature verifications per certificate, hence at most 2048 per history, plus any candidate certificate. Repeated full-history extension has quadratic cumulative verification cost. Enrollment processing is linear in the supplied list and includes key imports. Synchronous parsing, canonical reserialization, hashing, signature verification and SQLite contention can block the event loop. Byte limits alone do not bound parser nesting or prevent repeated expensive requests. Use external admission limits and resource isolation where appropriate. The API assumes bounded local synthetic inputs and does not supply service-level denial-of-service defenses or a hardened public-key enrollment authority.
