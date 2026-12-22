# Exact portable evidence transparency log

MIT-licensed synthetic research module for Node.js 24.

This milestone commits to the exact canonical evidence document and its separately trusted canonical anchor document. It supports independently checked inclusion and append-only prefix proofs against externally held heads.

The previous audit verifier validates proposals, certificates, proofs and receipts. Its proposal checkpoints alone do not identify every byte of a certificate. This additional commitment covers both complete documents, including their certificate bytes.

## Files and integration

- `evidence-log.mjs` implements the evidence admission API and Merkle proof layer.
- `evidence-log.test.mjs` contains independent mathematical checks and the two-fixture integration test.
- `README.md` describes the format and trust boundary.

Both JavaScript files import the verified sibling `../portable-work-audit/relay.mjs`. No changes to that implementation are required.

Use the existing verifier's installed dependencies and Node.js 24. The new Merkle implementation uses built-in `node:crypto` only.

```sh
node --test evidence-log.test.mjs
```

Verified on Windows with Node.js 24.24.0: the independently reviewed suite passed 12/12 tests in 58.123 seconds, including two separately certified synthetic work evidence documents. The mathematical suite checks all 2,080 inclusion positions and 2,144 prefix pairs through tree size 64 (including empty and equal prefixes), larger real trees and virtual maximum-depth proofs. Maximum-capacity memory and operational reliability remain unmeasured.

## Commitment format

The tree follows the SHA-256 Merkle construction described in [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1). This is a purpose-specific implementation with its own evidence framing and proof transport. It makes no claim of full Certificate Transparency compliance.

Let `H` denote SHA-256, `||` byte concatenation, and `U32` a four-byte unsigned big-endian byte length.

`B` is the exact UTF-8 encoding of the canonical bundle string. `A` is the exact UTF-8 encoding of the separately supplied canonical anchor string. `D` is the ASCII string `astra/exact-portable-evidence/v1` followed by one zero byte.

```text
payload = D || 0x01 || U32(len(B)) || B
            || 0x02 || U32(len(A)) || A

leaf    = H(0x00 || payload)
node    = H(0x01 || left_digest || right_digest)
empty   = H(empty byte string)
```

Child digests are raw 32-byte values. External hashes use exactly 64 lowercase hexadecimal characters.

Each document must be a nonempty, well-formed JavaScript string of at most 1,048,576 UTF-8 bytes. The application deliberately accepts immutable strings only. It rejects malformed Unicode before encoding. The existing `verifyAuditJSON` performs canonical JSON validation and historical proof replay on the original strings. The log never normalizes or reserializes accepted input before hashing.

The separate field tags and lengths give each ordered pair of UTF-8 documents an unambiguous encoding. The leading leaf and node bytes separate their hash inputs. The application domain identifies this version of the evidence payload. Applications that accept arbitrary bytes or prehashed leaves can reproduce a digest, so a digest alone does not authenticate its origin.

An exact duplicate leaf digest is rejected within each log instance. Duplicate detection concerns the complete committed pair. It does not impose a uniqueness policy on work identifiers across different valid documents.

## Tree and proof format

A singleton root is its leaf digest. For a larger tree, the left subtree contains the largest power of two strictly smaller than the tree size. All remaining leaves form the right subtree. There is no duplicate-last-leaf padding.

An inclusion proof is the ordered list of sibling hashes from the selected leaf toward the root. A consistency proof supplies the hashes required to reconstruct both the old and new roots from their sizes. Complete old prefixes reuse the pinned old root when possible.

The wire format for both proofs is a compact canonical JSON array of lowercase hexadecimal hashes, produced by `JSON.stringify`. For example, the singleton inclusion proof is `[]`. No head, size, index, document, key or claimed validity flag is embedded in the proof.

Verification derives the required path structure from the independently supplied sizes and position. It consumes exactly the required hashes. Extra, missing, malformed or noncanonical path entries are rejected. Equal hashes are permitted where the mathematics permits them. Proof minimality is enforced by topology and exact consumption.

| Limit | Value |
| --- | ---: |
| Maximum leaves | 1,048,576 |
| Maximum inclusion hashes | 20 |
| Maximum consistency hashes | 21 |
| Maximum proof input characters | 1,536 |
| Maximum bytes per document | 1,048,576 |

Sizes and positions must be nonnegative safe integers within bounds. Negative zero is rejected. Positions are zero-based and must be smaller than the selected tree size.

The mirror stores completed aligned subtrees and duplicate-detection hashes in memory. Storage is O(n). Appending creates O(log n) hashes in the worst case. Historical head construction, proof generation, proof sizes and mathematical verification are O(log n). Evidence verification additionally incurs the prior verifier's bounded replay cost.

## Public API

```js
import {
  createEvidenceLog,
  verifyEvidenceInclusion,
  verifyConsistency
} from './evidence-log.mjs';

const log = createEvidenceLog();
const appended = log.append(bundleText, trustedAnchorText);
const head = log.head();
const inclusion = log.inclusion(appended.index, head.size);
const consistency = log.consistency(previousSize, head.size);
```

`append` validates the original documents before admission and returns `{index, leafHash, size, root}`. `head()` returns `{size, root}`. `head(size)` retrieves a historical prefix head. Both proof constructors return canonical JSON strings.

The log retains digest strings and tree structure. Its receipts, heads and proofs omit the original documents. Temporary document buffers are cleared after hashing or rejection. JavaScript input strings, runtime copies and allocations inside the sibling verifier remain outside this cleanup guarantee. This API does not guarantee secure erasure.

### Independent verification

The verifier obtains the exact trusted anchor and the complete head pair `(size, root)` through its trusted distribution mechanism. It also supplies the expected position independently. Preserve the original audit verifier's trust requirements for all anchor contents and pins. A successful replay against an attacker-selected anchor cannot establish independent trust.

Authenticate size and root together. A sibling digest carries no subtree-size metadata. For example, index zero has the same proof directions and depth at sizes six and seven. Reusing a seven-leaf root and proof with a claimed size of six can therefore pass the hash equations. The authenticated head determines which interpretation is authorized. Consistency verification likewise requires both complete pinned heads.

```js
verifyEvidenceInclusion(
  bundleText,
  independentlyTrustedAnchorText,
  expectedIndex,
  pinnedSize,
  pinnedRoot,
  inclusionProofText
);

verifyConsistency(
  retainedSize,
  retainedRoot,
  independentlyAuthenticatedNewSize,
  independentlyAuthenticatedNewRoot,
  consistencyProofText
);
```

Both functions return `true` on success and throw `Error('Evidence log rejected.')` on invalid input. A verifier should retain the authenticated new head only after successful consistency verification and its own checkpoint acceptance policy.

`evidenceHash(bundleText, trustedAnchorText)` validates and returns the framed leaf hash.

`createHashTree()` and `verifyHashInclusion()` expose a separate low-level mathematical interface for prehashed leaves and independent testing. These operations cannot establish audit validity. The evidence log does not expose its internal raw-hash append operation.

## Prefix semantics

| Old size | New size | Required result |
| --- | --- | --- |
| 0 | 0 | Both roots are the empty root and the proof is empty. |
| 0 | Positive | The old root is the empty root and the proof is empty. The new head requires independent authentication. |
| Equal positive sizes | Same size | Roots must match exactly and the proof must be empty. |
| Smaller positive size | Larger size | The proof must reconstruct both pinned roots. |
| Larger size | Smaller size | Reject rollback. |

A retained checkpoint detects a conflicting history that changes its prefix. Two branches diverging after the last retained checkpoint may both extend it. Detecting that situation requires another authenticated checkpoint, witness coordination or independent comparison of views.

## Seven-leaf topology vectors

The tests define `a` through `g` as `SHA256(0x00 || ASCII('synthetic-i'))` for zero-based indices 0 through 6. Let `ab` mean `node(a,b)` and use the following explicit grouping.

```text
ab   = node(a,b)
cd   = node(c,d)
ef   = node(e,f)
abcd = node(ab,cd)
efg  = node(ef,g)
root = node(abcd,efg)
```

| Index | Inclusion hashes in wire order |
| ---: | --- |
| 0 | b, cd, efg |
| 1 | a, cd, efg |
| 2 | d, ab, efg |
| 3 | c, ab, efg |
| 4 | f, g, abcd |
| 5 | e, g, abcd |
| 6 | ef, abcd |

| Prefix size | Consistency hashes to size 7 |
| ---: | --- |
| 0 | Empty |
| 1 | b, cd, efg |
| 2 | cd, efg |
| 3 | c, d, ab, efg |
| 4 | efg |
| 5 | e, f, g, abcd |
| 6 | ef, g, abcd |
| 7 | Empty |

## Verification coverage

The mathematical tests use an independent bottom-up oracle that pairs adjacent nodes in rounds, promotes an unmatched tail, and walks parent pointers. Its consistency oracle identifies the last complete prefix block using the lowest set bit.

The suite contains exhaustive inclusion positions and consistency prefix pairs for tree sizes 1 through 64, historical heads, explicit seven-leaf vectors, empty and singleton cases, malformed inputs, altered and reordered paths, extra and missing hashes, maximum-depth checks, rollback and conflicting-prefix cases. It also checks historical trees around 4,096 leaves and uses a bottom-up virtual proof generator to exercise every supported height through 1,048,576 leaves without materializing a full-capacity tree. Virtual sibling digests test proof equations independently of subtree contents.

One integration test calls `runAudit()` exactly twice and passes each result through `serializeAudit()`. These two separately certified synthetic documents become leaves zero and one. Independently constructed framed digests provide the expected heads. The integration checks include mismatched anchors, certificate signature changes, vote reordering, alternate serialization, duplicate admission and a damaged document with a matching mathematical commitment.

The integration fixture models an independent anchor distribution boundary on the same host. It does not demonstrate remote independence.

## Scope and follow-up

This first milestone deliberately stops at portable Merkle proofs and externally pinned checkpoints. It does not implement durable witness approval, persistent log storage or automatic head promotion.

Checkpoint authorization, persistence and coordination are outside this mathematical layer.

The log establishes exact byte inclusion and prefix consistency relative to authenticated pins, subject to the usual SHA-256 assumptions. It does not establish a timestamp, freshness, global non-equivocation, availability, actual plaintext, physical work performed or the truth of a signed statement. Hashes can reveal equality and support guessing of predictable inputs. They provide no general confidentiality guarantee.

All intended inputs are public synthetic research fixtures. No real user data, secret recovery, operational activity or deployment is included.
