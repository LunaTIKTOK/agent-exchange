# Petit Lapin synthetic multi-epoch pilot

MIT licensed research fixture tested on Windows with Node 24.24.0 and `@nolai/libpep-wasm` 0.15.1. The integrated three-epoch test passed, including adversarial checks and durable reopen.

## Layout and execution

From this directory, keep the sibling `durable-epoch-checkpoint/epoch.mjs` intact. Run `npm ci --ignore-scripts` using the included lockfile, then `node --test chain.test.mjs`. Node's SQLite implementation may emit an experimental warning. The test retains its isolated temporary databases. It performs no recursive deletion.

## Trust boundary

The parent holds both proxy seed pairs and blinding factors. Each proof worker receives one seed pair without its factor. Process separation does not establish independent custody. Ordinary transcryptors generate proofs. Distributed transcryptors supply session shares and cross-check commitments during setup.

All four context names incorporate the deployment, work ID, work commitment, epoch index and a fresh nonce. The trusted manifest anchor authenticates the ordered contexts, pins and initial ciphertext. Context naming alone cannot establish that an externally supplied pin was derived from the declared contexts. Provision the anchor independently and obtain the current tip from a trusted freshness source. A valid historical prefix remains valid against its own old tip.

Proof verification establishes the library-defined transformation against a pinned commitment and input ciphertext. It does not establish authorship, plaintext meaning, erasure, exclusive access or independent proxy operation. The final opening checks the signed artifact and work commitment. The fixture exposes plaintext and proxy secrets and is unsuitable for production confidentiality.

The trusted synthetic setup generates one Ed25519-signed ASCII work artifact, one random salt, two fixed independent proxy seed pairs and two distributed blinding factors. It generates four distinct context names and encrypts the artifact once under the initial session public key. The work commitment covers the identifier, exact text and salt. The signature covers the same fields with a separate domain.

The owner must independently retain the original manifest hash and distribute it through a trusted channel. The manifest binds the initial serialized ciphertext, agent and owner keys, work commitment, contexts, six independently derived transition commitments and four voter identities. Each ordinary transcryptor commitment is checked against the matching distributed transcryptor commitment during setup. Never trust an anchor recomputed from a received manifest. `anchorOf` supports trusted provisioning and negative tests. The manifest hash is also the committee genesis digest.

The public caller supplies an independently known expected epoch and digest. A valid older prefix remains valid relative to its own older anchor. It fails against the current expected head. `append` computes a candidate successor, which requires trusted checkpoint distribution or durable observation before it becomes a freshness reference. The existing committee supplies transactional replica checkpointing and vote locks. Protect its database and initialization path from rollback, replacement and unauthorized reset.

## Transformation and verification

Each transition runs two sequential fixed-mode Node child processes. Each receives only its own synthetic role material, the context pair and its input ciphertext. It returns a proof. The parent reconstructs the next ciphertext using the WASM verifier and the independently pinned commitment. The second proof operates on the first verified output. No worker receives the work plaintext, blinded global secret, session secret or signing key. Explicit arguments, an empty environment, hidden Windows process windows, bounded parent input and output, and a timeout constrain ordinary IPC. Process separation here is not a hardened sandbox. The child reads its trusted parent's bounded stdin synchronously.

At every authorization, vote, observation, append and public verification, the gate starts from the pinned initial ciphertext and reconstructs all prior outputs. Each evidence object binds the epoch, preceding certificate digest, work, contexts, input ciphertext digest and ordered proof pair. Committee proposals bind the evidence digest and reconstructed ciphertext digest. Every prior certificate must pass committee validation. The committee's standalone signing API is used directly only by adversarial test fixtures outside the gate.

Public protocol inputs are bounded canonical JSON strings using the field order produced by this implementation where byte equality is checked. The implementation parses fresh data before processing it and accepts no proof callbacks. Key objects and local database paths are trusted local inputs. The final opening validates the external head, requires epoch three, derives the final session key, decrypts once and checks both the original salted commitment and Ed25519 signature. The synthetic harness retains the original artifact for exact test comparison. No intermediate decryption is performed.

## Conditional argument

At epoch zero the independently pinned manifest fixes the ciphertext and work identity. Assume the reconstructed ciphertext at epoch i is the certified output for that work. Successful verification of the first proof against that exact ciphertext and its pinned factor establishes the first rekey relation. Successful verification of the second against the reconstructed intermediate output establishes the second relation. The signed proposal binds their resulting ciphertext, ordered evidence and predecessor. Under the library's proof integrity, correct trusted setup, signature unforgeability and hash integrity assumptions, induction gives the certified transformation relation through epoch three. Opening additionally checks the original work bytes and signature. This is an informal conditional argument, not formal verification.

For four voters and quorum three, any two quorums intersect in at least 2q−n = 2 voters. With at most one Byzantine voter, 2 > f, so at least one intersecting voter is honest. Conflicting certificates require that voter to violate its durable signing lock, assuming correct committee operation, persistent intact storage and uncompromised keys. A malicious quorum can still sign unchecked evidence. The gate independently rejects invalid transformations even when their signatures pass.

## Limitations

Key-share proof verification is separate and is not implemented here. The harness trusts share generation, factor assignment and the mapping between contexts and session keys. It knows all synthetic seeds and retains the blinded setup secret. Final plaintext is available to the synthetic test. This is not a deployment or key-custody design.

Rekeying changes the applicable decryption key. It provides no independent rerandomization guarantee. Deterministic transformation relations and recorded proof links can expose continuity across epochs. Nothing erases previous keys or ciphertext copies or prevents a holder of an old key from opening an old ciphertext. There are no production, post-quantum, forward-secrecy or post-compromise-security claims.

## MIT License

Copyright (c) 2026 Petit Lapin

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the Software), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
