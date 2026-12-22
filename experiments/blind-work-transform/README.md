# Blind Work Transformation

A research prototype for transforming an encrypted, agent-signed work artifact in two separate processes and verifying the result in a third process, without sharing the artifact plaintext or either session decryption key with those three processes.

**Verified on Windows, Node 24.24.0, 2026-12-22:** 15/15 tests passed against the pinned Rust/WASM dependency. The first run exposed a WASM ownership-transfer bug; a separate Astra 6.3 review repaired it and moved the plaintext signature and random commitment salt inside the encrypted envelope. No real data was used.

## Run

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --test --test-concurrency=1 pilot.test.mjs
node pilot.mjs
```

The dependency is pinned to `@nolai/libpep-wasm@0.15.1` (Apache-2.0); Node 24 is required. npm needs the public registry or an existing cache. The pilot and tests make no network requests. Running them executes the imported WASM dependency.

## Protocol

1. A trusted synthetic harness signs the exact artifact bytes with Ed25519 and hides the signature and a random salt inside an encrypted envelope. An authenticated public manifest binds the work ID, original ciphertext digest, ordered transformation-factor commitments, source/target contexts and a salted commitment to the signed artifact.
2. Two child processes receive independent random factors and their own blinding material. Each emits session key shares during setup. Neither receives other shares, full source/target secret keys, the blinded global key or plaintext.
3. Each proxy accepts only an encrypted input and returns a proof of the prescribed rekey. A verifier reconstructs the ciphertext using the proof and the independently pinned commitment; the next proxy receives that reconstructed ciphertext, not a claimed output.
4. A third separate process receives only public manifest, public signing key, original ciphertext and both proofs. It reconstructs the final ciphertext independently. The recipient decrypts and checks the original signature and commitment using the private opening.

The mathematical core uses the published n-PEP construction and its non-interactive proofs of discrete-log equality. The public verification establishes that the original ciphertext underwent the committed transformations, not that an agent's assertion about an encrypted message is true. The recipient checks the plaintext-to-signature relationship after decryption.

## What the tests establish

- Independent key derivation from fresh WASM objects; separate-process rekey and verification.
- Rejection of wrong ciphertext/commitment, substituted or altered proofs, missing, reordered, duplicated or extra proofs, wrong signer/context/manifest and private opening substitution.
- The public record omits the original plaintext signature and salt, preventing direct public signature testing of candidate plaintexts.
- The recipient verifies an exact 256-byte synthetic input with escaped characters.

## Limits and next question

The harness knows both proxy seeds, both session keys, all shares and the artifact, so this is **not an isolated multi-host deployment**. Key establishment, share transport, trusted manifest distribution, durable anti-rollback state, replay prevention and secure deletion remain out of scope. These are separate processes, not a security boundary against an inspecting parent. Even a correct update cannot erase previously copied plaintext, ciphertext and old key material. Public proofs reveal linkage, ciphertext length leaks information, and the library's curve-based construction is not post-quantum. No new encryption algorithm, post-compromise security or complete cryptographic protocol proof is claimed. Never use this prototype on sensitive data.

The next research target is a multi-host, owner-authorized migration with independently held secrets, pinned commitments, authenticated session keys, and a durable consensus-backed epoch checkpoint. Cross-algorithm ciphertext conversion and post-compromise security require distinct constructions; this demo does not solve them.

## Sources and license

- [libpep reference implementation](https://github.com/NOLAI/libpep) (Rust, Apache-2.0).
- Doesburg, van Gastel and Poll, [Verifiable Blind Pseudonymization via Polymorphic Encryption Using Zero-Knowledge Proofs](https://doi.org/10.1145/3847192.3847358), WPES 2026.
- [Distributed n-PEP paper](https://jobdoesburg.nl/docs/n-PEP-STM2026.pdf).

Original pilot files are MIT-licensed under the repository's license; the dependency retains its own license. No third-party source or binaries are vendored.
