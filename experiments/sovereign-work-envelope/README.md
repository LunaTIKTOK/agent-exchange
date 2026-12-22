# Sovereign Work Envelope

MIT-licensed Node.js 24 proof of concept for portable synthetic agent work. Uses built-in modules only.

## Run

Save the two .mjs files together and run `node --test envelope.test.mjs`.

## Trust and operation

Pin the work ID and both Ed25519 public KeyObjects out of band in `{ workId, owner, agent }`. Fingerprints are SHA-256 over DER SPKI. Embedded fingerprints identify the intended anchors and never supply verification keys.

`create(content, trust, ownerPrivate, agentPrivate)` models issuance and agent signing in one trusted process. Content is a Buffer of at most 65536 bytes. The owner authorizes one work ID and agent. The agent signs a manifest binding that mandate and a commitment to content with a random 32-byte secret salt. The salt is encrypted alongside the content.

The result is `{ bundle, encryptionKey, head }`. Serialize only `bundle` for transfer. Deliver the encryption key separately to the trusted process, protect the owner private key separately, and establish the initial head through an authenticated external channel. Never accept a candidate's self-reported head as a freshness anchor.

`verify(bundle, trust, expectedHead)` checks provenance, ordered headers and the current payload digest. Omitting the pin checks integrity only. `open(bundle, trust, expectedHead, encryptionKey)` requires the pin and verifies AEAD and commitment before returning content.

`migrate(bundle, trust, expectedHead, encryptionKey, ownerPrivate, suite)` requires owner authority and performs local verified decryption followed by encryption with a fresh random 32-byte key and 12-byte nonce. It preserves the signed mandate and manifest and retains old signed headers only. The caller manages retirement of previous keys and copies.

Genesis uses AES-256-GCM. Pass `AES` or `CHACHA` from the module for rotation. AES can transition to ChaCha20-Poly1305. Both allow same-suite rotation. The prohibition on returning to AES is a demo policy with no relative strength implication. Tags are 16 bytes. The chain permits 16 epochs including genesis.

## Encoding and freshness

Protocol signatures and digests use domain-separated ordered JSON arrays encoded as UTF-8. Binary fields use lowercase hex. The standardized SPKI fingerprint hashes DER directly. AAD covers work ID, signed manifest digest, sequence, previous signed head digest and suite. The owner additionally signs the nonce/ciphertext/tag digest, avoiding a circular AAD dependency. Genesis uses sequence zero and a zero previous digest.

Supply ordinary parsed JSON records. Enforce transport size limits before parsing and reject duplicate JSON names at ingress if required. Parsed objects cannot reveal duplicate source names or original numeric spelling. Active JavaScript objects with getters or proxies are outside the model.

Initialize `new HeadStore(bundle, trust, expectedHead)` from a trusted checkpoint. Call `store.advance(store.head, candidateBundle)` using the head captured before preparing the candidate. The synchronous register recomputes the verified candidate head and requires exactly one successor of its current head. Publish the winning key separately. The register has no persistence, distributed consensus, crash recovery or atomic key delivery. It checks public integrity only. Trusted migration must check plaintext before proposing a successor.


## Separate owner and agent signing

Provision distinct Ed25519 owner and agent key pairs. Each role must independently pin the same work ID and both public keys in trust. Never obtain trust anchors from an untrusted handoff or bundle.

1. The owner calls issueMandate(trust, ownerPrivate) and sends the signed mandate to the agent.
2. The agent calls signWork(content, mandate, trust, agentPrivate). It verifies the owner signature, work ID and pinned identities before signing the manifest. It returns a private handoff containing mandate, manifest, salt and content. Salt and content are copied Buffers.
3. The agent transfers the handoff to the owner over a confidential, authenticated channel. The owner calls sealSignedWork(handoff, trust, ownerPrivate). It checks both signatures, scope, identities, manifest binding, buffer limits and the recomputed commitment before encrypting with a fresh random key.
4. The owner receives { bundle, encryptionKey, head }. Only the bundle is intended for public distribution. Protect the encryption key separately and persist the trusted head independently.

```js
// Owner environment
const mandate = issueMandate(trust, ownerPrivate);

// Agent environment, after receiving the signed mandate
const handoff = signWork(content, mandate, trust, agentPrivate);

// Owner environment, after receiving the private handoff
const { bundle, encryptionKey, head } =
  sealSignedWork(handoff, trust, ownerPrivate);
```

These snippets illustrate role boundaries. They do not implement IPC or process isolation. Neither role needs the other role's private key. No private key belongs in a mandate, handoff or bundle.

The handoff reveals plaintext and salt to the owner. Do not publish, log or persist it without appropriate protection. If using a wire format, enforce bounded decoding and reconstruct salt and content as Buffers before sealing. Plain JSON serialization does not preserve Buffer types automatically. Use ordinary data records and trusted local KeyObjects.

create(content, trust, ownerPrivate, agentPrivate) remains available for test convenience and backward compatibility. It calls both signing stages in one process. Do not use it where independent key custody is required.

The split API preserves the existing SWE/1 protocol and bundle format. It does not enforce distinct key provisioning, mandate expiry, revocation, one-time use, durable rollback protection or secure memory erasure. A valid handoff can be sealed again with a fresh encryption key. Applications requiring single-use authorization must enforce it separately.

The additional unit tests exercise role-specific calls within one runtime. They do not demonstrate separate-process isolation or secure transport.


## Limits

Signatures establish provenance and authority under trusted anchors. They do not establish truth. Public verification cannot prove plaintext equality across ciphertexts without decryption or an additional proof such as ZK. Historical payloads are absent. This is local decrypt-and-reencrypt migration with no blind updatable encryption or formal UC security claim. Compromise of an old ciphertext and its captured key cannot be retroactively repaired. JavaScript memory erasure is not guaranteed. Use synthetic data only. No real keys, payments or deployment.

## Research links

- [NIST CSWP 39](https://doi.org/10.6028/NIST.CSWP.39)
- [IACR ePrint 2018/118](https://eprint.iacr.org/2018/118.pdf)
- [arXiv 2612.28785](https://arxiv.org/abs/2612.28785)

## MIT License

Copyright (c) 2026 Sovereign Work Envelope contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
