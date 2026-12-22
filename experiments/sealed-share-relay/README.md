# Sealed Share Relay

Synthetic one-hop n-PEP demonstration for Astra. MIT licensed.

## Verification status

This revision was independently reviewed and tested on Windows with Node 24.24.0; all 14 tests passed, including the valid four-process encrypted handoff and each attack case. Distributed key generation uses the fixed three-element tuple. Commitment representations are restricted to string and object. The source constructs an independent session wrapper for consuming public-point serialization. The recipient verifies the signed inner payload and its salted commitment before signing a receipt bound to the owner, recipient, challenge, signed artifact digest, commitment and final ciphertext digest. The receipt attests to the recipient process's verification result. It does not establish physical possession, durable storage, an externally authenticated recipient identity or independent proof of correct decryption. The trusted parent generates the initial key material and authenticates the ephemeral participant keys.

## Run

Use Node 24 and the included exact npm lock with `@nolai/libpep-wasm` 0.15.1 and `jose` 6.3.1. Run `npm ci --ignore-scripts` here and in `../verified-recipient-shares` using the sibling's exact lockfile. These source files do not install dependencies or change the lockfile.

```powershell
node --version
npm ls --depth=0 @nolai/libpep-wasm jose
node --test --test-concurrency=1 relay.test.mjs
node relay.mjs
```

The runner prints one JSON object containing the signed receipt and recipient verification key. Errors are deliberately generic. There are no CLI mutation switches. Tests call the exported runner with a fixed enumeration.

## Protocol

1. The trusted parent creates an ephemeral Ed25519 owner, two random context identifiers, a work identifier, challenge, expiry, and distributed attribute key material. It starts four hidden Node processes with dedicated pipes and fixed role arguments. Initial provisioning pins the owner key and setup independently of subsequent authorization messages.
2. Each proxy generates local pseudonymization and rekeying secrets and an Ed25519 identity. Each endpoint generates a local X25519 pair and independent Ed25519 identity. The manifest binds the returned identities, context-specific public factor pins, blinding commitments, and setup. The parent checks commitments against its factors. Every child verifies the owner signature and matches its own provisioned state.
3. Each proxy issues one share per endpoint. The compact JWE uses ECDH-ES and A256GCM. Its protected `kid` hashes the complete routing binding. The signed outer envelope includes the JWE, public proof and binding. The endpoint checks the signature, exact routing and protected header, decrypts with algorithm allowlists, and checks the actual scalar using the sibling verifier. Two distinct accepted roles are required for session derivation.
4. The source creates a random synthetic payload and salt, signs the inner object, encrypts it with libpep and signs the public artifact commitment. Only ciphertext, a salted digest, public session point, public signing identity and routing metadata leave the source.
5. Each proxy produces a real batch rekey proof. The parent reconstructs each output from its authenticated input and pinned points. The second proxy independently reconstructs the first step. The target starts with the original source-signed ciphertext and reconstructs both steps before decryption. It verifies the inner signature, work, manifest and salted commitment before signing a receipt.

Canonical JSON is limited to the protocol's integer, string, boolean, null, array and object values. Pipe messages must round-trip byte-for-byte through canonical serialization. JWE protected JSON must round-trip through ordinary JSON serialization. WASM proof strings remain opaque to the transport and are passed to the sibling verifier. Pipes are bounded to 256 KiB and 12 messages per direction per process. Requests have 30-second timers. The authorization lasts two minutes. Closing the runner closes all four inputs and kills lingering children.

## Negative coverage

Tests cover corrupted authenticated ciphertext, encryption to the other endpoint, wrong role or context, altered share proof, repeated delivery, forged authorization, reversed transform proofs, a legitimately signed and sealed scalar from the other context paired with the original proof, and repeated authorization. The valid test independently verifies the receipt signature and checks the exact public output schema. Wrong individual factor pins and malformed signed envelopes are also rejected. Expected failure phases prevent setup errors from passing the negative tests.

## Trust and limitations

The receipt is a recipient attestation. It does not independently prove physical possession. Its verification key must be authenticated separately by anyone outside the harness. The trusted parent knows the blinded global secret, both blinding factors and owner signing key. It provisions the children and receives public commitments. The protocol does not intentionally transport child private keys, proxy seeds, plaintext shares, session secrets, or opened payloads to the parent. A same-OS parent capable of inspecting or replacing its children can defeat this isolation. Strict schemas do not prevent a malicious custodian from embedding secrets in permitted fields.

Single-use state exists only within each child lifetime. Fresh provisioning creates a new owner and challenge. There is no durable replay database, secure erasure, post-compromise security, post-quantum protection, remote attestation, or production assurance. The demonstration performs no deployment, network requests, or artifact file writes.

## References

The JWE format is specified in [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516). ECDH-ES and AES-GCM are defined in [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518). X25519 JOSE keys are described in [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037). See the [panva/jose 6.3.1 release](https://github.com/panva/jose/releases/tag/v6.3.1) and [NOLAI libpep and its n-PEP references](https://github.com/NOLAI/libpep/). The official JOSE release and npm registry integrity were checked before installing the exact version with lifecycle scripts disabled.

## MIT License

Copyright (c) 2026 Sealed Share Relay contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
