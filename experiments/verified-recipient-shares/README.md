# Verified Recipient Shares

MIT-licensed synthetic pilot for Node.js 24 on Windows and `@nolai/libpep-wasm` exactly `0.15.1`.

## Implementation status

The synthetic harness uses the library constructors directly. Each role receives independently generated pseudonymization and rekey seed strings. Context names are domain-separated SHA-256 digests incorporating the random work identifier. The low-level factor serializer must pass a fail-closed conformance check against the independently calculated individual group point.

The trusted harness provisions both endpoint public keys independently of submitted proofs. The source verifies its actual shares before deriving the encryption key. The recipient receives only destination shares and the blinded global secret. Both endpoints verify actual shares against their pinned individual factor points and blinding commitments.

Public verification reconstructs the ordered transform without private scalars. A valid public share proof cannot establish which scalar was privately delivered. The trusted harness retains both private fixtures for testing and does not provide independent custody. Never distribute the complete harness result. Supply the manifest and signing public key through a separately trusted channel.

Tested on Windows with Node 24.24.0 and `@nolai/libpep-wasm` 0.15.1: 29 of 29 tests passed.

## Local setup

Use the existing pinned Astra package manifest and its copied matching package lock. Confirm the dependency is exactly `0.15.1`. In the isolated project directory run `npm ci --ignore-scripts`. The pilot itself performs no network requests, filesystem writes or deletion.

Run the standalone suite with `node --test recipient.test.mjs`. No setup callbacks are required.

`createPilot()` is exclusively a trusted test harness. Its `sourcePrivateText` belongs to the source fixture and its `privateText` belongs to the recipient fixture. Only `packageText` is public. Provision `anchor` independently. Call `verifyTransform(packageText, anchor)` for public verification and `receive(packageText, anchor, privateText)` for recipient verification and decryption.

Multi-epoch checkpoint integration is outside this pilot. No received JSON selects an adapter, module or executable hook.

## Trust boundary

`createPilot()` generates one Ed25519-signed synthetic envelope and encrypts it under the provisioned source session public key. Two independently seeded roles perform one ordered source-to-recipient transition. Each role supplies a batch rekey proof and separate source and recipient share proofs.

Only `packageText` is public. The immutable `anchor` must reach the verifier through a trusted channel. It contains the exact manifest serialization and signing public key. `privateText` contains the blinded global secret and recipient shares only. `sourcePrivateText` contains the blinded global secret and source shares only. Neither private fixture may be given to the other endpoint or published. `original` exists solely for the synthetic equality test. Never publish the complete fixture.

Expected session public points are obtained in a separate trusted provisioning pass before the submitted proofs are generated. The synthetic harness knows the role seeds and can recreate the proxies. This is not independent operational key custody.

## Verification

Each role's individual source and recipient factor commitments are independently generated with `RekeyFactorCommitment.fromScalar`. The scalar derivation uses UTF-8 bytes of the seed string, including when the string looks hexadecimal. The conformance check compares the serialized commitment point with the independently computed generator multiple. It accepts only a canonical JSON string or a single-field commitment object established by the trusted serializer.

The public verifier compares the complete manifest against its anchor, checks the source digest, role order and contexts, and verifies the public proof statements. Each endpoint separately checks its actual delivered shares with `verifyAttributeShare`. A proof-only `verify` call cannot establish which scalar was delivered. The negative test demonstrates this distinction.

For each ordered batch, the verifier passes both individual pinned commitments to `verifyFactor`, `verify` and `verifiedReconstruct`. It reconstructs the next ciphertext from the preceding ciphertext and proof. It never substitutes a high-level transition commitment for either individual pin. The source derives its own session key after validating its actual shares and compares its public point against the provisioned source point before encryption. The recipient derives its own session key only after checking its shares and transformations, compares its public point against the provisioned recipient point, decrypts and verifies the original signature and identifiers. The recipient cannot receive the source shares through this interface.

The intended algebra is `u[j,t] = b[j] * k[j,t]` and `y[t] = blinded_global * product(u[j,t])`. With correct setup, the common blinding factors cancel in the ratio between sessions. Each role contributes `k[j,to] / k[j,from]`. The claim is limited to the library's shared-factor verification semantics and trusted provisioning. The code introduces no encryption or proof algorithm.

## Limitations

This is one synthetic hop. It makes no production, post-compromise security, post-quantum security or general public destination-key proof claim. JavaScript strings containing private material cannot be reliably zeroized. Canonical JSON checks intentionally reject reordered fields, whitespace variants and duplicate fields. The commitment conformance check must succeed on the installed build before accepting the representation. The pinned implementation's proof semantics still require independent review.

## Primary references

- https://github.com/NOLAI/libpep
- https://doi.org/10.1145/3847192.3847358
- https://jobdoesburg.nl/docs/n-PEP-STM2026.pdf

See the upstream documentation for the proof and distributed key setup assumptions; these tests exercise the installed WASM implementation, not a formal proof.

## MIT License

Copyright (c) 2026 Verified Recipient Shares contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the Software), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED AS IS, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
