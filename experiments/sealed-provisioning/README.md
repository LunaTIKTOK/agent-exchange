# Sealed Provisioning

MIT-licensed synthetic, local, single-use provisioning and one-hop relay experiment.

## Environment

Use Node.js 24 with the existing exact dependencies `jose@6.3.1` and `@nolai/libpep-wasm@0.15.1`. Preserve the sibling `../verified-recipient-shares/recipient.mjs` module and the existing dependency resolution layout. No new dependencies are required.

This directory contains the complete adapted source and pinned lockfile. Run `npm ci --ignore-scripts` here and in the sibling `../verified-recipient-shares` using its own lockfile. No new runtime dependencies are required.

Run from that directory in PowerShell.

```powershell
node --test relay.test.mjs
node relay.mjs
```

## Protocol

The parent launches six hidden child processes using bounded, canonical JSON lines over anonymous pipes. The six roles are owner, setup, source, target, p0 and p1. The coordinating parent is an additional OS process.

Each child generates its own Ed25519 key. All four participants also generate independent X25519 keys. The owner generates the public work base and signs one enrollment containing the ordered participant roster, both authority identities, contexts, epoch, challenge and expiry.

Setup checks enrollment against its pinned registration before generating distributed attribute material. It signs a public descriptor containing the enrollment digest and two public blinding commitments. Four separately addressed compact JWEs use X25519 ECDH-ES and A256GCM. Their protected key identifiers commit to the complete provisioning binding. The source and target receive the blinded global secret. Each proxy receives only its assigned factor.

Each proxy verifies its factor-derived public blinding commitment before creating local pseudonymization and rekeying seeds. Each endpoint checks the nonzero blinded key and its canonical serialization. Participants sign receipts covering their identity, enrollment digest, material type, exact signed envelope digest and applicable public blinding pin.

The owner checks all four signed receipts, enrolled identities, setup signatures, envelope bindings and public pins before signing its single final authorization. The final manifest includes receipt digests and the descriptor digest. Setup and participants verify final authorization. Each participant checks its own receipt digest and identity.

The existing actual-share verification, signed artifact, ordered transformation proofs, target decryption and signed target attestation remain in place. The parent receives public protocol data, ciphertexts, proofs and signatures. It generates no private keys, distributed secret material or session shares.

## Negative cases

The original thirteen modes including valid remain available. Nine additional rejection modes exercise swapped setup envelopes, corrupted authenticated ciphertext, forged setup signatures, malformed enrollment, repeated setup enrollment, a legitimately signed and encrypted inconsistent factor, substituted provisioning receipt, repeated owner finalization and issuance before final authorization.

On Windows with Node.js 24.24.0, all 23 tests passed (41.8 seconds), comprising one successful relay, 21 rejection cases and one mode allowlist test. The normal CLI prints only the signed target receipt and recipient public key.

## Trust and limitations

Trusted initial pipe registration establishes identities. The parent controls bootstrap and process launch. A sufficiently privileged same-OS observer can inspect or replace processes. The owner implements a fixed synthetic policy. Setup necessarily knows the distributed material it generates. It does not receive proxy seeds or actual session shares. Process shutdown makes no secure-erasure guarantee.

Public context pins use canonical JSON, actual group-point decoding, representation, nonidentity and distinctness checks. The demonstration uses the existing recipient proof implementation. It is not a production HSM, remote attestation system or independently audited provisioning protocol; there is no durable replay store, secure erasure, post-compromise or post-quantum guarantee. No network service, real data or external callback is required.

## References

- RFC 7516, JSON Web Encryption — https://www.rfc-editor.org/rfc/rfc7516
- RFC 7518, JSON Web Algorithms — https://www.rfc-editor.org/rfc/rfc7518
- RFC 8037, CFRG Elliptic Curve Diffie-Hellman and Signatures in JOSE — https://www.rfc-editor.org/rfc/rfc8037
- libpep WASM 0.15.1 — https://www.npmjs.com/package/@nolai/libpep-wasm/v/0.15.1
