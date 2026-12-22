# Certified Key Release

MIT-licensed synthetic single-use experiment for a trusted local host. The protocol domain is `astra.certified-key-release.v1`. The deployment is `astra-certified-key-release-local-v1`.

## Environment

Use Node.js 24, `jose@6.3.1` and `@nolai/libpep-wasm@0.15.1`. Preserve the existing lockfiles, dependency resolution layout and sibling modules `../verified-recipient-shares/recipient.mjs` and `../durable-epoch-checkpoint/epoch.mjs`. The checkpoint implementation uses built-in `node:sqlite`.

Prepare dependencies with `npm ci --ignore-scripts` in the relay and verified-recipient-shares directories using their respective lockfiles. Reserve a trusted isolated writable local temporary directory before running the experiment.

```powershell
$env:TEMP = 'C:\isolated\astra-pilot'
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
node --test relay.test.mjs
node relay.mjs
```

On POSIX systems set `TMPDIR` to an equivalent protected directory. Keep the directory stable against pathname replacement throughout execution.

The CLI prints only the signed target receipt and recipient public key. The exported `run()` and `run('valid')` return the same shape. The frozen `variants` array enumerates synthetic modes. There is no network service, arbitrary command interface or deployment step.

## Process boundaries

The coordinating parent launches ten child processes for owner, setup, source, target, p0, p1 and validators v0 through v3. Each child generates an ephemeral Ed25519 signing key. Source, target and both proxies generate independent X25519 keys. The parent handles registrations and protocol messages without generating session shares or private keys.

The parent launches the fixed relay entry point with allowlisted roles, shell execution disabled and a restricted environment. Anonymous pipes carry canonical JSON lines. Frames are bounded at 524288 bytes including the terminator. The request timeout is thirty seconds. The per-child message limit is fourteen to accommodate explicit state observations. Individual ciphertext, proof and envelope bounds remain in place.

## Enrollment and provisioning

The owner establishes fresh work, source and target contexts, challenge, epoch, expiry and authenticated registration pins. All ten Ed25519 signing identities must be distinct. The owner signs the enrollment covering the exact base and participant roster. Validators independently pin the base, their own registrations and participant identities.

Setup verifies enrollment before generating distributed attribute material. It signs the descriptor and individually addressed provisioning envelopes using X25519 ECDH-ES and A256GCM. Endpoints receive the blinded global material. Each proxy receives its assigned factor and checks its public blinding commitment before generating its local rekeying seed.

Provisioning receipts bind identities, material types, enrollment, envelope digests and applicable pins. The owner checks signatures and receipts before issuing final authorization. Participants verify the final manifest against their own registrations and receipts. Validators verify enrollment, descriptor and authorization against their independent pins.

The target's provisioning JWE contains blinded global material. No target session-share JWE is issued during provisioning.

## Source issuance and transformation

Each proxy initially accepts only source share issuance. Its signed share envelope includes a null `certificateTip`. The protected JWE `kid` hashes the full binding. The source checks the actual delivered scalar with `verifyActualShare` against its authorized blinding and source factor points. Only two distinct verified shares permit session derivation. The source uses a separate temporary session wrapper to inspect the public point before constructing the session retained for encryption. Its derivation counter records completed key activation. The target constructs its session exactly once.

The source signs a fresh synthetic inner payload, computes its salted commitment, encrypts the payload and signs the public artifact. Each proxy requires exactly one preceding source issuance and performs its own ordered `VerifiableRekey2Batch` transformation. It retains its local transcryptor and records the signed artifact digest and ordered signed transformation prefix through its own step.

The source wrong-share fixture uses an unrelated random context. It never generates a target share to exercise a source failure. The wrong-key fixture uses an unrelated ephemeral encryption key.

## Certified transition

The existing durable checkpoint committee supplies all transition, vote and certificate operations. Let `H` denote SHA-256 in lowercase hexadecimal over canonical UTF-8 relay JSON. Let `D` denote the release domain, `m` the verified manifest, `s` the signed artifact and `steps` the ordered signed transformations.

| Value | Derivation |
| --- | --- |
| Genesis | `H([D,'genesis',s,m])` |
| Seed and commitment | Decode `s.body.commitment` as canonical base64url and encode its 32 bytes in hex |
| Work ID | `m.base.work` |
| Owner and validator keys | Canonical Ed25519 SPKI DER in hex |
| Configuration | Existing committee configuration derived from authenticated pins |
| Epoch | 1 |
| Previous | Committee genesis digest |
| Ciphertext | `H([D,'ciphertext',final])` |
| Evidence | `H([D,'evidence',s,steps])` |
| Expected tip | Epoch 1 and the committee digest of the independently reconstructed proposal |

The owner reconstructs both transformations with the existing recipient implementation before authorizing one transition. Each validator independently reconstructs the expected proposal, checks exact equality and employs its local replica to verify authorization and commit a vote lock before signing.

Each voting validator creates a separate `astra-cert-` temporary directory and initializes `vote.sqlite`. It calls `vote(authorization, [], committee.genesis)` and closes the replica in a `finally` block. SQLite creates its own database and journal files. Temporary databases remain after execution. Repeated tests consume additional storage.

The parent collects four genuine votes and verifies two overlapping three-voter certificates. The ordinary delivery uses the first three votes. This exercises all validators without demonstrating offline availability.

## Proxy release gate

Each proxy independently requires its own completed transformation, exactly one previous source issuance and an unused target release. It requires the complete signed artifact, ordered signed steps and certificate.

`certified(m, artifact, steps, certificate)` reconstructs the actual ciphertext, verifies the signed artifact and transform proofs, derives the expected proposal, compares the authorization proposal and calls `committee.history([certificate], expectedTip)`. The existing committee checks the owner signature, exactly three registered distinct voter signatures and the anchored transition.

The proxy also compares the certified artifact and ordered transformation prefix to its own recorded work. Only successful verification permits the call to `attributeSessionKeyShareWithProof` for the target context. The target share is then sealed and signed. The verified 64-character lowercase hexadecimal tip enters the share binding, the protected `kid` through the binding hash, and the signed envelope through the complete binding. A second release is rejected.

A target can request early issuance. An honest proxy rejects that request before generating a target share. Each proxy verifies the certificate and its own recorded transformation prefix before entering the target generation path. This is an implementation property of the supplied state machines under trusted bootstrap and host assumptions. It does not independently establish confidentiality against a malicious intended recipient.

## Target authorization and receipt

The target independently verifies certification before accepting either scalar. It pins the verified tip, canonical certificate digest, signed artifact digest, ordered signed step digests and ordered proof digests. A second release authorization is rejected.

Each accepted envelope must match the pinned tip and exact manifest, issuer, recipient, context and JWE header. The endpoint decrypts each share and calls `verifyActualShare` on the actual scalar. Distinct proxy identities and the same verified tip are required for both shares. Session derivation occurs once after both checks succeed.

The final receive command must reproduce all pinned inputs. The target repeats certificate verification and checks the derived key's tip before decrypting. Even another valid voter subset for the same proposal fails the exact certificate pin. After decryption the target checks the inner source signature, manifest, work and salted commitment.

The target signs a receipt containing the verified certificate tip. The parent independently checks the complete expected receipt. The public result contains only the signed receipt and recipient public key. It does not expose sufficient evidence for independent third-party reconstruction of the certificate.

## Negative coverage

The suite retains the previous synthetic modes and positive receipt checks. Source delivery, setup, enrollment, authorization, malformed data, replay, role substitution, validator registration and proof substitution remain covered.

| Mode | Expected phase | Condition |
| --- | --- | --- |
| `early-target-issue` | `early-target-issue` | Target issue requested before transformation |
| `uncertified-target-issue` | `uncertified-target-issue` | Target issue requested after transformation without a certificate |
| `missing-votes` | `proxy-release` | Two votes |
| `duplicate-votes` | `proxy-release` | Duplicate voter |
| `unknown-vote` | `proxy-release` | Unregistered voter |
| `corrupted-signature` | `proxy-release` | Changed vote signature |
| `false-evidence` | `vote` | Genuine owner authorization over incorrect evidence |
| `certificate-substitution` | `proxy-release` | Genuine certificate from another successful run |
| `foreign-target-certificate` | `target-authorization` | Genuine foreign certificate presented directly to the target |
| `missing-target-share` | `missing-target-share` | Receive attempted after exactly one verified share |
| `duplicate-release` | `duplicate-release` | Repeated proxy target issuance |
| `wrong-certificate-tip` | `target-accept` | Genuine proxy signature and matching protected header over an incorrect tip |
| `wrong-target-share` | `target-accept` | Valid target proof paired with a different actual scalar |
| `missing-release-authorization` | `target-accept` | Genuine certified proxy envelope delivered without target authorization |
| `alternate-certificate` | `receive` | Independently valid alternate voter subset with identical tip |
| `duplicate-target-share` | `duplicate-target-share` | Repeated first target envelope |
| `release-replay` | `release-replay` | Repeated target authorization |
| `artifact-substitution` | `receive` | Altered signed artifact |
| `step-substitution` | `receive` | Repeated first transformation |
| `swapped-proof` | `receive` | Reversed signed transformations |
| `unauthorized-receive` | `unauthorized-receive` | Receive before release authorization |
| `transition-replay` | `transition-replay` | Repeated owner transition |
| `validator-base` | `validator-authorization` | Different pinned challenge |
| `validator-registration` | `validator-pin` | Swapped validator registrations |
| `validator-authorization` | `validator-authorization` | Corrupted final owner signature |
| `validator-replay` | `validator-replay` | Repeated vote request |

Both foreign-certificate fixtures complete an independent successful donor run, including receipt verification and worker shutdown. The donor certificate remains in memory. The fresh run checks that work, configuration, evidence and ciphertext differ before substituting only the certificate. These fixtures exercise cross-run substitution without manufacturing signatures.

The parent observes actual target issue responses and rejects any observed before its own successful certificate verification. Proxy state observations report target generation counts. Target observations report authorization, retained verified share count, actual key presence and derivation count. The normal path checks the absence of a target key before authorization and after the first verified share. The missing-share fixture also submits a real receive request at that point.

Ordinary run failures expose fixed phase, origin, reason and envelope counts. A confirmed child rejection requires a canonical allowlisted rejection frame, exit status 2 and no signal. A worker failure during cleanup disqualifies a protocol result. Explicit parent validation, unexpected parent exceptions, timeout, worker failure and unexpected acceptance have separate origins. The reason `invalid` alone never establishes protocol rejection. Tests require exact origins, reasons, phases and envelope counts.

Only explicit relay rejections produce child protocol frames. The decryption boundary recognizes the two specified JOSE exception classes. The share verifier recognizes malformed proof JSON and selected validation errors from the supplied recipient implementation. The checkpoint history boundary recognizes selected validation errors from the supplied committee implementation. Unknown library errors, WASM failures and unexpected exceptions fail closed without a protocol frame. The message allowlists depend on the pinned sibling implementations and require review when those change.

The separate `transportProbe` test helper starts only a fixed synthetic owner child and completes registration before fault injection. The crash fixture emits a rejection frame followed by exit status 1. The timeout fixture leaves one request unanswered with a 250 ms request deadline. Neither fixture changes the normal thirty-second deadline or the public `run` variants.

## Trust and limitations

The local bootstrap and host are trusted. The parent controls registration, process launch and routing. Setup knows the distributed material it generates. Source already knows the original plaintext and can disclose it. This experiment provides no secrecy from source.

The release gate assumes at least one honest proxy withholds its required share until independently verified certification. It does not protect against collusion that supplies equivalent material, privileged process inspection, a compromised host or compromised bootstrap. Once the necessary shares are released, a malicious target may retain them and use its derived key independently. Exact receive checks constrain the supplied target implementation. They cannot force a malicious endpoint to erase copied material.

Section 6 of [n-PEP: Transitive and Distributed Blind Pseudonymization](https://jobdoesburg.nl/docs/n-PEP-STM2026.pdf#page=11) assumes DDH hardness in Ristretto255 and at most n−1 compromised transcryptors. Its attribute confidentiality attacker excludes the sender and recipient. The paper's argument does not automatically cover a malicious intended target denied release.

For this two-proxy implementation, the conditional key-composition argument is `y_t = blindedGlobal × share_0(t) × share_1(t)` in the scalar field. If one required nonzero scalar remains unknown, the target lacks a factor needed by the ordinary key-construction procedure. This reasoning assumes appropriate PRF security and context separation, no relevant scalar leakage through commitments, proofs or transformation transcripts, and no alternative disclosure of equivalent material. These assumptions have not been independently proved for the denied-release scenario. The pilot establishes no independent formal confidentiality guarantee for that attacker.

There is no secure-erasure, hardware enforcement, remote attestation, post-compromise or post-quantum guarantee. Ephemeral signing identities and retained SQLite vote databases do not establish continuity across runs. The certificate establishes a transition from the pinned genesis to the exact expected tip. It does not establish network freshness, synchronization or availability.

## Verification status

On Dec. 22, 2026, the full synthetic entry-point suite passed 52/52 tests on Windows using Node.js 24.24.0 (192.55 seconds). The implementation and separate source review used GPT-6.3 Astra. The synthetic checks provide functional coverage, not formal cryptographic verification, production security, or an independent third-party audit.

## References

- RFC 7516 — https://www.rfc-editor.org/rfc/rfc7516
- RFC 7518 — https://www.rfc-editor.org/rfc/rfc7518
- RFC 8037 — https://www.rfc-editor.org/rfc/rfc8037
- libpep WASM 0.15.1 — https://www.npmjs.com/package/@nolai/libpep-wasm/v/0.15.1
