# Certified Provisioning

MIT-licensed, synthetic, single-use provisioning and certified one-hop relay experiment for a trusted local host.

## Environment

Use Node.js 24 with the existing exact dependencies `jose@6.3.1` and `@nolai/libpep-wasm@0.15.1`. Preserve the existing lockfiles, dependency resolution layout and sibling modules `../verified-recipient-shares/recipient.mjs` and `../durable-epoch-checkpoint/epoch.mjs`. The checkpoint implementation uses the built-in `node:sqlite` module. No new package dependency is required.

Prepare the existing dependencies with `npm ci --ignore-scripts` in the relay and verified-recipient-shares directories using their respective lockfiles. Run the pilot only with a trusted, isolated, writable local temporary directory. Set up that directory outside the pilot before invocation. The following PowerShell example assumes the directory already exists and is reserved for this experiment.

```powershell
$env:TEMP = 'C:\isolated\astra-pilot'
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
node --test relay.test.mjs
node relay.mjs
```

On POSIX systems, set `TMPDIR` to an equivalent isolated local directory before running the Node commands. Keep the temporary directory stable and protected against pathname replacement throughout execution.

The normal CLI prints only the signed target receipt and recipient public key. The exported `run()` and `run('valid')` entry points return the same result shape. The exported frozen `variants` array enumerates the permitted synthetic modes. There is no network service or arbitrary command interface.

## Process boundaries

The coordinating parent launches the original six child roles, owner, setup, source, target, p0 and p1, plus four independent validator children, v0 through v3. This gives ten children and one coordinating OS process. Every child generates its own ephemeral Ed25519 signing key. The four original participants also generate independent X25519 keys. The parent receives public registrations and protocol messages and generates no private keys, distributed material or session shares.

The parent launches only the fixed relay entry point and allowlisted child roles, with shell execution disabled and a restricted environment. Canonical JSON lines travel over anonymous pipes. A frame is limited to 524288 bytes including the line terminator, allowing the signed artifact, ordered proofs and certificate to travel together. The existing twelve-message limit per child and thirty-second request timeout remain in effect. Individual proof, ciphertext and envelope bounds remain in place.

## Enrollment and provisioning

The protocol domain is `astra.certified-provisioning.v1`. The owner generates a fresh public base containing the work identifier, source and target contexts, challenge, epoch, expiry, authority public keys and all four validator public keys. The ten signing identities must be distinct. All signing keys are checked as canonical Ed25519 SPKI encodings.

The owner signs an enrollment covering the exact base and ordered original participant roster. Validators pin the complete base, their own registration and the original participant identities before final authorization. They independently verify the owner enrollment signature, the setup descriptor and the owner-signed final manifest against those pins.

Setup creates distributed attribute material only after checking enrollment. Its signed descriptor binds the enrollment and public blinding commitments. Four individually addressed compact JWEs use X25519 ECDH-ES and A256GCM. The endpoints receive the blinded global secret and each proxy receives its assigned factor.

Each proxy checks its factor-derived public commitment before generating local seeds. Endpoints check canonical nonzero blinded key material. Participants sign provisioning receipts binding their identities, enrollment, envelope digests, material types and applicable public pins. The owner checks those receipts and setup signatures before issuing the single final authorization. Original participants also check their own final identity and receipt digest.

The original actual-share checks remain in place. The source creates a fresh synthetic signed inner payload and a salted commitment, encrypts it and signs the public artifact. The two proxies produce ordered signed transformations using actual `VerifiableRekey2Batch` proofs. The existing recipient reconstruction implementation verifies each transformation against its pinned source and target points.

## Certified transition

The fixed deployment is `astra-certified-provisioning-local-v1`. All checkpoint operations use the existing `committee` implementation from the durable-epoch-checkpoint sibling. The pilot defines no replacement checkpoint signature format.

For a manifest `m`, signed original artifact `s`, ordered signed transformations `steps` and independently reconstructed final ciphertext `final`, let `H` be SHA-256 encoded as lowercase hexadecimal over the UTF-8 bytes of the relay's canonical JSON encoding.

| Value | Derivation |
| --- | --- |
| Genesis | `H([D,'genesis',s,m])` |
| Seed and commitment | Canonical base64url decoding of `s.body.commitment` to 32 bytes, encoded in hex |
| Work ID | Original base64url `m.base.work` |
| Owner and voter keys | Canonical Ed25519 SPKI DER encoded in hex |
| Configuration | Existing committee configuration derived from authenticated pins |
| Epoch | Fixed first transition, epoch 1 |
| Previous | Committee genesis digest at epoch 0 |
| Ciphertext | `H([D,'ciphertext',final])` |
| Evidence | `H([D,'evidence',s,steps])` |
| Expected tip | Epoch 1 and `committee.digest` of the independently derived complete proposal |

Here `D` is the certified provisioning domain. The signed artifact includes its source signature. The ordered evidence includes both signed proxy transformations and their actual proof strings. The manifest is the verified body of the owner authorization.

After final provisioning authorization, the owner independently verifies the original source signature and both ordered transformation signatures and proofs through `chain`. It authorizes exactly one transition using its local private key and the committee genesis checkpoint. The synthetic `false-evidence` fault changes one evidence hex digit before the owner signs, after successful proof verification.

Each validator independently reconstructs the proposal from its pinned manifest, the signed artifact and both signed transformations. It checks the exact proposal fields against its own result before voting. The existing replica verifies the owner's transition signature and predecessor, commits the vote lock and signs the vote using the validator's local secret. A validator accepts only one vote request.

Every voting validator creates a separate directory using `mkdtempSync` beneath the OS temporary directory with prefix `astra-cert-`. It initializes a local `vote.sqlite` replica, calls `vote(authorization, [], committee.genesis)` and closes the replica in a `finally` block. The pilot performs no explicit deletion or unrelated filesystem writes. SQLite manages its own database and transactional journal files. Temporary databases remain after the run. Repeated tests consume additional temporary storage.

The parent collects all four real votes and verifies two overlapping three-member certificates to exercise every validator. It delivers exactly three votes in the normal certificate. The target independently reconstructs the actual proofs and complete expected proposal, checks the authorization header and calls `committee.history([certificate], expectedTip)` before decrypting. The existing committee checks the owner signature, exactly three distinct registered voter signatures and the anchored transition.

After successful decryption, the target checks the inner source signature, manifest, work and salted commitment. It signs a receipt containing the verified 64-character lowercase hexadecimal `certificateTip` alongside the existing receipt fields. The parent independently compares the signed receipt to its expected result and returns only the receipt and recipient public key. The receipt attests to the target's checks. The public result alone does not contain the certificate or evidence needed for a third party to repeat the full verification.

## Negative cases

All original modes remain available with their original rejection phases. They exercise share delivery, incorrect contexts and recipients, corrupted authentication, proof changes, duplicate delivery, forged owner authorization, swapped proof order, replay, bad pins, malformed envelopes, setup substitution, enrollment replay, inconsistent factors, receipt substitution and attempts to bypass finalization.

| Additional mode | Expected rejection phase | Condition |
| --- | --- | --- |
| `missing-votes` | `receive` | Only two votes reach the target |
| `duplicate-votes` | `receive` | One valid voter appears twice |
| `unknown-vote` | `receive` | A voter identifier is outside the pinned committee |
| `corrupted-signature` | `receive` | A vote signature has a changed hex digit |
| `false-evidence` | `vote` | A genuine owner signature covers an incorrect evidence digest |
| `certificate-substitution` | `receive` | An intact owner-signed, quorum-certified transition from a separate successful run accompanies the current run's unchanged signed artifact and ordered proofs |
| `artifact-substitution` | `receive` | The delivered artifact ciphertext changes after certification, invalidating its source signature |
| `step-substitution` | `receive` | The first signed step replaces the second |
| `unauthorized-receive` | `unauthorized-receive` | The target receives an artifact and proofs without a certificate |
| `transition-replay` | `transition-replay` | The owner receives a second transition request |
| `validator-base` | `validator-authorization` | A validator pinned a different challenge |
| `validator-registration` | `validator-pin` | A validator's registered key is swapped with another voter |
| `validator-authorization` | `validator-authorization` | A validator receives a corrupted final owner signature |
| `validator-replay` | `validator-replay` | A validator receives a repeated vote request |

The certificate-substitution fixture first completes a separate valid run, including certificate verification, target receipt verification and successful worker shutdown. It retains the verified certificate privately in memory. A fresh run verifies its own certificate and checks that the donor work, configuration, evidence and ciphertext digests differ before substituting only the certificate. Donor failures and receipt validation failures after unexpected target acceptance have separate rejection phases. This exercises cross-run substitution. It does not simulate conflicting certificates under identical committee pins.

The test file exercises the public `run` entry point, checks rejection phases and independently verifies the target receipt signature, domain separation, tip binding, output allowlist and fresh identities across runs. The fault-injection modes are confined to the enumerated synthetic fixture.

## Verification status

On Dec. 22, 2026, the full public entry-point suite passed 38/38 tests on Windows, Node 24.24.0 (135.33 seconds). The independent review and all implementations used GPT-6.3 Astra. These are functional synthetic tests, not a cryptographic proof or production audit. Phase-based rejection assertions may also pass for unrelated worker failures; a future diagnostic improvement must distinguish protocol rejection from transport or process failure. The current relay collects all four votes to exercise every worker; it does not demonstrate availability with one validator offline.

## Trust and limitations

Trusted same-host pipe registration establishes identities. The parent controls bootstrap, process launch and message routing. A sufficiently privileged local observer can inspect or replace processes. Setup necessarily knows the distributed material it generates. It does not receive the proxies' local rekeying seeds or actual session shares.

The existing SQLite replica provides a durable vote lock within the run. Signer identities are ephemeral. The pilot does not persist private keys, restore identities across restarts or reopen prior validator databases. Retained vote databases do not establish continuity for newly generated identities. The one-shot validator state machine is an additional local restriction.

The certificate establishes the checked transition from the pinned genesis to the exact expected tip. It provides no proof of the latest epoch on a network and no distributed synchronization or availability guarantee.

The target already holds its session key before certificate delivery. The certificate requirement is an honest-software gate. A malicious target with access to its key can bypass that gate and attempt decryption independently. The pilot provides no malicious endpoint control, hardware enforcement, remote attestation or secure-erasure guarantee.

Use only synthetic fixtures on a trusted isolated host. This is an experimental integration with no production, independent audit, post-compromise or post-quantum security claim.

## References

- RFC 7516, JSON Web Encryption — https://www.rfc-editor.org/rfc/rfc7516
- RFC 7518, JSON Web Algorithms — https://www.rfc-editor.org/rfc/rfc7518
- RFC 8037, CFRG Elliptic Curve Diffie-Hellman and Signatures in JOSE — https://www.rfc-editor.org/rfc/rfc8037
- libpep WASM 0.15.1 — https://www.npmjs.com/package/@nolai/libpep-wasm/v/0.15.1
