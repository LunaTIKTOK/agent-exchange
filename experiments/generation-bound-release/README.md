# Generation-bound certified key release

This bounded synthetic integration runs two independent certified-release episodes under one generation authorization root. Every work custodian must accept the next certified generation before work setup, provisioning, source issuance or target issuance.

## Layout

The tested generation-bound pilot lives in `generation-bound-release` alongside the existing certified release, generation authorization, durable committee and recipient-share modules.

The original certified release, generation, committee and recipient-share modules remain unchanged.

## Running

Use Node.js 24.24.0. Install each directory's pinned dependencies with `npm ci --ignore-scripts` in `generation-bound-release`, `generation-authorization` and `verified-recipient-shares` using their own lockfiles. Configure a trusted isolated writable temporary directory before running the test commands from the `experiments` directory. The pilot uses the existing JOSE, Noble and libpep WASM packages.

```sh
node --test generation-bound-release/relay.test.mjs
node generation-bound-release/relay.mjs
```

The relay accepts no public CLI arguments. The exported `run()` accepts only enumerated synthetic modes. The transport diagnostic accepts only its two fixed modes. Neither API accepts a pathname, executable, shell command, external key, enrollment or checkpoint.

## Two levels of authorization

Five generation-control children remain alive across both episodes. `gowner` holds the generation owner signing key. `g0` through `g3` hold the keys corresponding to generation voter IDs `v0` through `v3`. Each creates its own signing key and registers its public SPKI. Each voter opens a separate local SQLite replica once and retains it across both episodes.

Each episode launches ten fresh work children. The work owner, setup authority, source, target, proxies and four work validators register independently. Registration creates the identity keys needed for enrollment. Work-specific global material, factors, transcryptors and session keys are created only after generation admission.

The parent distributes a pinned generation root, previous history, expected checkpoint, complete initial work roster and fresh context and challenge. Every participant verifies the previous history and independently prepares the expected generation manifest. Proxy labels commit to the complete initial roster, role, context and challenge. Ed25519 registration SPKIs are decoded from base64url to lowercase DER hex. X25519 public coordinates are encoded as the standard DER SPKI prefix followed by the raw 32-byte coordinate.

Each proxy checks the complete manifest against its bootstrap, checks both proxy registrations and creates its possession proof with its locally retained Ed25519 registration key. The proof binds the registered X25519 public coordinate. It does not independently prove possession of the X25519 private key. Successful provisioning exercises that key through authenticated decryption. The parent collects public proofs only.

The generation owner independently authorizes the enrollment. Each voter checks its local predecessor and enrollment before using the existing durable voting API. The parent assembles an owner authorization and three votes. All four generation voters and the generation owner observe the resulting certified history and check the exact pending enrollment, authorization and candidate tip before advancing. The fourth voter also observes the certificate when its own vote is omitted.

Every work child verifies that the appended history contains its exact previous prefix and expected manifest. It derives the candidate checkpoint with `candidateTip` and verifies the full history against that checkpoint. The admission command supplies no independently trusted new tip. Proxies additionally check their own proof in the admitted enrollment.

The parent starts the work protocol only after all ten admissions succeed. Each child retains a local admission gate and checks the expected work base and registration roster at the relevant state transition. The all-child barrier relies on the trusted parent. An individual child has no independently authenticated evidence that every other child admitted the history.

## Work and release binding

The work domain is `astra.generation-bound-release.v1`. The generation policy, epoch and tip are included in the work base. Domain-separated hashes of the generation fields, context and challenge derive the work identifier, challenge and source and target encryption contexts.

Each fresh work committee retains its own epoch-one transition. Generation epochs advance from one to two independently of those work epochs.

The owner-signed enrollment and final authorization cover the generation-bound base. Existing manifest hashes therefore bind provisioning, the source artifact, signed transformations, encrypted shares, the inner synthetic payload and the final receipt to that generation. The transformation factors also use the derived source and target contexts.

The existing work owner authorization, three-of-four work certificate, proxy transformation checks, target authorization, actual share verification, duplicate protections and exact delivery checks remain in the execution path. Target share generation still requires the certified work transition.

The parent verifies the first target signature and all expected receipt fields before launching the second episode. A successful invocation returns one generation policy digest and two signed receipts. Each receipt contains the exact generation policy, generation epoch, generation tip and work certificate tip. Public signer identities are included. Private keys, raw shares, setup factors, plaintext and internal histories are excluded.

## Focused tests

The suite checks both successful signed receipts, consecutive generation epochs, stable policy, distinct generation and work tips, fresh work identities, signature binding, output shape and fixed mode selection.

Generation failures are injected into the second episode after a successful first episode. They cover a premature base request, a seal request while setup alone remains unadmitted, insufficient generation votes, an intact prior certificate substituted into the new enrollment, a same-epoch certificate from a distinct root, swapped actual proxy transport keys, a stale expected checkpoint, repeated admission and a correctly signed receipt containing the wrong generation tip. The foreign-generation fixture first completes and verifies a separate two-episode history using independent control workers. Only its public certificate is substituted into the local enrollment. A proposal mismatch can reject this splice before signature verification.

Selected work failures check early and uncertified target issuance, missing work votes, a foreign work certificate, missing release authorization, duplicate release, incomplete target shares and an incorrect actual target share. Failure diagnostics distinguish parent validation, confirmed child rejection and transport failure. Envelope counters apply to the failing episode. `generationAdmitted` records the parent's receipt and validation of all ten admission replies. `setupStarted` records dispatch of a work command after that barrier. Neither flag establishes execution of key generation. `preAdmissionSetupResponses` counts observed seal or provision result frames before the barrier, which cause failure. The early seal probe requires the specific local generation-required rejection before enrollment processing. Registration identity keys already exist at that point. The replay probe completes all admissions without dispatching work.

Only enumerated validation errors and local validation rejections are classified as generation input failures. Unexpected library, runtime and storage errors fail closed. A confirmed protocol rejection requires a matching rejection frame and child exit status. Unclean shutdown of another worker invalidates an otherwise expected rejection or successful result.

The focused suite does not rerun the historical certified-release suite.

## Bounds and trust assumptions

Each root is limited to two episodes, five stable generation children and ten ephemeral work children per episode. The foreign-generation test runs an additional independent root sequentially before the root under test. Each child has a 20-frame limit in each direction. Canonical JSON frames are bounded to 1 MiB. Requests retain the existing 30-second timeout and bounded shutdown behavior.

The parent, local process launcher, initial registration channels, root distribution, checkpoint distribution and local filesystem are trusted bootstrap infrastructure. A fresh invocation establishes a fresh root. The receipt policy digest identifies the root policy within the invocation. Independent external authentication of that policy is outside this fixture.

Generation voters use exclusively created SQLite databases beneath local temporary directories. Work voters retain the existing temporary replica behavior. Generation replicas are closed synchronously on normal stdin completion or process exit where possible. Forced termination can prevent these callbacks. No deletion or cleanup of database files is performed. Repeated tests accumulate temporary files. The host temporary directory and database paths must remain trusted throughout execution.

This is a same-host synthetic demonstration. The process boundaries do not establish protection against a compromised host or parent. The integration makes no production, recovery, secure-erasure, rollback-resistant storage or crash-resumption claim. Both episodes independently provision work and encrypt separate synthetic payloads. Distinct observed identifiers do not establish fresh entropy, independent trust bootstrap or post-compromise security. No previously encrypted plaintext is migrated between generations. The generation owner retains its checkpoint in memory. Only the generation voters maintain durable local high-water checkpoints. Newly launched work children rely on the parent's supplied root and predecessor.

## Verification status

On Dec. 22, 2026, the reviewed full suite passed 20/20 tests on Windows Node.js 24.24.0 (416.31 seconds). Two real synthetic encrypted work releases were conducted beneath one stable generation authorization root; new negative probes rejected mixed, stale, foreign and prematurely used generation evidence. Both implementation and separate source review used GPT-6.3 Astra. These are functional tests, not a third-party security audit or formal cryptographic proof.