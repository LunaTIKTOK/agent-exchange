# Proof-gated epoch checkpoint

An integration experiment that verifies an actual encrypted-work transformation before each validator votes to certify the new ciphertext. A signed assertion that an update is valid is not sufficient.

**Dec. 22, 2026 verification:** built and reviewed by Astra 6.3 on a Windows PC, Node 24.24.0. Eight integration tests passed. The three unchanged and integrated suites passed **32/32 tests** in a clean repository-shaped checkout.

## Run

From the repository's `experiments` directory:

```sh
cd blind-work-transform
npm ci --ignore-scripts --no-audit --no-fund
cd ..
node --test --test-concurrency=1 blind-work-transform/pilot.test.mjs durable-epoch-checkpoint/epoch.test.mjs proof-gated-epoch/gate.test.mjs
```

The pinned Apache-2.0 Rust/WASM dependency belongs to the blind transformation module. The tests use synthetic artifacts and keys, local child processes and small temporary SQLite files. The temporary directories remain after the tests. No network service, real money, credentials or external accounts are used while running the tests.

## What is composed

1. **Enrollment:** trusted provisioning independently pins the original agent public key, signed manifest, work ID, salted work commitment, original ciphertext digest, ordered libpep factor commitments, owner key and fixed validator roster. All six role keys are distinct. The pinned genesis digest commits to those values.
2. **Authorization:** the owner signs a proposal for exactly the enrolled genesis-to-epoch-one transition. It binds the configuration, prior head, immutable work commitment, reconstructed ciphertext digest and domain-separated digest of the exact ordered proof inputs.
3. **Voting:** each validator independently invokes the real public proof verifier in a child process, reconstructs the ciphertext, compares the computed hashes against the authorization and only then invokes the durable vote lock.
4. **Public verification:** a quorum certificate is not sufficient. Re-run the actual proof chain, compare the result with the certified proposal, and check owner and committee signatures. Observing the valid certificate persists the high-water checkpoint. Replays of the exact certificate can verify as evidence, not trigger a new action.

The integration uses the tested sibling modules unchanged. An adversarial test makes a valid raw quorum certificate on a fabricated evidence digest using deliberately duplicated synthetic key/storage fixtures, then proves that both public verification and observation reject it. Do not duplicate operational signer storage.

## Conditional safety argument

Under sound reconstruction proofs for the pinned factors, authentic enrollment, signature unforgeability, binding hash encodings, correct pinned validator code and at most one Byzantine validator, a three-of-four certificate includes at least two honest voters who independently checked the same reconstruction. The intersection argument in Durable Epoch Checkpoint prevents two conflicting certificates under persistent non-equivocation. Rechecking the proof during public verification prevents treating even a raw signed quorum as a valid transformation without matching evidence.

This composes the *specific*, local properties; it is not a composable cryptographic security theorem. The public proof checks the transformation of the enrolled ciphertext, not whether the initial encrypted message equals an agent's claim or whether that claim is true. The original blind transformation's recipient check is needed to authenticate the recovered original artifact. The trusted test harness knows all secrets and no independently administered machines were exercised.

## Boundaries

Exactly one transition per enrollment. A second epoch is deliberately rejected. No secure key distribution, network freshness, full consensus/liveness, malicious storage rollback protection, post-compromise or post-quantum security, cross-algorithm transform, or proof of recipient public-key correspondence. Fixed trusted enrollment, one authoritative database per validator, and correct local execution are assumptions. The gate is not an OS security boundary against a signer that can bypass it. Inputs are ordinary parsed data, not hostile in-process JavaScript proxies; external transport and resource limits are required.

Next: prove and implement a sequence of independently authorized transitions with fresh destination contexts, pinned key correspondence, and rejection of recycled update evidence. Then assess post-compromise security against explicit key/token exposure schedules and eventual proof-carrying multi-host key establishment.

Original pilot code MIT; underlying dependencies retain their licenses. See [libpep and n-PEP](https://github.com/NOLAI/libpep), the [verifiable-transcryption research](https://doi.org/10.1145/3847192.3847358), and [Byzantine Quorum Systems](https://users.ece.cmu.edu/~reiter/papers/1998/DC.pdf).
