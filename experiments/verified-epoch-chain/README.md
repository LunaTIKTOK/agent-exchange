# Verified Epoch Chain

Bounded synthetic research pilot for one signed work artifact, four contexts, two ordered proxies and three ciphertext transitions. No live data, network service, external payment or real custody is involved.

## Run

Keep this directory beside `durable-epoch-checkpoint` and `verified-recipient-shares`. On Node 24.24.0, run `npm ci --ignore-scripts` here and in `../verified-recipient-shares` using their included lockfiles, both pinning `@nolai/libpep-wasm` 0.15.1. The runtime must support the sibling SQLite implementation.

```sh
node --test verified-chain.test.mjs
```

The test creates disposable SQLite files under a new operating-system temporary directory. It closes connections and leaves those files in place. It performs no recursive deletion.

## Trust and verification

Trusted setup signs one salted work message with the agent's Ed25519 key and encrypts the resulting artifact once. Each context name binds deployment, work identifier, commitment, epoch and a fresh nonce. The manifest independently records four session public keys, two fixed blinding commitments and eight individual per-context factor pins and public share statements.

The trusted external manifest digest authenticates the setup. Each public statement is verified with `SessionKeyShareProof.verify` against its role's blinding commitment and pinned group point. The imported recipient verifier checks the individual factor pins and reconstructs the ordered batch transitions using fresh WASM inputs. No combined transition pin is used.

The worker receives one proxy rekey seed, two context names and its exact input ciphertext. It receives no private share, blinding factor, blinded global secret or work plaintext. Process isolation here limits the worker input. It provides no independent custody guarantee.

Owner authorization, replica voting, append and public replay verify the applicable evidence. The evidence includes the exact prior ciphertext, previous certificate digest, work binding, epoch, endpoints and ordered batch proofs. The proposal commits to this evidence and the reconstructed output ciphertext. The existing durable committee supplies authorization checking, three distinct votes from four configured voters, certificate verification, history validation and persistent replica locks.

Callers must supply a trusted manifest anchor and independently maintained expected head. A self-consistent historical prefix can still verify against its own historical head. Persistent replica highwater protects local voting and observation across reopen under the existing committee's storage assumptions. It cannot protect against restoring an older copy of the entire storage environment.

## Private delivery boundary

The harness produces separate serialized deliveries for each epoch. Setup verifies actual private shares before source encryption and derives each pinned session public key from verified shares. `openFinal` accepts the final delivery, blinded global secret, public agent key and public history inputs. It requires epoch three, the pinned destination context, correctly ordered roles, both verified actual shares and the expected destination public key. It then decrypts and verifies the work commitment and original signature.

Public verification authenticates the proof statements and certified transformations. It cannot establish delivery or possession of a corresponding private scalar. The substitution test preserves the certified public history while replacing a final scalar with an earlier scalar and requires local opening to fail. There is no recipient receipt claim.

The synthetic harness retains access to all four separate deliveries and both proxy seeds. Never give that harness to a recipient. Combining private shares from different epochs may expose a transition relation. Separate serialized deliveries demonstrate the intended interface only. They provide no secure erasure or real independent custody.

## Bounds and assumptions

The chain accepts at most three transitions, two proofs per transition, four voters and exactly three certificate votes. JSON must round-trip exactly through JavaScript parsing and serialization. History is limited to 1 MiB, manifest and individual evidence to 256 KiB, ciphertext and batch proof strings to 64 KiB each, and worker input to 128 KiB. Worker execution has a 15-second timeout. The imported recipient verifier supplies its additional canonical encoding and cryptographic input checks.

Security depends on the existing peer implementations, their exact library version and mathematical assumptions, the soundness of the library's share and rekey proof verification, the underlying group's discrete-log assumptions, Ed25519 signature security, SHA-256 collision resistance, fresh randomness, authenticated setup and independent protection of keys and durable state. The quorum argument assumes at most one Byzantine voter and honest voters enforcing durable locks. No new proof system or mathematical security result is claimed.

The primary implementation sources are `../verified-recipient-shares/recipient.mjs`, `../durable-epoch-checkpoint/epoch.mjs`, and `../multi-epoch-chain/chain.mjs`. See [libpep](https://github.com/NOLAI/libpep), the [verifiable transcryption paper](https://doi.org/10.1145/3847192.3847358) and [n-PEP](https://jobdoesburg.nl/docs/n-PEP-STM2026.pdf) for the cryptographic assumptions. Full replay currently repeats the work of each prior transition; this is not a succinct proof or a scalable production consensus system.

## Verification status

Tested on Windows on Node 24.24.0 with the locked libpep WASM 0.15.1 and previously tested sibling implementations. The integrated three-epoch test passed in 54.5 seconds, including forged quorum evidence, wrong individual pins, substituted private shares, and durable reopen. This is an MIT-licensed research experiment, not a production security assurance.
