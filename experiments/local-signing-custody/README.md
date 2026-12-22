# Local signing custody for durable witnessed exact evidence

SPDX-License-Identifier: MIT

Place these three files in a new sibling directory named `local-signing-custody` beside `durable-witnessed-exact-evidence`, `durable-epoch-checkpoint`, `exact-evidence-log` and `portable-work-audit`. Existing sources remain unchanged.

Use the existing project's Node runtime with Ed25519, `node:sqlite`, well-formed string support and the installed dependencies required by the audit and witness modules. The existing witness module directory must be writable for its fixed SQLite files.

From the new directory, run `node --test custody.test.mjs` for the integration test and the small malformed-input test. Run `node custody.mjs` separately for a fresh demonstration with a compact public summary. Each invocation generates fresh synthetic material.

## Trust and custody

The parent runs two independent `runAudit()` episodes and serializes their actual canonical bundles and anchors. It establishes the fixture's trusted anchor schedule separately from append requests. The first position allows either genuine anchor so that a competing proposal can reach the durable vote lock. The second position allows only the second anchor.

The parent launches five local Node children with fixed roles `owner`, `v0`, `v1`, `v2` and `v3`. Each child generates a fresh Ed25519 signing key internally. Registration returns its role and public SPKI hex. No private signing key is exported, transported or deliberately persisted by this integration.

Each child initializes its own `witnessPolicy`, verifies its own roster entry and rejects subsequent initialization. The owner authorizes through the existing policy against its locally retained certified history and checkpoint. Each voter opens its own existing `openWitness` replica and passes complete evidence, history, checkpoint and authorization to its vote method. The policy and replica perform the evidence, proof, signature and durable ancestry checks. The parent independently verifies certificates before advancing the fixture.

The parent is the trusted bootstrap authority for this single-host demonstration. It supplies the initial roster and schedule. The children cannot independently establish whether that initial bootstrap was honest. Process separation does not provide independent administrators, remote attestation, protection from a privileged host, or a production key-management boundary.

## Exercise

1. Reject mismatched roster identities, repeated initialization, fake and substituted anchors, malformed proof text, an incorrect previous root and a forged owner signature.
2. Authorize two genuine competing initial leaves under the same predecessor. Obtain one vote for the first leaf.
3. Close and reopen `v0`'s same SQLite store inside the same child with its original in-memory key. Require the existing durable conflict refusal for the competing authorization and an identical signature on retry.
4. Certify the first append with `v0`, `v1` and `v2`. All four witnesses observe the verified history.
5. Check incorrect consistency, predecessor and second-position anchor inputs. Certify the second append with `v0`, `v1` and `v3`. The nonvoter `v2` observes it along with the other witnesses.
6. Reopen every voter store in its existing process. Require durable high-water rejection of the earlier valid checkpoint, confirm the current checkpoint and reject a stale vote at `v2`.

The integration test calls `runCustody()` once, reconstructs the public policy and committee, verifies both actual signed certificates and histories, and rebuilds the exact log proofs twice from the same canonical evidence. Replay is deterministic for those inputs. Fresh audit episodes and keys are intentionally random.

## Transport and failure handling

The child interface accepts only the fixed custodian roles. It uses direct Node spawning with `shell: false`, `windowsHide: true`, an OS and temporary-directory environment allowlist, and piped stdin/stdout. Child stderr is discarded. No command or database path comes from a request.

The protocol uses compact UTF-8 JSON lines with recursively sorted ASCII object keys and sequential request numbers. Each frame contains fewer than 12 MiB before LF. Each direction permits at most 40 frames. The codec limits depth to 20, nodes to 4096, container entries to 32 and individual string payloads to 1 MiB of UTF-8. Invalid UTF-8, BOMs, duplicate fields, alternate key orders, noncanonical numeric encodings and incomplete frames fail closed. Opaque evidence and proof strings retain their original contents. The existing policy applies its own document and proof limits. Each pipe permits one outstanding request. Responses are constrained to public shapes or a small refusal vocabulary.

Only explicit recognized policy errors produce the corresponding security refusal. Unexpected errors, malformed frames, missing replies, timeouts and abnormal exits fail the run. A successful run also requires the stop handshake and clean shutdown of all five children. The transport tests use fresh owner children without generating additional audit fixtures. They exercise malformed framing, invalid schemas, sequence errors, resource limits and premature EOF. Malformed initial frames must terminate with exit code 1 and no stdout reply. Child stderr is discarded, so these tests make no assertion about its contents. The parent requires a validated stop acknowledgment, finished stdin, stdout EOF and a zero-status unsignaled close from every child. A shutdown timeout triggers forced termination and the parent awaits actual close.

## Storage and limitations

`openWitness` determines each SQLite path in the existing witness module directory from the hash of the voter's public key. The integration never accepts caller-supplied paths. Both parent and voter check the expected database and sidecars before initialization. The supplied committee uses exclusive creation. The integration requires a canonical local witness directory and records directory and regular-file identities after successful initialization. The voter rechecks them before reopening. Cleanup derives filenames again from registered synthetic public keys. After a successful clean shutdown it attempts to unlink only matching regular, single-link database files without remaining SQLite sidecars. Uncertain files, failed runs and sidecars are left alone. This requires a trusted, stable local directory and filesystem throughout initialization, use, reopen and cleanup. Path checks and SQLite opens or unlinks are separate system calls. They cannot guarantee protection against concurrent hostile replacement, filesystem aliasing or inode reuse. Do not run in a directory writable by untrusted parties. Cleanup is best effort and may retain files.

Reopening a store is explicitly a same-process operation. The signing key stays in that process's memory. A genuine crash destroys access to that signing identity. There is no private-key backup, recovery, respawn, replacement signer or automatic continuation of the old roster. A lost child fails the run closed. A new invocation creates a separate fixture with fresh identities. SQLite durability does not recover a signing key or protect against host-level rollback.

Only synthetic fixture data is used. No real credentials, wallets, accounts, operational data or network service are required by this integration. It introduces no new cryptographic primitive and makes no production security proof.

## Verification status

Verified on Windows using Node.js 24.24.0: initial integration passed 2/2 tests in 101.774 s; independently reviewed final version passed 3/3 in 116.232 s. The full integration used two independently generated synthetic audit fixtures, five separate signing processes, durable conflict refusal across same-process store reopen, and externally verified certificates. Fresh child tests reject malformed frames or missing clean-stop handshake. No trusted host, remote administrative independence, recovered signing identity after crash or production security is established.
