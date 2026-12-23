# Application-level work evidence pilot

An independent research prototype addressing [ANP issue #94](https://github.com/agent-network-protocol/AgentNetworkProtocol/issues/94). This is an experimental application profile without ANP specification or SDK conformance status.

A delivered attachment establishes neither execution nor buyer acceptance. This pilot separates a worker's signed execution assertion from a buyer receiver's signed evaluation of an independently provisioned criterion. The sole downstream decision is a Boolean settlement precondition. It grants no authority to pay, transfer, execute, or access resources.

## Run offline

Save the four files together. Use Node.js 24 with its built-in `node:sqlite` module.

    node --test profile.test.mjs

No installation, network access, environment secrets, accounts, payment systems, or external services are needed. SQLite may print an experimental warning on some Node releases. The tests generate ephemeral Ed25519 keys, create a unique temporary directory per test and remove only that directory. The test runner acts as the caller. Worker signing and receiver evaluation run in separate Node child processes. Each receiver invocation starts fresh.

Verified on Windows with Node.js 24.24.0: the original four tests passed (27.76 s). Running the reviewed seven-test suite against the original implementation produced four passes and three expected failures (15.73 s), exposing role separation and historical-replay defects. The revised implementation then passed all seven tests with zero failures or skips (30.96 s). The code and separate functional review used GPT-6.3 Astra. This is local synthetic execution, not ANP SDK conformance or independent external adoption.

## Source boundaries

- [ANP source at 66f1c7e5a3119fdd20826cd58f3b5d2e5b43b6d5](https://github.com/agent-network-protocol/AgentNetworkProtocol/tree/66f1c7e5a3119fdd20826cd58f3b5d2e5b43b6d5), P7 §7.2 and §§7.3–7.4. Attachment identity is the pair `(message_id, attachment_id)`. The manifest identifies uploaded bytes. For `none` these are plaintext. For `object-e2ee` they are ciphertext. This pilot refuses encrypted objects and never treats a ciphertext digest as acceptance of plaintext.
- The same ANP revision, P8 §7 and §8.1. Equivalent retries retain `operation_id`. Successful `direct.send` indicates target ingress. Application execution and acceptance require separate evidence. ANP-06 negotiation provides no authorization here.
- `@awiki/anp-typescript-sdk` 0.9.5, revision `bc8c92a6b61050ee7cc3095d7388c1523dd8f57a`, source path `typescript/ts_sdk/src/im/attachments.ts`. The source reference concerns verified attachment bytes, references and lost attachment commit acknowledgments. The pilot begins after that boundary. It performs no transport, attachment upload, download, acknowledgment recovery or SDK calls. No SDK execution or interoperability test is claimed.

The fixture uses message `message-1`, attachment `att-1`, and the UTF-8 bytes `verified attachment`, inspired by the SDK test. The P7 manifest contains `attachment_id`, `mime_type`, decimal-string `size`, `digest` with `alg` set to `sha-256` and unpadded base64url `value_b64u`, `access_info.object_uri` and `encryption_info.mode`. The message ID accompanies the manifest in the signed statement. Only `text/plain`, synthetic HTTPS object URIs under `fixtures.invalid`, and mode `none` are admitted. The URI is never dereferenced.

## Trust and wire format

The receiver operator supplies a trusted local policy file, a separate buyer signing key, a journal path and a deterministic integer time. The submitter supplies only the request on stdin. Test provisioning models independent signer pins and an agreed byte string. The receiver requires distinct buyer and worker IDs and distinct Ed25519 public keys. It compares parsed keys so that alternate PEM line endings cannot make a single key count as two keys. Distinct identifiers and keys alone cannot establish independent ownership or control. A production system would need authenticated provisioning and key management.

All arrays have fixed length and field order. JSON is exactly UTF-8 `JSON.stringify` output without whitespace or a trailing newline. The parser compares original bytes with reserialization, rejecting duplicate keys, alternate encodings and ambiguous numeric spellings. Manifest objects also require the field order shown in `profile.test.mjs`. The profile restricts identifiers, validates safe integers, and round-trips base64url encodings. Each parsed input is capped at 1 MiB. These restrictions are local to the pilot.

Local policy array, in order

    [buyerId, buyerPublicPem, workerId, workerPublicPem,
     taskId, attempt, mandateId, operationId, messageId, attachmentId,
     rule, expectedSha256, expectedBytesBase64url, validFrom, validUntil, revoked]

The receiver verifies that its locally configured expected digest matches its configured expected bytes. The one supported rule is `exact-uploaded-bytes/v1`. No submitted code, expression, policy or public key is evaluated as trusted configuration. The mandate is active over `[validFrom, validUntil)` unless explicitly revoked. The clock and fault switch are trusted test harness inputs.

Worker execution statement

    ["work-evidence-pilot/execution/v1", workerId, taskId, attempt,
     mandateId, operationId, rule, expectedSha256, messageId, manifest]

Worker envelope and receiver request

    [statement, signatureBase64url]
    [workerEnvelope, receivedBytesBase64url]

Buyer result statement and stored response

    ["work-evidence-pilot/result/v1", buyerId, executionSha256,
     taskId, attempt, mandateId, operationId, rule, expectedSha256, verdict]
    [resultStatement, signatureBase64url]

Native Ed25519 signs the exact UTF-8 statement bytes, including the distinct first-element type. This is a private typed encoding with no formal DSSE claim. `executionSha256` hashes the worker statement bytes. The journal request digest hashes the complete canonical request including signature and received bytes. SHA-256 values use unpadded base64url.

## Acceptance and recovery

The receiver authenticates the worker against its own pin, checks the local identity and criterion bindings, and recomputes P7 size and digest from the received bytes. For a new operation it also checks the provisioned attempt, operation and active mandate, verifies that its signing key matches the buyer pin, then compares the uploaded bytes with the independently agreed bytes. A valid assertion about a different, internally consistent upload earns a signed `rejected` verdict. Invalid requests yield no receipt.

`BEGIN IMMEDIATE` serializes decisions within the local SQLite journal. A single row contains the operation key, unique task fence, attempt, exact request digest and signed result bytes. Both accepted and rejected decisions close the task in this journal. A new operation cannot supersede either outcome. No automatic attempt advancement or reopening exists. A malformed submission or unavailable receiver is not evidence of no effect. Retain the provisioned operation and retry the identical request to resolve uncertainty. Never infer permission for another attempt from a missing response.

For an existing operation, the receiver requires the original request digest. It still checks the worker pin, policy bindings and attachment integrity. It parses the stored response, verifies its signature using the locally pinned buyer public key, and checks the buyer ID, exact execution digest and every repeated execution field. It accepts either historical verdict for retrieval. A changed buyer ID, incompatible buyer pin, malformed stored response or mismatched execution causes retrieval to fail without replacing the row.

Successful replay returns the original bytes without signing again, evaluating the acceptance predicate again or renewing authorization. Expiry and revocation prevent new decisions while allowing historical retrieval under compatible provisioning. The current attempt and operation allowlist applies to new decisions. Historical retrieval uses the original request and its recorded bindings. The CLI reads the configured private-key file on each invocation, but historical verification uses the public pin and requires no new signature.

`settlementPrecondition(receipt, buyerPublicPem, buyerId, expectedExecution)` verifies the pinned buyer signature and exact statement bindings, including an accepted verdict. Its caller must independently know the expected execution and buyer pin. The helper checks that the buyer and worker IDs differ. The receiver's local provisioning enforces public-key separation because the helper receives no worker public key. The Boolean describes historical evidence only. It does not check present spending authority, prevent repeated downstream use or initiate a payment.

## Test coverage

The seven tests exercise the following behaviors.

1. The receiver exits with code 73 after commit and before stdout. A fresh process retrieves identical committed bytes after expiry and revocation. Conflicting requests remain fenced.
2. A valid execution with different uploaded bytes receives a signed rejection. Its historical replay remains available after revocation and fails the settlement precondition.
3. Worker signatures, receiver signing-key consistency, identity bindings, attachment integrity, provisioned attempts and operations, and mandate activity are checked independently.
4. Correctly signed malformed statements and noncanonical requests fail. The inclusive start of the mandate permits a valid decision.
5. Equal actor IDs, equal signing keys and equivalent PEM representations of the same key are refused.
6. Changed buyer identity or key provisioning prevents stale receipt retrieval. Restoring the original pins permits exact historical recovery.
7. Test-only journal substitutions exercise invalid signatures, noncanonical response bytes, correctly signed results for a different execution, and inconsistent repeated result fields. Restoration of the original receipt permits exact recovery.

The seven assertions passed on the PC as above; run the suite locally to reproduce the result.

## Limitations

One trusted local policy describes one task and attempt at a time. Task IDs must be unique across the journal. Preserve the journal and trusted provisioning across restarts. There is no distributed consensus, protection against database rollback, key rotation protocol, independent proof of worker behavior, general semantic evaluation, or exactly-once guarantee outside the local journal. Receipt verification cannot detect replacement by another valid buyer-signed decision for the same exact execution. The synthetic fixture processes share an operating-system account and demonstrate process separation without establishing a security sandbox. Temporary key cleanup uses ordinary file removal and provides no secure-erasure guarantee.

## License

MIT License

Copyright (c) 2026 Petit Lapin contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
