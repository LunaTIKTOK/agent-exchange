# Generation-bound release evidence

SPDX-License-Identifier: MIT

This isolated public synthetic research fixture produces two consecutive generation-bound work releases and supports portable, offline verification of their public evidence. It uses the existing generation, checkpoint, recipient-proof and relay implementations. It introduces no new cryptographic primitive.

## Entry points

The existing `run()`, `variants`, `transportProbe()` and no-argument CLI retain their live behavior and output. Live work continues to enforce expiry. The audit API has no expiry override, arbitrary job input, executable selection or network mode.

With the existing project dependencies and sibling research modules available, run the focused tests from the relay directory.

```sh
node --test relay.test.mjs
```

The focused suite uses a shared two-episode fixture, detached mutations and a second independently generated certified fixture. It also exercises the offline CLI. Keep the original 20-test live regression suite in a separate file and run it separately after the focused suite.

Generate the fixed fixture through the exported entry point.

```js
import {runAudit, serializeAudit, verifyAuditJSON} from './relay.mjs';

const {bundle, anchor} = await runAudit();
const documents = serializeAudit(bundle, anchor);
// Retain documents.anchor independently in the trusted control channel.
const result = verifyAuditJSON(documents.bundle, documents.anchor);
console.log(result.generationTip, result.workTips);
```

`runAudit()` takes no arguments. It executes the existing synthetic live workflow with fresh local custodians and generation controls. It returns a public evidence bundle and a separate control record. The record contains the generation root established by the controls, their final generation checkpoint and the two ordered work checkpoints independently checked by the parent during certification.

The example demonstrates a local round trip. In a separate verification context, obtain the expected anchor through a trusted channel and retain it independently of the evidence. An attacker who can replace both inputs can substitute another internally consistent fixture. Accepting an anchor supplied by an untrusted evidence sender defeats the trust boundary. The bundle contains no anchor field.

`verifyAudit(bundle, trustedAnchor)` is synchronous. It accepts detached JSON-compatible data and returns the verified generation policy, final generation checkpoint, ordered work checkpoints and signed target receipts. Invalid evidence or trust inputs throw `Audit rejected.`. Verification does not launch custodians, execute work, decrypt ciphertext, open secret material or consult the current clock.

## Portable documents and offline CLI

`serializeAudit(bundle, trustedAnchor)` validates detached snapshots before producing two separate canonical JSON strings named `bundle` and `anchor`. Save or transport each string as UTF-8 without a BOM or trailing newline. Never publish the combined return object as the evidence document.

`verifyAuditJSON(bundle, trustedAnchor)` accepts two canonical JSON strings or Node Buffers. Each document is bounded before parsing. Fatal UTF-8 decoding and exact canonical reserialization reject malformed bytes, duplicate keys, alternate number spellings, extra whitespace and noncanonical key order. The object API remains available for already decoded data.

For a POSIX shell, supply a previously trusted canonical anchor in `TRUSTED_ANCHOR_JSON` and redirect only the evidence document to stdin.

```sh
node relay.mjs --verify-audit --anchor-json "$TRUSTED_ANCHOR_JSON" < bundle.json
```

For PowerShell with a separately retained canonical anchor in `$trustedAnchorJson`, use Node to forward the evidence bytes without PowerShell text conversion.

```powershell
node --input-type=module -e 'import {verifyAuditJSON} from "./relay.mjs"; import {readFileSync} from "node:fs"; const r=verifyAuditJSON(readFileSync("bundle.json"),process.argv[1]); console.log(r.generationTip)' $trustedAnchorJson
```

The PowerShell example assumes a locally size-bounded file and a shell that preserves native argument quoting. Prefer the streaming CLI for untrusted streams. The CLI accepts no file paths, performs no network access and prints a compact verified checkpoint summary on success. Rejection produces a generic error and a nonzero exit status. The public anchor argument can appear in local process listings. Its integrity and provenance matter even though it contains no secret material.

## Public evidence

The bundle contains the complete two-entry generation history and exactly two ordered episodes. Each episode contains the actual public registration roster, signed work enrollment, signed setup descriptor, four signed provisioning receipts and separate envelope digests, owner-signed authorization manifest, original signed encrypted artifact, two ordered signed transformation proofs, work certificate and signed target receipt.

Each provisioning receipt contains a public material-type label and a digest of the signed envelope. The labels `factor` and `blindedGlobal` identify material categories. No corresponding secret values, private keys, provisioning JWEs, share JWEs, share values, plaintext, salts or synthetic inner payloads are exported. The encrypted artifact and public commitments are intentionally included.

The verifier checks bounded JSON data and exact record shapes. Each input is limited to 1 MiB of canonical UTF-8 JSON, with additional depth, node, array, field and protocol-specific size limits. Use `verifyAuditJSON` at the serialized trust boundary. The object API accepts ordinary JSON data, rejects proxies and accessors, and cannot recover duplicate keys or encoding information lost during an earlier parse. Bound incoming streams before accumulating them in memory.

## What verification establishes

- The complete generation history validates under the externally supplied root and final checkpoint. Each generation manifest is independently prepared from its preceding history, preceding checkpoint, actual public roster, generation context and challenge. The verifier compares the complete prepared manifest with the enrolled manifest.
- The derived generation binding agrees with the work base, owner, setup authority, participant registrations and validator roster. The enrollment, descriptor, provisioning attestations and authorization signatures and digest relationships validate.
- The original encrypted artifact signature and both ordered transformation signatures validate. The existing batch-proof reconstruction routine checks each transformation against its exact input and public points. The verifier reconstructs the final ciphertext in order.
- The independently computed work candidate binds the artifact, manifest, ordered evidence and reconstructed ciphertext. The owner authorization, validator quorum and expected external work checkpoint validate for each episode.
- Both certificate types must contain the exact ordered voter IDs `v0`, `v1`, `v2` selected by this fixture. A checkpoint commits to a proposal and can be shared by multiple valid quorums. The ordered voter check enforces the producer's certificate convention. The anchor does not separately commit to certificate bytes.
- The target signature attests to the exact manifest, work, owner, recipient, challenge, generation policy and checkpoint, artifact digest, commitment, reconstructed ciphertext digest, work certificate checkpoint and affirmative verification flag.

## Limits

Provisioning receipts attest to envelope digests. The omitted envelopes cannot be independently inspected, and their contents, delivery and successful opening cannot be independently established from this evidence. The target receipt is a signed assertion. Its signature does not independently prove plaintext contents, successful decryption, actual execution, secret custody or the truth of the target's assertion.

Historical verification requires a positive safe-integer expiry in milliseconds and retains its signed value without applying today's clock. It cannot establish when work occurred, whether an operation occurred before expiry or whether any participant had a trustworthy clock. Live expiry checks remain mandatory.

All authorities and controls in the fixture are local synthetic processes. Separate keys and child processes do not establish remote independent governance, organizational independence, durable external trust or production isolation. Passing these checks is not a cryptographic security proof. This is research code with no deployment or disclosure workflow.

## Verification status

Verified on Windows, Node.js 24.24.0. The initial focused suite passed 8/8 (42.425 s), and the independently reviewed version passed 13/13 (88.217 s), including the canonical JSON and offline CLI interfaces and a genuinely separate two-episode fixture. The unchanged live regression suite passed 20/20 against the initial version (468.522 s). Against the reviewed version, the first full regression passed 19/20 (506.031 s): the missing-release-authorization case returned an unexpected generic relay failure instead of the expected protocol diagnostic. Its isolated rerun passed 1/1 (19.986 s). A second full run against identical reviewed source passed 20/20 (471.132 s), including that case. The original intermittent failure remains unexplained; these tests do not establish production reliability or immunity to process/transport failure.
