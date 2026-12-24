# Origin binding for synthetic ANP work evidence

SPDX-License-Identifier: MIT

## Reproduction

Use Node 24 ESM with `@awiki/anp-typescript-sdk@0.9.5` installed locally. From `experiments/anp-sdk-work-evidence-interop/`, run

```sh
node --permission --allow-fs-read=. --allow-fs-read=../anp-work-evidence-pilot --test --test-isolation=none origin-binding.test.mjs
```

For hoisted dependencies, grant read access to their installed directory too. No network or write permission is requested. The fixtures use generated keys, synthetic evidence and timestamps relative to the test clock.

## Local profile

The experiment draws on [P3 direct messaging](https://github.com/agent-network-protocol/AgentNetworkProtocol/blob/main/message/03-direct-messaging-base-semantics.md) and [P7 attachment transfer](https://github.com/agent-network-protocol/AgentNetworkProtocol/blob/main/message/07-attachments-and-object-transfer.md). It makes no full-conformance claim.

The local packet contains `method`, `meta`, `body` and `origin_proof`, serialized using the sibling pilot's canonical JSON helpers. The `direct.send` manifest carries two ordered attachments, a `text/plain` artifact followed by an `application/json` worker execution envelope. Both HTTPS object URIs are independently pinned. The worker's `fixtures.invalid` manifest remains inside the signed execution and supplies no transfer location.

Local policy requires a nonblank signed nonce, a positive proof lifetime of at most 120 seconds, and both the verification clock and `meta.created_at` within `[created, expires)`. Creation timestamps use UTC with millisecond precision. The signed message creation second must be no later than the buyer's verification second. All milliseconds within that second are permitted. These timing constraints are experiment-specific.

## Trust and scope

Call `await verifyOriginBinding(packetBytes, artifactBytes, envelopeBytes, policy, now)` with Buffer inputs and an independent clock in whole Unix seconds. Obtain policy from buyer-controlled state. Pin the sender DID document, both endpoint DIDs, message and operation IDs, both attachment IDs and HTTPS URIs, worker public PEM and complete expected execution tuple. The test fixture illustrates the policy shape.

The buyer independently trusts the pinned document and its authentication authorizations. DID binding validation and signature verification do not establish the document's provenance or freshness. The verified signing key must be authorized for authentication by that document.

The verifier is designed to bind sender endorsement to the supplied artifact and worker-signed envelope bytes. Sender and worker keys are independent. Verification performs no nonce consumption, replay prevention, durable writes, DID discovery or object retrieval. Durable receiver task fences remain necessary.

The evidence does not establish successful retrieval, semantic acceptance, payment authorization or settlement. No wallet is involved.

## MIT License

Copyright (c) 2026 Petit Lapin Trading Ltd.

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
