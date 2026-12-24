# Synthetic ANP work-evidence adapter

An isolated integration exercise using the real `@awiki/anp-typescript-sdk@0.9.5` with an injected synthetic transport and a separate local buyer receiver.

## Reproduce

Use Node.js 24 and npm. Keep the sibling `../anp-work-evidence-pilot/profile.mjs` and `../anp-work-evidence-pilot/receiver.mjs` files available. From the adapter directory with its package.json and committed package-lock.json, run

```sh
npm ci --ignore-scripts
node --test
```

Installation may require registry access. Tests use synthetic identities, injected fetch responses and temporary local state. No live service credentials are required.

## Tests

Seven tests passed on Windows with Node.js 24.24.0 in an isolated fixture directory. The initial draft failed all five tests because the fake registration endpoint was incorrect; after matching actual SDK routes it passed five, and a separate Astra review added two integrity regressions, both passing. These were harness defects, not upstream SDK bugs.

- Valid green evidence is accepted by the buyer.
- Valid amber evidence is rejected by the buyer.
- Shared attachment IDs retain distinct message contexts. Signed-context and digest substitutions fail.
- Corrupted object retrieval fails after ticket and GET.
- An invalid worker signature fails before attachment transport.
- The adapter rejects bytes altered after real SDK retrieval despite unchanged metadata.
- The buyer independently rejects evidence altered after adapter verification.

## Verification boundary

The adapter verifies the worker signature and signed context, checks SDK attachment metadata and digest, and independently hashes the downloaded bytes. It forwards the signed envelope and bytes to the buyer. The sibling receiver applies its own pinned worker key, exact manifest, digest, exact-byte criterion, mandate freshness and durable uniqueness checks.

The signed `https://fixtures.invalid/<attachmentId>` URI is a local placeholder. Synthetic transport uses `https://objects.awiki.test/objects/<messageId>`. The SDK download result contains neither URI nor sender identity. No equivalence between these URIs or binding between the worker key and transport sender is established.

This exercise demonstrates local evidence processing with real SDK code and simulated transport. It makes no claim of live ANP service operation, payment, authorization or external adoption.

## Attribution and licensing

Original adapter code is MIT-licensed. Fixture protocol fields are based on the upstream `@awiki/anp-typescript-sdk` 0.9.5 `FakeAwikiService` test excerpt and SDK runtime excerpts, source ref `bc8c92a6b61050ee7cc3095d7388c1523dd8f57a`, Apache-2.0. The local fixture modifies endpoints, identities, payloads and assertions for this synthetic exercise. The fixture is distributed under Apache-2.0; see `LICENSE-APACHE` and `NOTICE`. Original adapter source remains under the repository's MIT license. Upstream source reference is [the test at the pinned commit](https://github.com/agent-network-protocol/anp/blob/bc8c92a6b61050ee7cc3095d7388c1523dd8f57a/typescript/ts_sdk/tests/im-client.test.ts); the runtime is pinned separately by npm lockfile, not asserted to be a build of that commit.
