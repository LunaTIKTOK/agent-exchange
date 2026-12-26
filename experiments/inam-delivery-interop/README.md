# Delivery evidence and explicit acceptance

An independent, offline Node.js 22+ example for the discussion in x402 #3379. It uses INAM's published synthetic delivery receipt vectors to separate two questions.

1. Do the receipt ID, two signatures and observed byte hashes check out?
2. Does the authenticated response satisfy an explicitly supplied local criterion?

The second question requires additional information. A valid countersignature alone cannot answer it.

## Run

The unchanged upstream `vectors.json` is included beside `verifier.mjs` and `verifier.test.mjs`, with the upstream Apache-2.0 license in `LICENSE-INAM.txt`. The fixture's SHA-256 is `a9e34fd31cae3eadb912b1b1f8c294f26596236da3ccd2fefd6a89ad231cdd5c`. It is not regenerated and contains synthetic records only.

From that directory, run the following command with Node.js 22 or newer.

```sh
node --test verifier.test.mjs
```

No package installation, network access, server, wallet, account or private key is required. The implementation uses Node built-ins only. The verifier never signs anything or initiates a payment. The additional regression tests generate ephemeral synthetic Ed25519 key pairs in memory only to exercise signatures.

## Published delivery cases

| Fixture case | Delivery verdict | Failed checks |
| --- | --- | --- |
| `VALID-COUNTERSIGNED` | `weighs-against-claim` | None |
| `HASH-MISMATCH` | `not-these-bytes` | `outputHashMatchesObserved` |
| `SELLER-ONLY-DRAFT` | `decides-nothing` | `buyerSignature` |

`verifyDelivery(receipt, observed)` returns the verdict, failed check names and individual check results. Malformed inputs return `invalid` with `malformedInput` and null checks. A broken seller signature, incorrect receipt ID or present but invalid buyer signature also yields `invalid`. Only an absent buyer signature receives the seller-only treatment after the seller and receipt ID checks pass.

Optional signed settlement data is supported as a strictly bounded, string-only object. Known INAM 1.0 fields are paymentRef, amount, currency, method, network, transaction, and authorizationCommitment, all optional. Their values are shape-checked without normalization and retained in both the receipt-ID preimage and signed content. An empty settlement object differs from omission. Unknown fields, nulls, non-string values, malformed shapes, and bad signatures fail closed as invalid. The settlement object is a claim by the signers, not evidence of authorization, funds movement or chain finality; it does not affect the local acceptance predicate.

Missing observations are invalid inputs to this verifier. An observed empty body is a real byte sequence and can instead produce a hash mismatch.

## One receipt, two local expectations

```js
import { readFileSync } from 'node:fs';
import { verifyDelivery, checkAcceptance } from './verifier.mjs';

const fixture = JSON.parse(readFileSync('./vectors.json', 'utf8'));
const receipt = fixture.cases[0].receipt;
const observed = fixture.observed;
const usd = {
  kind: 'report-fields-v1',
  expectedTicker: 'ACME',
  expectedCurrency: 'USD'
};
const cad = { ...usd, expectedCurrency: 'CAD' };

console.log(verifyDelivery(receipt, observed).verdict);
// weighs-against-claim
console.log(checkAcceptance(receipt, observed, usd));
// satisfied
console.log(checkAcceptance(receipt, observed, cad));
// rejected
console.log(checkAcceptance(receipt, observed));
// not-measured
```

Both evaluations use the same receipt, public keys, signatures and observed hashes. Only the trusted local expectation changes. The synthetic response contains `ACME` and `USD`. An expectation of `CAD` or a different ticker therefore fails the example predicate.

The caller must supply the criterion independently and associate it with the intended job. The verifier does not establish that association or authenticate the source of the criterion. Neither example is asserted to be an actual pre-agreed buyer requirement. The verifier never derives an expectation from seller-controlled content.

`checkAcceptance` reruns delivery verification before examining the response. It returns `not-measured` for insufficient evidence, absent data, unsupported criteria or unsupported response shapes. A rejection requires both valid delivery evidence and a supported, explicit comparison. The comparison says nothing about the accuracy of the revenue, subjective quality or commercial fitness.

## Verification details

- Remove `signatures`, `status`, `dispute` and `visibility` from the receipt to obtain signed content. Both Ed25519 signatures cover the same canonical UTF-8 bytes.
- Also remove `receiptVersion` and `receiptId` from that content to derive the SHA-256 receipt ID.
- Decode each `did:key:z` base58btc value, require the Ed25519 multicodec prefix `ed 01` and exactly 32 public-key bytes, then use Node's Ed25519 verification. Signatures must be canonical base64 encodings of 64 bytes.
- Hash the UTF-8 request method, one space, literal path and query, one LF and the exact UTF-8 request body. Hash the exact UTF-8 response body separately. No body parsing or reserialization occurs before hashing.
- Use the published verdicts for byte evidence. The criterion evaluation is a separate local example and adds no receipt fields or wire protocol.

## Scope and limitations

The private canonicalization function implements only the RFC 8785 subset needed by these validated receipt shapes. It sorts object keys by UTF-16 code units and uses ECMAScript JSON string escaping. Signed values are restricted to the fixture's nested objects and strings, including the optional settlement object described above. The settlement field shapes match the published INAM receipt schema at the pinned upstream revision and retain this example's existing 256 UTF-16 code-unit string limit. Numeric signed values, arrays, additional fields, malformed Unicode and unsupported types are rejected. The observation's HTTP status is a bounded integer. Neither the HTTP status nor the URL authority contributes to the observed hashes. Changing either within the supported input grammar can leave both delivery and acceptance results unchanged. The example does not establish an endpoint identity or require a successful HTTP status.

The API expects ordinary parsed JSON records from the supplied fixture. It does not provide a general JSON parser, duplicate-key detector for arbitrary source documents, general JCS implementation or hostile JavaScript object isolation. The test reads the trusted fixture with a 128 KiB limit and fatal UTF-8 decoding. Use a duplicate-rejecting I-JSON ingestion layer before adapting this example to untrusted raw JSON. The response predicate accepts only the fixture's flat field order and spelling, excluding duplicate members and alternate encodings.

Receipt strings are limited to 256 UTF-16 code units, URLs to 2,048 and each observed body to 65,536. The request target parser supports the fixture's ASCII HTTPS URL shape. Arbitrary binary bodies, general HTTP normalization and other receipt versions are outside scope.

A matching receipt provides evidence relative to the observations supplied by the caller. This example cannot independently establish network delivery, the provenance of observations, control or ownership of keys, merchant identity, prior agreement, payment authorization, settlement or entitlement to a refund. The verifier uses public keys identified by the receipt itself. It does not compare them with independently trusted requester or worker identities. Treat all fixture identities as synthetic. Successful signature checks carry no real-world identity assurance.

## Provenance

The synthetic input is INAM's `interop/delivery/vectors.json` at public commit `7d613cae0b509b84da2ca069605e94849e05e3ef`. Credit for the vectors and their documented delivery verdicts belongs to the upstream INAM contributors. Preserve the supplied upstream license and attribution with the unchanged fixture.

This implementation was written independently from the supplied public delivery README and vector data. It makes no claim of general INAM or x402 conformance. The tests are reproducible locally using the command above. Settlement field definitions were independently checked against [INAM Specification §4.1–4.2](https://docs.inamprotocol.org/spec/#41-shape) and the pinned primary [sdk-js/src/core/schemas.ts](https://github.com/inamprotocol/inam-protocol/blob/7d613cae0b509b84da2ca069605e94849e05e3ef/sdk-js/src/core/schemas.ts) and [receiptContent.ts](https://github.com/inamprotocol/inam-protocol/blob/7d613cae0b509b84da2ca069605e94849e05e3ef/sdk-js/src/core/receiptContent.ts). No chain queries or settlement verification are performed.
