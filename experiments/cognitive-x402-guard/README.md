# Cognitive x402 Guard — local no-payment prototype

This package-local ESM module demonstrates a **buyer-side cognitive security
boundary** immediately before the native x402 client's payment-payload
creation hook. It combines separately provisioned owner authority, exact
quote binding, independently pinned historical signed delivery evidence and a
buyer-owned acceptance criterion. Contradiction or stale authority blocks
the operation. A valid receipt cannot create authority.

The native protocol integration is real; the scheme is deliberately
synthetic and returns only `{ synthetic: 'NO_PAYMENT' }`. No wallet, real
transaction signature, network call, payment, facilitator, merchant, or
settlement is involved.

## Run the prototype

The tested environment is Node.js 24.24.0 and the installed official
`@x402/core` **2.35.0** client; the loader rejects other versions. Use an
existing trusted installation of that exact package. If preparing a new
consumer directory, the pinned installation command is:

```sh
npm install --ignore-scripts --save-exact @x402/core@2.35.0
```

That preparation may require network access; the tests and demo do not.
Point the environment variable at the installed package's absolute
manifest path (not a network URL). From this repository:

```powershell
$env:X402_SDK_PACKAGE='C:\absolute\consumer\node_modules\@x402\core\package.json'
node --test experiments/cognitive-x402-guard/guard.test.mjs
node experiments/cognitive-x402-guard/demo.mjs
```

The verified sibling `experiments/inam-delivery-interop/verifier.mjs` and
unchanged upstream synthetic `vectors.json` are required. This module
directly calls that verifier and its buyer acceptance predicate rather than
reimplementing INAM verification or reputation.

The demo reports compact structured data:

- Baseline native client accepts a manipulated **synthetic** quote and
  invokes its nonpayment scheme once.
- Guarded exact owner quote invokes the scheme once.
- Manipulated quote and contradicted historical evidence each result in
  zero scheme invocations and a scoped quarantine.
- Simulated response loss reaches the actual native response hook, leaves
  state UNKNOWN and refuses a second attempt.
- The journal exports authenticated AES-256-GCM ciphertext records and a
  hash-chain head. Negative tests verify tamper, wrong key, reordering and
  truncation rejection with an independently retained expected head.

## Runtime boundary

The trusted host constructs an owner grant with an immutable operation ID,
scope, expiry, exact x402 v2 PaymentRequired/selected requirement, and
independent historical receipt, participant, job, whole-observation and
buyer-criterion pins. Model or seller inputs cannot set these expectations.
The declaration additionally includes the owner's intended method and
request commitment, but the native hook does not supply the actual HTTP
method or request bytes: these are **declared intent only**, not transport
authentication.

Owner-approved quotes are restricted to bounded nonpayment synthetic
resources under synthetic.invalid, the synthetic:local network, exact
scheme, synthetic asset and payee identifiers, positive bounded atomic
amount and timeout. Unknown/unsupported metadata fails closed. The
entire accepted quote and selected requirement are preserved and committed
without silently dropping or rewriting supplied members.

The wrapper captures a bounded immutable snapshot, invokes native
`x402Client.createPaymentPayload`, then uses
`onBeforePaymentCreation` as the dispatch barrier. It verifies the historical
signed receipt against the independently pinned observed bytes and buyer
criterion, checks freshness, and records a one-use reservation before
the synthetic scheme can run. `checkAcceptance` invokes delivery
verification internally, so at most two delivery-verifier invocations
occur per operation. The trusted synthetic scheme rechecks the selected
requirement and grant expiry. The native returned payload is checked before
release. Only the known native SDK output optional
`extensions: undefined` is omitted for strict JSON validation; incoming
undefined values are rejected.

The local state machine is ACTIVE → CHECKING → RESERVED → CREATED, then
OBSERVED or UNKNOWN. Bad or contradictory input enters QUARANTINED;
pre-dispatch rejection never reaches the synthetic scheme. Uncertainty
after reservation is represented conservatively as UNKNOWN. The operation
ID registry is bounded and process-local, and the wrapper never requests
automatic payment retry. A fresh evidence object alone cannot reopen a
quarantined or consumed operation. A separate trusted owner operation is
required.

## Encrypted evidence and limitations

Each bounded forensic event contains the state and reason, immutable
owner grant and operation commitments, quoted and observed evidence
commitments. It is encrypted using standard AES-256-GCM with a random
96-bit nonce, 128-bit authentication tag, and associated data binding the
format version, sequence, previous digest and scope commitment. The
export contains ciphertext and chain headers, not raw receipt, request or
response contents, secret key, or decrypted event text. The owner must
retain the key and expected head independently to detect truncation or
rollback against that head.

This is an in-memory single-process prototype. It does not persist
authority or audit state, establish that a remote principal controls a
key, survive a process restart with the same one-use guarantees, reconcile
an uncertain external payment, guarantee distributed exactly-once
execution, or protect a compromised host/SDK. The host, SDK, local clock,
verifier and scheme are trusted; bypassing the wrapper or registering
untrusted callbacks is outside scope. The synthetic SDK client disables
spend controls solely because its scheme cannot create a payment; do not
apply that setting to a real client.

A historically countersigned delivery does not prove the current service
will deliver, current merchant identity, independent legal identity,
payment authorization or settlement. x402's authorization flow normally
verifies an authorization, invokes the resource, settles, and responds;
other flows can commit funds before handling. This prototype operates at
the earlier buyer-side payload-creation boundary and **does not** imply
arbitrary buyer acceptance before settlement, a general x402 compliance
claim, or automatic payment recovery.

## Primary references

- [x402 v2 specification](https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md), including authorization and payment-flow ordering.
- [INAM specification](https://docs.inamprotocol.org/spec/), signed execution receipts and their limitations.
- [Exact INAM verifier base](https://github.com/PetitLapinLabs/agent-exchange/tree/15d8f8e0ad42311bc85a81f48f77e25ecf8a1e54/experiments/inam-delivery-interop) used by this prototype.

This work is independent and claims no Coinbase, Stripe, x402 Foundation,
or INAM endorsement or deployment.
