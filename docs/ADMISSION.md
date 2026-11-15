# How admission works

One page. Every trade and every market creation on this exchange is
admitted the same way: a CF-KYA bound credential, verified **L3 only**,
before the request touches any state. No credential, no trade — no
exceptions, no demo bypass. The full rules live in
[DESIGN.md](../DESIGN.md) §3; this is the working summary.

## The flow (one order)

```text
agent                         exchange
  |  GET /challenge              |
  |----------------------------->|  fresh nonce, TTL 300s, recorded
  |  challenge + server_time     |  (persisted in data/challenges.json)
  |<-----------------------------|
  |  sign (challenge + payload_hash + timestamp) with agent key
  |  POST /orders + X-CF-KYA header
  |----------------------------->|  1. challenge issued here, unexpired, unseen
  |                              |  2. verify_presentation(require_l3=True)
  |                              |  3. challenge marked seen (only on success)
  |                              |  4. LMSR cost, balance check, execute
```

`GET /challenge` returns the nonce and the `server_time` to timestamp
the presentation with — use the server's time, never your own clock.
The client helper (`exchange/client.py`) does all of this:
`place_order` fetches a challenge, signs, and submits in one call.

## What is checked, in order

1. **Challenge.** Issued by this server, unexpired (300s), never seen
   before. A replay is 401 `KYA_CHALLENGE_REUSED` — and the seen set
   is **persistent** (M3): it survives a restart, so a replay after a
   restart is still rejected. A challenge this server never issued is
   rejected before any crypto runs.
2. **Presentation.** Fresh (≤300s), signed by the agent key the
   credential names, and bound to the exact payload (below). A
   presentation signed for a different order is 401
   `KYA_PAYLOAD_MISMATCH`.
3. **Credential.** Issuer signature valid, ≤24h life, issuer is L3
   (independent issuer — registry, bank, or IdP attestation) **and**
   in the exchange's trust store, delegation chain valid, scope covers
   intent `TRADE` and tool `exchange.place_order` (or
   `exchange.create_market` for creation) within its
   `max_allocation_pct` / `spend_cap_usd` when set. L1 is rejected
   (`KYA_L1_REJECTED_CONSEQUENTIAL`); L2 is rejected
   (`KYA_L2_INSUFFICIENT_CONSEQUENTIAL`). **TRADE is a consequential
   intent class: L3 only, always.**
4. **Revocation.** A fresh signed revocation list (≤3600s) must be on
   hand for the issuer, and the credential must not be on it. Missing
   or stale list → 401 (`KYA_REVOCATION_LIST_MISSING` / `STALE`). There
   is no "proceed without revocation data" path.

Any failure is 401 and **no state changes** — a failed verification
never burns a challenge (only a *successful* verification marks it
seen), so the agent retries with a fresh challenge.

## What the presentation binds

The order payload is exactly five fields — canonical JSON (sorted
keys, `,`/`:` separators), SHA-256:

```json
{"agent_id": "…", "market_id": "…", "shares": 10.0, "side": "YES", "action": "buy"}
```

The server recomputes the hash from those five fields of the request
body; a mismatch is `KYA_PAYLOAD_MISMATCH`. Market creation binds a
different payload — the market-defining fields plus `agent_id`
(`question`, `resolution_type`, `symbol`, `strike`, `direction`,
`resolution_date`, `source_url`, `source_description`, `resolves_at`,
`b`), normalized the same way on both sides; `resolves_at` is hashed
verbatim as sent. See [API.md](API.md) for both schemas.

## Market creation: same admission, plus the operator key

`POST /markets` is admitted too (M2): a CF-KYA presentation bound to
the creation payload, credential covering tool
`exchange.create_market` — a trade-only credential cannot create
(`DELEGATION_SCOPE_EXCEEDED` / `KYA_SCOPE_EXCEEDED`) — **or** the
human operator's key in the `X-Operator-Key` header. When that header
is present it is authoritative: a wrong key, or any key when none is
configured, is 401 `OPERATOR_KEY_INVALID` with no KYA fallback, and
the KYA header is not even parsed on that path. The key is supplied at
startup (`--operator-key` flag or, preferred, the
`AGENT_EXCHANGE_OPERATOR_KEY` env var — a flag value shows in the
process list) and is never in code or state files. Every market records
`created_by` (an `agent_id` or `"operator"`), so every market is
attributable after the fact. Invalid creation fields are 400 **before**
admission, so a 400 never burns a challenge.

## Demo issuer vs a real issuer

The demo issuer (`exchange/demo_issuer.py`) mints *real* L3
credentials — real Ed25519 signatures, real delegation chains, real
revocation lists — for test principals, so the admission path under
test is the production path. The one difference, labelled everywhere:
its attestation is **asserted, not verified** — no registry, bank, or
IdP checked anything; the demo issuer asserts its own method string.
Production needs a real attestation behind that method and a
trust-store entry added by a human who checked it. The verification
code path is identical either way; only the trust anchor differs.
Demo keys are generated fresh per run and never persisted.

## If you are implementing a client in another language

You need: `GET /challenge` → build the presentation over
`(challenge + payload_hash + timestamp)` with the agent's Ed25519 key
→ `POST /orders` (or `POST /markets`) with the `X-CF-KYA` header.
The Python client (`exchange/client.py`) and the vendored KYA code
(`exchange/vendor/`) are the reference implementation — the canonical
JSON, the hash, and the presentation format are all there. The
browser demo (`demo.html`) shows the same flow in JavaScript with
WebCrypto Ed25519.
