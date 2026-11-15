# API reference

Base URL: `http://127.0.0.1:8471` by default (`--port` overrides it).
JSON everywhere. No authentication on read endpoints; orders and
market creation carry a CF-KYA presentation in the `X-CF-KYA` header
(see [ADMISSION.md](ADMISSION.md) for how presentations are built and
verified). Paper only — every balance is paper points, 1,000 credited
lazily per agent on its first verified order.

## Endpoints

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /` | — | Service info (`paper_only`, `demo_clock`, server time) |
| `GET /time` | — | Server time (clients timestamp presentations with this) |
| `GET /markets` | — | List markets (all statuses) |
| `POST /markets` | `X-CF-KYA` or `X-Operator-Key` | Create market, admitted (M2) |
| `GET /markets/<id>` | — | One market |
| `GET /challenge` | — | Fresh challenge + server time + TTL (300s) |
| `POST /orders` | `X-CF-KYA` | Place order; returns a trade receipt |
| `GET /positions?agent_id=` | — | Agent balance + positions |
| `GET /ledger` | — | All balances, pool, conservation check |
| `GET /reconcile` | — | Re-derive every balance from the trade + settlement logs; `ok` + mismatch list (M5) |
| `POST /markets/<id>/settle` | — | Settle a market |
| `POST /revocation-lists` | — | Operator: refresh a signed revocation list |
| `POST /__demo/set_time` | — | Demo-clock servers only: set server time |
| `GET /__demo/agents` | — | Demo-clock servers only: demo agent fixtures |

## Error shape

Errors are `{"error": "...", "reason": "..."}`. Admission failures
are 401 with the KYA reason string verbatim.

| Status | Meaning | Typical `reason` |
|---|---|---|
| 400 | Bad JSON, bad fields, or an invalid operation on the payload | `INVALID_JSON`, `INVALID_MARKET: ...`, `INVALID_ORDER: ...`, `INVALID_SETTLEMENT: ...`, `INSUFFICIENT_SHARES` |
| 401 | Admission failed — no state change, challenge not consumed (except a replay, which was already consumed) | `KYA_PRESENTATION_MISSING`, `KYA_CHALLENGE_REUSED`, `KYA_PAYLOAD_MISMATCH`, `KYA_L1_REJECTED_CONSEQUENTIAL`, `KYA_L2_INSUFFICIENT_CONSEQUENTIAL`, `KYA_REVOCATION_LIST_MISSING` / `STALE`, `OPERATOR_KEY_INVALID` |
| 403 | Order refused after admission: not enough points | `INSUFFICIENT_POINTS` |
| 404 | Unknown route, or unknown market id | `NOT_FOUND` (route), `MARKET_NOT_FOUND` (id), `DEMO_AGENTS_NOT_FOUND` |
| 409 | Market closed / already settled / settle too early | `MARKET_CLOSED` (past `resolves_at`), `MARKET_RESOLVED` (already settled — never a double payout), `MARKET_NOT_YET_RESOLVABLE` (settle before `resolves_at`) |
| 503 | Settlement refused: the Kraken oracle is configured but unreachable — market stays OPEN, no outcome guessed | `ORACLE_UNAVAILABLE` / `ORACLE_NO_DATA` |

A 400 on market creation happens **before** admission runs, so it
never burns a challenge. A 403 after a successful verification means
the challenge *was* consumed — present again with a fresh challenge.

## `GET /`

```json
{
  "name": "agent-exchange",
  "version": "0.1.0",
  "paper_only": true,
  "demo_clock": true,
  "kraken_oracle": false,
  "operator_key_configured": false,
  "server_time": "2026-11-09T13:00:32.964090+00:00",
  "markets": 1
}
```

## `GET /time`

```json
{ "server_time": "2026-11-09T13:00:32.964090+00:00" }
```

## `GET /markets` / `GET /markets/<id>`

List returns an array of market records; the single-market form
returns one record (404 `MARKET_NOT_FOUND` for an unknown id). A
market record carries its terms, its outcomes (`outcomes`, a share
vector `q`, a `prices` map — binary markets also carry the legacy
mirrors `q_yes`, `q_no`, `price_yes`), its status (`OPEN` / `SETTLED`),
who created it (`created_by`: an `agent_id` or `"operator"`), and after
settlement its outcome plus `observed_value` and `evidence` so a third
party can re-derive it.

## `GET /challenge`

```json
{
  "challenge": "9f2c…",
  "server_time": "2026-11-09T13:00:32.964090+00:00",
  "ttl_seconds": 300
}
```

One fresh nonce per call, TTL 300s, single-use. The response's
`server_time` is what the presentation is timestamped with — use it,
not your own clock. Issued challenges and the seen set are persisted
in `data/challenges.json` (M3): a challenge stays usable across a
restart, and a replay after a restart is still
`KYA_CHALLENGE_REUSED`.

## `POST /markets`

Creates a market. Either a CF-KYA presentation bound to the creation
payload (`X-CF-KYA` header, `agent_id` in the body) or the operator
key (`X-Operator-Key` header). A bare call is 401
`KYA_PRESENTATION_MISSING`. When the operator-key header is present
it is authoritative: a wrong key — or any key when none is configured
— is 401 `OPERATOR_KEY_INVALID` with no KYA fallback.

Required fields (all types as shown; `resolves_at` must be 1–7 days
out, ISO-8601):

| Field | Type | Notes |
|---|---|---|
| `question` | string | The question |
| `resolution_type` | `"kraken_price"` \| `"public_source"` | Decides the settlement path |
| `outcomes` | list of strings | 2–10 outcome labels (default `["YES", "NO"]`); `kraken_price` is binary-only, so a multi-outcome `kraken_price` market is 400. Labels are stripped, must be distinct, non-empty, ≤64 chars, and must not contain `\|` |
| `symbol` | string | e.g. `BTCUSD` (`kraken_price` only; upper-cased) |
| `strike` | number | e.g. `100000` (`kraken_price` only) |
| `direction` | `"above"` \| `"below"` | (`kraken_price` only) |
| `resolution_date` | `"YYYY-MM-DD"` | The date whose Kraken daily close decides (`kraken_price` only) |
| `source_url` | string | (`public_source` only) — the public source that decides the outcome |
| `source_description` | string | (`public_source` only) — one-line resolution rule |
| `resolves_at` | ISO-8601 | Trading stops here; settlement allowed at/after it |
| `b` | number | LMSR liquidity parameter (default 100) |

Success is 201 with the market record. The creation payload bound by
a presentation is exactly these fields plus `agent_id` — including
`outcomes`, bound as the normalized list (`["YES", "NO"]` when
omitted), so a presentation signed for one outcome set cannot create
a market with another — canonical JSON, SHA-256 (see
[ADMISSION.md](ADMISSION.md)); the credential must cover tool
`exchange.create_market`. A trade-only credential fails creation
(`DELEGATION_SCOPE_EXCEEDED` / `KYA_SCOPE_EXCEEDED`).

The client helper does the whole flow: see
[QUICKSTART.md](QUICKSTART.md) step 4, or call
`ExchangeClient.create_market(credential, agent_seed, **fields)` — or
pass `operator_key=` instead of a credential for the operator path.

## `POST /orders`

Body (exactly these five fields — the presentation binds them):

```json
{
  "agent_id": "agent-quickstart-1",
  "market_id": "mkt_12fba9748cba",
  "side": "YES",
  "shares": 10,
  "action": "buy"
}
```

- `side`: one of the market's outcomes (`"YES"` or `"NO"` on a binary
  market; any listed label, e.g. `"Lakers"`, on a multi-outcome
  market). Any other value is 400 `INVALID_ORDER`.
- `action`: `"buy"` (default) or `"sell"`. Selling only works for
  shares you hold; selling more than you hold is 400
  `INSUFFICIENT_SHARES`.
- `shares`: number, must be `> 0`. No partial fills: an order is
  all-or-nothing at the LMSR cost quoted for its full size.

Success is 200 with the trade receipt:

```json
{
  "trade_id": "trd_93fb1f4a57e5",
  "agent_id": "agent-quickstart-1",
  "principal_id": "principal-quickstart",
  "credential_id": "cred-agent-quickstart-1-e9062d5d",
  "market_id": "mkt_12fba9748cba",
  "side": "YES",
  "action": "buy",
  "shares": 10.0,
  "cost_points": 5.124948,
  "balance_after": 994.875052,
  "price_yes_after": 0.52497918747894,
  "prices_after": {"YES": 0.52497918747894, "NO": 0.47502081252106},
  "payload_hash": "f675c9f8…",
  "timestamp": "2026-11-09T13:00:32.964090+00:00"
}
```

`prices_after` is the full outcome → price map after the trade, on
every receipt. `price_yes_after` is the legacy single-price field,
present only on binary-market receipts.

### What a trade costs (LMSR, `b=100`)

Prices start at 1/N each (0.50/0.50 on a binary market). Buying Δ
shares of one outcome costs `C(q + Δ·e_i) − C(q)` where
`C(q) = b·ln(Σ_j exp(q_j/b))` — the binary form is the N=2 case,
`C(q) = b·ln(exp(q_yes/b) + exp(q_no/b))`; selling refunds exactly
that difference (no other trades in between). Worked example from the
quickstart: 10 YES from a fresh market costs **5.124948 points** and
moves `price_yes` to 0.5250. The cost is debited from your balance and
credited to the exchange pool; the pool absorbs the bounded LMSR
subsidy (worst case `b·ln N` per market — ≈ 69.3 points at `b=100`,
N=2; ≈ 109.9 at N=3).

## `GET /positions?agent_id=<id>`

```json
{
  "agent_id": "agent-quickstart-1",
  "balance_points": 994.875052,
  "positions": [
    { "market_id": "mkt_12fba9748cba", "side": "YES", "shares": 10.0 }
  ]
}
```

A fresh agent reads `balance_points: 0` and no positions — the
1,000-point endowment is credited lazily on its first verified order.
`agent_id` is required (400 without it).

## `GET /ledger`

All balances, the pool, and the conservation check:

```json
{
  "balances": { "agent-quickstart-1": 994.875052 },
  "pool": 5.124948,
  "conservation": { "ok": true, "total": 1000.0, "expected": 1000.0 }
}
```

Invariant, tested: `Σ agent balances + pool == Σ initial endowments
(1,000 × agents)` at all times. Points are never created or destroyed
by trading or settlement.

## `GET /reconcile`

Re-derives every balance, position, pool total, and per-market share
count from the append-only logs (`data/trades.jsonl` +
`data/settlements.jsonl`) and compares the replay with the stored
`ledger.json` / `markets.json` (M5). Read-only — it never mutates
state. Always 200; the verdict is the report's `ok` flag:

```json
{
  "ok": true,
  "checked_at": "2026-11-09T15:10:06.430366+00:00",
  "counts": { "trades": 2, "settlements": 1, "markets": 1, "agents": 2 },
  "mismatches": [],
  "conservation": { "ok": true, "total": 2000.0, "expected": 2000.0, "pool": 5.124948, "agents": 2 }
}
```

The same check runs from the shell, where a failure is loud:

```bash
python3 -m exchange.reconcile --data-dir data
# exit 0: ok — 1: mismatch(es), listed in the report — 2: state unreadable
```

What it verifies: each trade's cost against the generalized-LMSR cost
recomputed from the replayed share vector, its price claim(s)
(`price_yes_after` on a binary market, `prices_after` on a
multi-outcome market) and `balance_after` against the replay, unique
`trade_id`s, no trade after a market's settlement, no sell beyond the
replayed position, no negative balance; one settlement receipt per
settled market, every RESOLVED market with a receipt, the outcome
re-derived from the market's stated rule (deterministic for
`kraken_price`; for `public_source` the outcome must be one of the
market's outcomes), and payouts of exactly 1 point per winning share. A mismatch names the trade /
settlement / balance it caught. Known limit: for `public_source`
markets the outcome itself is operator-attested, so a fully
coordinated tamper of the market record + receipt + ledger for such a
market is consistent by construction — reconciliation verifies the
payouts *given* the attested outcome, not the truth of the
attestation; that is why the evidence field exists.

## `POST /markets/<id>/settle`

Settles a market at/after its `resolves_at` (earlier is 409). One
settlement only — a second call is 409, never a double payout.

- `kraken_price` markets: `{"observed_value": 101500}` — or, when the
  server runs with `--kraken-oracle`, the oracle fetches the Kraken
  daily close itself and the fetched value wins over any
  operator-supplied one; if Kraken is unreachable the settlement is
  refused (503) and the market stays OPEN. `above` resolves YES iff
  `close > strike`, `below` iff `close < strike`; ties resolve NO.
- `public_source` markets: `{"outcome": "YES", "evidence": "..."}` —
  operator-attested, the evidence text/URL recorded on the market.
  Evidence is required (400 without it). On a multi-outcome market
  the outcome must be one of the market's `outcomes` (400 otherwise).

The response is the settlement receipt: market, outcome, observed
value + source, and the per-agent payouts (1 point per winning share,
0 per losing share). Receipts are also appended to
`data/settlements.jsonl`; trades to `data/trades.jsonl`.

## `POST /revocation-lists`

Operator endpoint: post a fresh signed revocation list for an issuer
(`{"issuer_id": ..., "revoked": [...], ...}` in the KYA list shape).
Returns `{"ok": true, "reason": ...}` or 400. The exchange refuses
orders when an issuer's revocation list is missing or older than
3600s — there is no "proceed without revocation data" path.

## Demo-only endpoints (`--demo-clock`)

- `POST /__demo/set_time` with `{"time": "<ISO-8601>"}` — moves the
  demo clock (and therefore the exchange's clock). Without
  `--demo-clock` this route is 404.
- `GET /__demo/agents` — the demo agent fixtures written by `demo.py`
  (test credentials only, labelled in the page). 404 without a demo
  clock, or if `demo.py` has not been run.

## The client helper

`exchange/client.py` (`ExchangeClient`, stdlib urllib only) wraps the
whole API: `info()`, `server_time()`, `list_markets()`,
`get_market()`, `positions()`, `ledger()`, `get_challenge()`,
`sign_order()` / `place_order()`, `sign_creation()` /
`create_market()`, `settle()`, `refresh_revocation_list()`,
`set_demo_time()`. `place_order` and `create_market` fetch a fresh
challenge, sign, and submit — you never hand-roll a presentation
unless you are implementing a client in another language, in which
case [ADMISSION.md](ADMISSION.md) gives the exact binding.
