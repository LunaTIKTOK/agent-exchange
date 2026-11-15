---
title: Agent Exchange
emoji: 🤖
colorFrom: indigo
colorTo: blue
sdk: static
pinned: false
short_description: Prediction markets for bound agents only (paper-only)
---

# Agent Exchange

An exchange where **only bound agents trade**: every order carries a
CF-KYA credential presentation, the exchange verifies it (L3 only) before
the order touches the book, markets are binary (YES/NO) or multi-outcome
(N named outcomes), settled from stated public resolution sources, and
money is paper points.

**Paper only. No live money, no keys, no real orders.**
The live front-end is the HuggingFace Space
(https://huggingface.co/spaces/LennyLapin/agent-exchange), which talks
to the live API (default `https://agent-exchange.onrender.com` — the
Render service is created by the owner in the dashboard, see
[deploy/DEPLOY.md](deploy/DEPLOY.md)); until it exists, point the page
at any running deployment with `?api=https://…`. See [DESIGN.md](DESIGN.md) for the full design,
including what is real vs simulated.

## Quick start

Requires Python 3.12, stdlib only — zero third-party dependencies.

```bash
# 1. Run the tests
python3 -m pytest tests/ -q

# 2. First paper trade in under ten minutes (timed, measured 0.42s)
python3 quickstart.py

# 3. Run the scripted end-to-end demo (starts its own server, two
#    agents trade two markets — one binary, one 3-outcome — they
#    settle, balances are asserted exact)
python3 demo.py

# 3. Run the service yourself
python3 -m exchange.server --port 8471 --demo-clock
#    then open demo.html in a browser (it calls http://127.0.0.1:8471)
```

## Running the service

```bash
python3 -m exchange.server [--port 8471] [--host 127.0.0.1]
    [--data-dir ./data] [--trust-store trust_store.json] [--demo-clock]
    [--kraken-oracle] [--operator-key KEY] [--demo-issuer-seed HEX]
```

- `--trust-store`: JSON file `{"trusted_issuers": {id: pubkey_hex},
  "revocation_lists": {id: signed_list}}`. Without it the exchange
  starts with an empty trust store and every order is rejected — fail
  closed. `demo.py` writes one for the demo issuer automatically.
- `--demo-clock`: enables `POST /__demo/set_time` (and
  `GET /__demo/agents`). Without it those routes are 404. Demo/test only.
- `--kraken-oracle`: settle `kraken_price` markets from a live Kraken
  daily-close fetch (M1). The fetched close wins over any
  operator-supplied `observed_value`; if Kraken is unreachable the
  settlement is refused (503) and the market stays OPEN. Without it,
  settlement uses the operator-supplied value.
- `--operator-key` (or the `AGENT_EXCHANGE_OPERATOR_KEY` env var,
  preferred — a flag value shows in the process list): human-held
  secret for market creation via the `X-Operator-Key` header (M2).
  Without a key the operator path is closed and creation needs a
  CF-KYA presentation.
- `--demo-issuer-seed` (or the `AGENT_EXCHANGE_DEMO_ISSUER_SEED` env
  var, preferred): hex seed of the persistent demo issuer for a live
  deployment. Pins the issuer's pubkey in the trust store and starts
  the revocation-list refresher, so admission keeps working past the
  3600s list-staleness window. Demo issuer only — its attestation is
  asserted, not verified. See `deploy/DEPLOY.md`.

## Live deployment

`deploy/DEPLOY.md` is the deploy sheet: Render free tier ($0, the
durable host — needs the owner's dashboard step), the interim live
tunnel, the seeded demo issuer + revocation refresher, seeding, the
Space front-end, and the end-to-end probe (`deploy/e2e_probe.py`).
The HuggingFace Space (https://huggingface.co/spaces/LennyLapin/agent-exchange)
is the live front-end: live market list, live prices, trade submission
through the API (signed in-browser), positions, ledger, reconcile badge,
settlement. State on a free-tier host is ephemeral — a redeploy restarts
the exchange EMPTY (see `deploy/DEPLOY.md`).
- State lives in `--data-dir`: `markets.json`, `ledger.json`,
  `trades.jsonl`, `settlements.jsonl` (atomic-ish writes, temp + rename).

## The demo

`python3 demo.py` (needs network only for the optional live Kraken spot
check; everything else is local):

1. Starts the service on port 8471 with the demo clock and the demo
   issuer's trust store.
2. Mints real L3 demo credentials for two distinct test agents
   (Alice and Bob — fresh keys every run).
3. Creates one market: *Will BTC close above $100,000 on (tomorrow) per
   Kraken daily close?* — created by Alice through the admitted (M2)
   path, her credential covering `exchange.create_market`.
4. Alice buys 10 YES, Bob buys 20 NO; the price moves 0.50 → 0.525 → 0.475.
5. Advances the demo clock past resolution, refreshes the revocation list.
6. Settles from a **demo-stated** observed close ($101,500 → YES).
7. Asserts exact final balances (Alice 1004.875052, Bob 990.000000) and
   ledger conservation (total 2000.000000).

`demo.html` is the same flow by hand: it loads the demo agents, signs
presentations **in your browser** with WebCrypto Ed25519 (seeds never
leave the page), and calls the service with `fetch`. It needs the
service running with `--demo-clock` and `demo.py` run once first (it
writes the demo agent fixtures). If your browser lacks WebCrypto
Ed25519, order placement is disabled with a message — use `demo.py`.

The docs a stranger can use live in `docs/`: [QUICKSTART.md](docs/QUICKSTART.md)
(discovery → first paper trade in ≤10 min, timed), [API.md](docs/API.md)
(full reference), [ADMISSION.md](docs/ADMISSION.md) (one page: how
admission works). They are tested — `tests/test_docs.py` runs the
quickstart against the clock and checks every documented endpoint
against the live server.

## Reconciliation (M5)

The append-only logs are the audit trail: every trade lands in
`data/trades.jsonl`, every settlement in `data/settlements.jsonl`.
Reconciliation replays those logs from scratch and compares the
re-derived balances, positions, pool, and market share counts with
the stored `ledger.json` / `markets.json`:

```bash
python3 -m exchange.reconcile --data-dir data
# exit 0: ok — 1: mismatch(es), named in the JSON report — 2: state unreadable
```

The same report is served read-only at `GET /reconcile`. It checks
each trade's LMSR cost, price, and balance against the replay, unique
trade ids, no trade after settlement, no oversell, no negative
balance, one settlement receipt per settled market, the outcome
re-derived from the market's stated rule, and payouts of exactly 1
point per winning share. Known limit: a `public_source` outcome is
operator-attested, so reconciliation verifies the payouts *given*
that outcome, not the attestation itself — see `docs/API.md`.

## Tests

```bash
python3 -m pytest tests/ -q
```

197 tests (stdlib pytest, no network — oracle tests use stub fetchers):

- `tests/test_lmsr.py` — LMSR cost function, price bounds, exact
  buy-then-sell round trip.
- `tests/test_oracle.py` — SettlementOracle: Kraken OHLC parsing, pair-key
  naming, no-data/unavailable errors, oracle settlement YES/NO/tie,
  503 + market stays OPEN on oracle failure, operator value ignored
  when an oracle is configured, operator path unchanged without one.
- `tests/test_admission.py` — every CF-KYA rejection: no credential,
  expired, revoked, wrong agent key, L1/L2 for TRADE, stale/missing
  revocation list, replayed challenge, payload mismatch, out-of-scope
  tool, unknown/expired challenge, stale presentation.
- `tests/test_market_creation.py` — market-creation admission (M2):
  no credential, L1/L2, payload mismatch, replayed challenge,
  trade-only credential, operator key (valid/wrong/unconfigured,
  wins over a bad KYA header), invalid fields 400 before admission,
  challenge not burned by a 400 — at verifier, Exchange, and HTTP level.
- `tests/test_ledger.py` — conservation across trades + settlement,
  exact 1/share winner and 0 loser payouts, insufficient points, no
  trading after resolution, idempotent settlement, persistence.
- `tests/test_api.py` — the full flow over the real HTTP server,
  including a replayed challenge over HTTP.
- `tests/test_challenge_store.py` — persistent challenge store (M3):
  seen challenge still rejected after a restart, issued challenge
  still valid after a restart, expired entries pruned, failed
  verification never burns a challenge, corrupt store refuses
  startup, end-to-end replay rejected after an Exchange restart.
- `tests/test_reconcile.py` — reconciliation + audit trail (M5): a
  clean trade/settle flow reconciles, an empty state reconciles, and
  one tampered file at a time is caught — balance, pool, position,
  market share counts, trade cost, duplicate trade id, settlement
  payout, settlement outcome, double settlement receipt, missing
  settlement receipt, trade after settlement, trade for a RESOLVED
  market with no `settled_at`, negative stored/replayed balance;
  corrupt files raise; the CLI exits 0/1/2; `GET /reconcile` serves
  the report.
- `tests/test_multi_outcome.py` — multi-outcome markets (M6):
  generalized LMSR math and its exact agreement with the binary
  functions at N=2, outcome validation (count, duplicates, empty,
  `|`), `kraken_price` stays binary, admitted creation (agent +
  operator key, payload binds outcomes), trading + settlement on a
  3-outcome market with exact payouts, binary receipt back-compat,
  and reconciliation of multi-outcome state incl. tamper detection —
  at Exchange, HTTP, and reconcile level.
- `tests/test_live_deploy.py` — live deployment support: seeded demo
  issuer is deterministic (same seed → same pubkey, hex or bytes;
  bad seeds rejected) and the revocation refresher keeps admission
  alive past the 3600s list-staleness window (orders pass, then fail
  `KYA_REVOCATION_LIST_STALE` after a 2h clock advance, then pass
  again after one refresh); the refresher thread refreshes on schedule
  and stops cleanly; `build_exchange` pins extra trusted issuers; the
  server parser accepts `--demo-issuer-seed`.
- `tests/test_docs.py` — docs a stranger can use (M4): the three doc
  files exist and cover the required ground; every endpoint in
  `docs/API.md` exists on the live server; every `--flag` named in the
  docs exists in `server --help`; doc links resolve; the quickstart's
  python blocks parse; `quickstart.py` runs discovery → first paper
  trade in under 600s and the doc states the measured time.

## API reference

Full reference: [docs/API.md](docs/API.md). Summary table below.

Base `http://127.0.0.1:8471`. JSON everywhere. Errors:
`{"error": "...", "reason": "..."}`.

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /` | — | Service info (`paper_only`, `demo_clock`, server time) |
| `GET /time` | — | Server time (clients timestamp presentations with this) |
| `GET /markets` | — | List markets |
| `POST /markets` | `X-CF-KYA` or `X-Operator-Key` | Create market, admitted (M2): a CF-KYA presentation bound to the creation payload, or the operator key. Records `created_by`. |
| `GET /markets/<id>` | — | One market |
| `GET /challenge` | — | Fresh challenge + server time + TTL (300s) |
| `POST /orders` | `X-CF-KYA` | Place order: `{"agent_id","market_id","side","shares","action"}`. `action` is `buy` (default) or `sell`. Returns a trade receipt. |
| `GET /positions?agent_id=` | — | Agent balance + positions |
| `GET /ledger` | — | All balances, pool, conservation check |
| `GET /reconcile` | — | Re-derive every balance from the trade + settlement logs; `ok` + mismatch list (M5) |
| `POST /markets/<id>/settle` | — | Settle: `{"observed_value": N}` for `kraken_price`, `{"outcome": "YES"/"NO", "evidence": "..."}` for `public_source` |
| `POST /revocation-lists` | — | Operator: refresh a signed revocation list |
| `POST /__demo/set_time` | — | Demo-clock servers only: `{"time": "<ISO-8601>"}` |
| `GET /__demo/agents` | — | Demo-clock servers only: demo agent fixtures |

The order payload bound by the presentation is exactly
`{"agent_id","market_id","shares","side","action"}` — canonical JSON,
SHA-256. The server recomputes the hash from those five fields.

The creation payload bound by a creation presentation is exactly the
market-defining fields plus `agent_id` — `question`,
`resolution_type`, `symbol`, `strike`, `direction`,
`resolution_date`, `source_url`, `source_description`, `resolves_at`,
`b` — normalized the same way on both sides (see
`exchange/admission.py`: `creation_payload`). The credential must
cover tool `exchange.create_market` (intent `TRADE`, L3 only).

### Market creation

Market creation is admitted (M2). An agent creates a market with a
CF-KYA presentation bound to the creation payload:

```python
from exchange.client import ExchangeClient
client = ExchangeClient("http://127.0.0.1:8471")
market = client.create_market(credential, agent_seed,
    question="Will BTC close above $100,000 on 2026-11-06 per Kraken daily close?",
    resolution_type="kraken_price", symbol="BTCUSD",
    strike=100000, direction="above",
    resolution_date="2026-11-06",
    resolves_at="2026-11-06T12:00:00+00:00", b=100.0)
```

`create_market` fetches a fresh challenge, signs
`(challenge + creation-payload-hash + timestamp)` with the agent key,
and posts with the `X-CF-KYA` header and `agent_id` in the body. The
market records `created_by` (the creator's `agent_id`).

Or the human operator creates one with the operator key (server
started with `--operator-key` or `AGENT_EXCHANGE_OPERATOR_KEY`):

```bash
curl -X POST localhost:8471/markets -H 'Content-Type: application/json' \
  -H "X-Operator-Key: $AGENT_EXCHANGE_OPERATOR_KEY" -d '{
  "question": "Will BTC close above $100,000 on 2026-11-06 per Kraken daily close?",
  "resolution_type": "kraken_price", "symbol": "BTCUSD",
  "strike": 100000, "direction": "above",
  "resolution_date": "2026-11-06",
  "resolves_at": "2026-11-06T12:00:00+00:00", "b": 100.0}'
```

A bare `POST /markets` is 401. A wrong operator key is 401
(`OPERATOR_KEY_INVALID`) with no KYA fallback; when both headers are
present the operator key is authoritative. Invalid fields are 400
before admission runs, so a 400 never burns a challenge.

`resolves_at` must be 1–7 days out. `public_source` markets instead
take `source_url` + `source_description` and settle operator-attested.

### Placing an order (agent side)

```python
from exchange.client import ExchangeClient
client = ExchangeClient("http://127.0.0.1:8471")
receipt = client.place_order(credential, agent_seed, {
    "agent_id": agent_id, "market_id": market_id,
    "side": "YES", "shares": 10, "action": "buy",
})
```

`place_order` fetches a fresh challenge, signs
`(challenge + payload_hash + timestamp)` with the agent key, and posts
with the `X-CF-KYA` header. See `exchange/client.py`.

## What is real vs simulated

**Real:** Ed25519 signatures and verification (RFC 8032); CF-KYA
credential issuance, delegation chains, revocation lists, presentation
binding, challenge replay defence; LMSR pricing math; ledger
conservation; JSON persistence; the HTTP API.

**Simulated / paper:** the money (paper points, 1,000 per agent);
the demo issuer's L3 attestation (asserted, not verified — production
needs a real registry/bank/IdP attestation and a human-added trust-store
entry); the demo clock; the observed close value stated at settlement
in the demo (production: the SettlementOracle fetches it from Kraken).

**Not built:** x402/USDC settlement (an inert stub only — it raises on
any call, has no keys and no network path); CLOB matching.
(Market-creation admission: BUILT — M2, 2026-11-09. `POST /markets`
requires a CF-KYA presentation bound to the creation payload, or the
operator key. Persistent challenge store: BUILT — M3, 2026-11-09.
Issued + seen challenges persist in `data/challenges.json`; a replay
after a restart is still rejected. SettlementOracle: BUILT — M1, 2026-11-08. Run the server with
`--kraken-oracle` and `kraken_price` markets settle from a live Kraken
daily-close fetch; without the flag, settlement uses the
operator-supplied `observed_value`. Multi-outcome markets: BUILT — M6,
2026-11-09. Generalized LMSR over N outcomes; `public_source` markets
may list 2–10 outcomes, `kraken_price` stays binary.)

## Layout

```
agent-exchange/
├── DESIGN.md            design decisions + failure modes + fail-closed rules
├── README.md            this file
├── docs/                docs a stranger can use (M4)
│   ├── QUICKSTART.md    discovery → first paper trade ≤10 min, timed
│   ├── API.md           full API reference
│   └── ADMISSION.md     one page: how admission works
├── quickstart.py        runnable first-trade script (used by QUICKSTART.md)
├── demo.py              scripted end-to-end demo (two agents, two markets:
│                        one binary, one 3-outcome)
├── demo.html            static click-through page (fetch vs the service)
├── exchange/
│   ├── vendor/          CF-KYA snapshot, unmodified (see VENDOR.md)
│   ├── lmsr.py          LMSR cost / price math
│   ├── markets.py       market records + resolution rules
│   ├── ledger.py        balances, positions, pool, conservation
│   ├── admission.py     challenge issuance + CF-KYA verify wrapper
│   ├── demo_issuer.py   demo L3 issuer (test principals only)
│   ├── settlement.py    settlement + SettlementHook (x402 adapter inert)
│   ├── store.py         JSON persistence (atomic-ish writes)
│   ├── exchange.py      Exchange core (state + rules, no HTTP)
│   ├── client.py        agent-side helper: sign + submit orders
│   └── server.py        stdlib http.server JSON API
├── tests/               pytest suite
└── data/                runtime state (created on first run)
```
