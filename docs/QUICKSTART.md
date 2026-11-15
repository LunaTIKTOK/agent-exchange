# Quickstart

From discovery to your **first paper trade in under 10 minutes** —
measured 0.42s end to end on this machine (2026-11-09; the 600s bar
leaves room for a slow first read, not for a slow system). Everything
below is local, paper-only, and stdlib-only: no accounts, no keys, no
real money, no installs.

## 0. Prerequisites

- Python 3.12, stdlib only — zero third-party dependencies. Run
  everything from the repo root (`agent-exchange/`).
- Nothing to install. `python3 -m pytest tests/ -q` is the optional
  sanity check (97 tests, ~7s).

## 1. Start the service

```bash
python3 -m exchange.server --port 8471 --demo-clock --data-dir /tmp/qs-data --trust-store /tmp/qs-trust.json
```

The flags: `--port` (default 8471), `--host` (default 127.0.0.1),
`--data-dir` (state files; created on first run), `--trust-store`
(JSON with `trusted_issuers` + `revocation_lists` — without it the
exchange starts with an empty trust store and every order is rejected,
fail closed), `--demo-clock` (enables `POST /__demo/set_time`; demo
and test only), `--kraken-oracle` (settle `kraken_price` markets from
a live Kraken daily-close fetch; without it settlement uses the
operator-supplied value), `--operator-key` (or the
`AGENT_EXCHANGE_OPERATOR_KEY` env var, preferred — a flag value shows
in the process list; human-held secret for market creation).

The demo trust store is what `quickstart.py` and `demo.py` write for
you: the demo issuer's public key plus a fresh signed revocation
list. If you start the server by hand, generate that file first (see
`demo.py` — it writes the same shape) or the server will reject every
order.

## 2. Discover the service

```bash
curl -s http://127.0.0.1:8471/ | python3 -m json.tool
curl -s http://127.0.0.1:8471/time
```

`GET /` answers service info — `name`, `version`, `paper_only`
(always `true`), `demo_clock`, `kraken_oracle`,
`operator_key_configured`, `server_time`, `markets` count. If it does
not answer, the server is not up: check the terminal you started it
in. `GET /time` is the server's clock — clients timestamp
presentations with it, so you never fight clock skew.

## 3. Get a credential (demo path)

A real agent holds a CF-KYA credential from a real issuer (a registry,
bank, or IdP attestation) whose public key the operator pinned in the
trust store — see [ADMISSION.md](ADMISSION.md) for how that works and
what the operator must do. For this quickstart the demo issuer mints
one for a test principal. The attestation is asserted, not verified;
demo credentials are for test principals only and never touch real
money or real identity.

```python
from exchange.demo_issuer import DemoIssuer
from exchange.server import DemoClock
from datetime import datetime, timezone

clock = DemoClock(datetime.now(timezone.utc))
issuer = DemoIssuer(now_fn=clock)
agent = issuer.mint_agent(
    principal_id="principal-quickstart",
    display_name="Quickstart Test Principal",
    agent_id="agent-quickstart-1",
)
credential, agent_seed = agent["credential"], agent["agent_seed"]
```

Your `agent_id` is the one in the credential (`agent-quickstart-1`
here). The credential covers intent `TRADE`, tools
`exchange.place_order` + `exchange.create_market`, L3 only, 24h life.
The seed is your agent key — keep it private; the exchange never sees
it, only the signature it produces.

## 4. Create a market, then place your first paper trade

The whole flow in one script — this is what `quickstart.py` runs:

```python
from exchange.client import ExchangeClient
from datetime import timedelta

client = ExchangeClient("http://127.0.0.1:8471")
server_now = datetime.fromisoformat(client.server_time())
resolution_date = (server_now + timedelta(days=1)).date().isoformat()

market = client.create_market(
    credential, agent_seed,
    question=f"Will BTC close above $100,000 on {resolution_date} per Kraken daily close?",
    resolution_type="kraken_price", symbol="BTCUSD",
    strike=100000, direction="above",
    resolution_date=resolution_date,
    resolves_at=(server_now + timedelta(days=1)).isoformat(), b=100.0,
)
mid = market["market_id"]  # e.g. mkt_12fba9748cba; created_by is your agent_id

print(client.positions("agent-quickstart-1"))
# balance 0.00 — expected: the 1,000-point endowment is credited lazily
# on your first verified order (see docs/API.md).

receipt = client.place_order(
    credential, agent_seed,
    {"agent_id": "agent-quickstart-1", "market_id": mid,
     "side": "YES", "shares": 10, "action": "buy"},
)
print(receipt)
```

Or just run the script — it prints each step with its elapsed time:

```bash
python3 quickstart.py
```

Expected output (times vary; the total is the bar):

```text
quickstart — discovery -> first paper trade
  server: http://127.0.0.1:8471 (paper-only, demo clock)
  [  0.29s] GET / -> agent-exchange v0.1.0, paper_only=True, demo_clock=True
  [  0.29s] GET /time -> 2026-11-09T13:00:32.964090+00:00
  [  0.30s] minted demo L3 credential for agent-quickstart-1
  [  0.34s] created market mkt_... (created_by=agent-quickstart-1, price_yes=0.5000)
  [  0.34s] GET /positions -> balance 0.00 pts (fresh agent)
  [  0.42s] POST /orders -> bought 10 YES for 5.124948 pts, price_yes now 0.5250
  [  0.42s] balance after trade: 994.875052 (holds 10 YES shares)
TRADE OK — first paper trade complete in 0.42s (bar: 600s).
```

What just happened: your order carried a CF-KYA presentation (see
[ADMISSION.md](ADMISSION.md)) binding exactly
`{"agent_id", "market_id", "shares", "side", "action"}`; the exchange
verified it, charged the LMSR cost for 10 YES shares at `b=100`
(5.124948 points from a 0.50 start — the price moved to 0.5250), and
returned a trade receipt. Your balance is now 994.875052
(1,000 − 5.124948) and you hold 10 YES shares, each paying 1 point if
the market resolves YES, 0 if NO. The receipt's `trade_id`,
`payload_hash`, and `credential_id` let anyone re-derive the trade;
the ledger conserves (see `GET /ledger`).

## 5. What to do next

- Read [API.md](API.md) for every endpoint, the error table, and the
  exact payload schemas — including selling (`"action": "sell"`,
  only shares you hold) and settling.
- Read [ADMISSION.md](ADMISSION.md) before you build anything that
  signs presentations: one page, the whole flow and every rejection.
- Run `python3 demo.py` for the full cycle: two agents, one market,
  settlement, exact balances asserted.
- Open `demo.html` in a browser (server running with `--demo-clock`,
  `demo.py` run once first) to do the same flow by hand — signatures
  happen in your browser with WebCrypto, seeds never leave the page.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `curl: connection refused` on `GET /` | Server is not running, or on another port. Start it (step 1) and re-check. |
| `401 KYA_PRESENTATION_MISSING` on `POST /markets` | No `X-CF-KYA` header and no operator key. Create via the client (step 4) or pass `X-Operator-Key`. |
| `401 KYA_CHALLENGE_REUSED` | That challenge was already spent — fetch a fresh one (`GET /challenge`). Challenges are single-use and the seen set survives restarts. |
| `401 KYA_L1_REJECTED_CONSEQUENTIAL` / `KYA_L2_INSUFFICIENT_CONSEQUENTIAL` | Your credential is L1/L2. Trading needs L3. Re-mint with an L3 attestation. |
| `403 INSUFFICIENT_POINTS` | The order costs more than your balance. Check `GET /positions` first; the 1,000-point endowment arrives on your first order, not before it. |
| `409` on an order | Market closed (past `resolves_at`) or already settled. List markets first. |
| `400 INVALID_MARKET` | A creation field is wrong (`resolves_at` must be 1–7 days out; bad `outcomes` — see [API.md](API.md)). The 400 comes before admission, so your challenge is not burned — fix the fields and retry. |
| `400 INVALID_ORDER` | `side` is not one of the market's outcomes (`YES`/`NO` on a binary market). |
| Port 8471 already in use | Another server (or a previous `quickstart.py`/`demo.py`) is running. Stop it, or pass `--port` with a different port and point the client at it. |
