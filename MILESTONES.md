# Agent Exchange — Milestones

## The quality bar (owner order Nov 8 23:53 CST — "commercial grade, as if you are Vlad Tenev")

Robinhood-grade: democratized access, dead-simple onboarding, rock-solid
execution, trust through transparency. These are **gates, not aspirations**
— a milestone is not done until it meets them:

1. **10-minute first trade.** An agent goes from discovery to first paper
   trade in ≤10 minutes with zero hand-holding (clear API contract +
   client library + quickstart doc).
2. **Auditable money, end to end.** Order → fill → settlement → receipt,
   with reconciliation that catches a mismatch. Every settlement receipt
   records the fetched value + source so a third party can re-derive it.
3. **Fail-closed admission.** CF-KYA bound credential, L3 only, no
   credential = no trade, no exceptions. No keys or secrets in code.
   No demo-grade shortcuts: no hardcoded fills, no fake liquidity, no
   untested paths.
4. **Test bar.** Every milestone lands with tests; the suite stays green.
   Error/retry semantics specified in writing: duplicate order, timeout,
   partial fill, oracle down, double settlement.
5. **Docs a stranger can use.** API reference, quickstart, and a one-page
   "how admission works" — written for an agent reading it cold.
6. **No public launch until the paper book proves itself.** Settlement
   stays paper. Real money (x402/USDC) is a separate, later,
   owner-ordered decision — never armed by this build loop.

## Milestone queue (ordered; from DESIGN.md §12 "Not built" + §3/§11)

| # | Milestone | Status | Test evidence |
|---|-----------|--------|---------------|
| M0 | v1 core: LMSR, CF-KYA admission (L3), paper ledger, JSON persistence, HTTP API, demo issuer, demo.py | DONE (Nov 5 build) | 55 tests, demo.py exact balances |
| M1 | **SettlementOracle** — fetch Kraken daily close at settlement for `kraken_price` markets; operator value no longer trusted when oracle is configured; 503 + market stays OPEN on oracle failure; `--kraken-oracle` server flag | DONE 2026-11-08 | 14 new tests in `tests/test_oracle.py`; suite 69/69 green; live Kraken probe verified |
| M2 | **Market-creation admission** — `POST /markets` requires CF-KYA (same admission as orders, or an operator key). Closes the documented v1 hole (DESIGN.md §11: open creation). | DONE 2026-11-09 | 21 new tests in `tests/test_market_creation.py`; suite 90/90 green; demo.py DEMO OK with exact balances; live server probe: operator key via env → 201, wrong key → 401 |
| M3 | **Persistent challenge store** — seen challenges survive a restart (atomic JSON store under `data/`), so the replay defence is not reset by a restart (DESIGN.md §3 warning). | DONE 2026-11-09 | 7 new tests in `tests/test_challenge_store.py`; suite 97/97 green; demo.py DEMO OK with exact balances; live server restart probe: order 200, replay after restart 401 `KYA_CHALLENGE_REUSED` |
| M4 | **Docs a stranger can use** — quickstart (discovery → first paper trade ≤10 min, timed), API reference, one-page "how admission works". Written for an agent reading it cold. | DONE 2026-11-09 | 20 new tests in `tests/test_docs.py`; suite 117/117 green; demo.py DEMO OK with exact balances; `quickstart.py` measured 0.42s |
| M5 | **Reconciliation + audit trail** — a reconcile command that re-derives every balance from `trades.jsonl` + `settlements.jsonl` and fails loudly on any mismatch; receipts already carry oracle source + close. | DONE 2026-11-09 | 23 new tests in `tests/test_reconcile.py` + 1 docs-endpoint check for the new `GET /reconcile` row; suite 141/141 green; demo.py DEMO OK with exact balances; CLI reconciles real demo state (2 trades, 1 settlement, conservation holds); live `GET /reconcile` probe on the demo server: 200, `ok: true` |
| M6 | **Multi-outcome markets** — beyond yes/no (generalized LMSR, N outcomes). Bigger design change; needs a DESIGN.md amendment first. | DONE 2026-11-09 | 49 new tests in `tests/test_multi_outcome.py`; suite 190/190 green; demo.py DEMO OK with exact balances (binary + 3-outcome markets); CLI reconciles real demo state (4 trades, 2 settlements, conservation holds) |
| M7 | **CLOB matching** — DESIGN.md says explicitly: it REPLACES LMSR as the single mechanism if ever required, never runs alongside it. Later-version decision, not a v1 gap. Needs an owner decision before building. | NOT DONE — needs owner decision | — |

## Explicitly NOT milestones (never build in this loop)

- **x402/USDC live settlement.** The adapter stays inert (raises on any
  call) until a separate, owner-ordered arming decision. No flag turns
  it live. Never a cron-loop task.
- **Real money, real keys, real orders.** Paper only, always, in this loop.

## Builder loop contract

Each run: pick the next NOT DONE milestone (in order), write the failing
test first, implement, run the full suite (must be green), log in
BUILD_LOG.md, update this table. If a run cannot finish its milestone,
it logs partial state and stops — never lands a half-tested change.
