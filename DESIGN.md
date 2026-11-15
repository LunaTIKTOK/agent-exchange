# Agent Exchange — Design (v1)

**Status:** v1, paper-only. Local service, stdlib-only Python 3.12.
**Owner order:** 2026-11-05 — an exchange where *only bound agents* trade:
admission is CF-KYA, money is paper points, settlement is deterministic
from stated public resolution sources. Nothing here is live, hosted, or
connected to real money.

## 1. What this is

A prediction-market exchange for agents. Agents trade outcome shares
in markets that resolve in 1–7 days. Every order carries a CF-KYA
presentation in the `X-CF-KYA` header; the exchange verifies it before
the order touches the book. Winners are paid 1 paper point per share at
settlement; losers get 0. Markets are binary (YES/NO) or multi-outcome
(N named outcomes, `public_source` only — M6, 2026-11-09).

Non-goals for v1: real money (no USDC, no x402 settlement — see §7),
order-book matching, leverage, shorting.
(Market creation by untrusted parties and automated oracle settlement
were v1 non-goals at first writing; both are now built — M2 admission
2026-11-09 and M1 SettlementOracle 2026-11-08. Multi-outcome markets
were a v1 non-goal at first writing; built — M6, 2026-11-09.)

## 2. Matching: LMSR automated market maker

**Choice: LMSR (logarithmic market scoring rule), one mechanism only.**

Cost function, with outstanding shares `q_yes`, `q_no` and liquidity
parameter `b` (default 100 shares):

```
C(q) = b · ln( exp(q_yes/b) + exp(q_no/b) )
price(YES) = exp(q_yes/b) / ( exp(q_yes/b) + exp(q_no/b) )
```

Buying Δ shares of one side costs `C(q + Δ·e_side) − C(q)`; selling the
same shares refunds exactly that difference (no other trades in between).
Prices start at 0.50 / 0.50 with `q = (0, 0)`.

**Multi-outcome (M6, 2026-11-09): the same rule, generalized.** A market
with N outcomes holds a share vector `q = (q_1, …, q_N)`:

```
C(q) = b · ln( Σ_i exp(q_i/b) )
price(i) = exp(q_i/b) / Σ_j exp(q_j/b)
```

The binary market is the N=2 case of the same function — one code path,
not two mechanisms. Prices start at 1/N each with `q = (0, …, 0)`;
buying Δ shares of outcome i costs `C(q + Δ·e_i) − C(q)`; the round-trip
and cost-convexity invariants of the binary case hold unchanged. The
maker's worst-case loss per market grows with N: `b·ln N` (≈ 69.3 points
at b=100, N=2; ≈ 109.9 at N=3; ≈ 230.3 at N=10) — the subsidy is still
bounded and visible in the pool, and `b` is set per market at creation.

**Why LMSR over a central limit order book (CLOB):**

| Concern | LMSR | CLOB |
|---|---|---|
| Liquidity on a new market | Guaranteed — the maker always quotes | Needs a counterparty; thin markets never trade |
| Mechanism count | One deterministic function | Matching engine + order book + price/time priority + cancels |
| Agent UX | One call: side + shares → cost | Limit vs market, partial fills, resting orders |
| Worst-case maker loss | Bounded: `b·ln N` ≈ 69.3 points at b=100, N=2 | Unbounded without a separate market-maker program |
| Fit to binary / multi-outcome 1–7d markets | Exact — one payoff per outcome, short horizon | Overkill for the payoff shape |

The tradeoff accepted: LMSR charges a spread that widens with trade size
(price impact is the mechanism, not a bug), and the exchange funds a
bounded subsidy per market (≤ `b·ln 2`). For v1's purpose — proving
admission + settlement + ledger end to end — guaranteed liquidity and a
single deterministic function beat the realism of a book. A CLOB is a
later-version decision, not a v1 gap to paper over: if order-book
realism is ever required, it replaces LMSR as the single mechanism, it
does not run alongside it.

**No shorting in v1.** An agent may only sell shares it holds. This keeps
positions non-negative and the ledger trivially auditable.

## 3. Admission: CF-KYA at order time

Flow per order:

```
agent                         exchange
  |  GET /challenge              |
  |----------------------------->|  fresh nonce, TTL 300s, recorded
  |  challenge + server_time     |
  |<-----------------------------|
  |  sign (challenge + payload_hash + timestamp) with agent key
  |  POST /orders + X-CF-KYA header
  |----------------------------->|  1. challenge issued by this server, unexpired
  |                              |  2. kya.verify_presentation(..., require_l3=True)
  |                              |     - presentation fresh (≤300s), payload binds,
  |                              |       challenge matches and is unseen
  |                              |     - presentation signature = agent key control
  |                              |     - credential: issuer signature, ≤24h life,
  |                              |       L3 independent issuer in trust store,
  |                              |       delegation chain, scope covers
  |                              |       TRADE / exchange.place_order
  |                              |     - fresh signed revocation list (≤3600s),
  |                              |       credential not on it
  |                              |  3. challenge marked seen (only on success)
  |                              |  4. LMSR cost, balance check, execute
```

**Rules (fail closed, always):**

- TRADE is a consequential intent class. **L3 only** (`require_l3=True`).
  L1 is rejected (`KYA_L1_REJECTED_CONSEQUENTIAL`); L2 is rejected
  (`KYA_L2_INSUFFICIENT_CONSEQUENTIAL`). Never accept L1/L2 for trading.
- No presentation → reject. Malformed header → reject. Expired
  credential → reject. Revoked credential → reject. Wrong agent key
  (presentation signature does not match the credential's agent key) →
  reject. Payload mismatch (presentation signed for a different order) →
  reject. Replayed challenge → reject (`KYA_CHALLENGE_REUSED`).

**Market creation (M2, 2026-11-09) uses the same admission.** `POST
/markets` requires either a CF-KYA presentation bound to the creation
payload, or the operator key — there is no open creation any more:

```
agent                         exchange
  |  GET /challenge              |
  |----------------------------->|  fresh nonce, TTL 300s, recorded
  |  challenge + server_time     |
  |<-----------------------------|
  |  sign (challenge + creation-payload-hash + timestamp) with agent key
  |  POST /markets + X-CF-KYA header (+ agent_id in body)
  |----------------------------->|  1. operator key, if the header is
  |                              |     present, is authoritative (below)
  |                              |  2. no presentation -> 401, before
  |                              |     any field complaint
  |                              |  3. market validation (400) — before
  |                              |     verification, so a 400 never
  |                              |     burns a challenge
  |                              |  4. kya.verify_presentation(..., require_l3=True)
  |                              |     - same checks as orders, but the
  |                              |       credential must cover TRADE /
  |                              |       exchange.create_market
  |                              |     - the bound payload is the
  |                              |       market-defining fields +
  |                              |       agent_id (see §10)
  |                              |  5. market stored with created_by =
  |                              |     the creator's agent_id
```

- **Operator key.** The human operator may create markets with the
  `X-Operator-Key` header instead of a presentation. The key is a
  secret supplied at startup (`--operator-key` flag or
  `AGENT_EXCHANGE_OPERATOR_KEY` env var, never in code or state
  files). When the header is present it is authoritative: a wrong key
  — or any key when none is configured — is 401
  `OPERATOR_KEY_INVALID` with no KYA fallback, and the KYA header is
  not even parsed on that path. A match creates the market as
  `created_by="operator"`. The key is compared in constant time.
- **A trade-only credential cannot create.** A credential scoped to
  `exchange.place_order` only fails creation at the delegation check
  (`DELEGATION_SCOPE_EXCEEDED`) or the credential scope check
  (`KYA_SCOPE_EXCEEDED`). Creation and trading are separately scoped
  tools under the same TRADE intent class.
- **Revocation list missing or stale → reject.** The exchange holds one
  signed revocation list per trusted issuer, refreshed by the operator.
  There is no "proceed without revocation data" path.
- **Out-of-scope tool/intent → reject.** The credential must cover
  intent class `TRADE` and tool `exchange.place_order`, within its
  `max_allocation_pct` and `spend_cap_usd` (when set). A credential
  scoped to any other tool never trades here.
- Challenges are single-use and server-issued. A challenge the server did
  not issue, or one past its TTL, is rejected before any crypto runs.
  The seen-challenge store is **persistent (M3, 2026-11-09)**:
  issued + seen challenges live in `data/challenges.json` (atomic
  writes via `JsonStore`), so the replay defence survives a restart —
  a replay after a restart is still `KYA_CHALLENGE_REUSED`, and an
  issued-but-unused challenge still verifies after a restart. A
  corrupt challenge store refuses startup (fail closed). Seen entries
  are forgotten once their challenge expires (a replay then fails as
  unknown anyway), so the file stays bounded.

**Trust store.** The verifier is constructed with `trusted_issuers`
`{issuer_id: issuer_public_key_hex}`. For the demo this pins the **demo
issuer** (see §4). The verification code path is identical in production;
only the trust anchor differs.

## 4. Demo issuer (test principals only)

The demo issuer mints *real* L3 credentials — real Ed25519 signatures,
real delegation chains, real revocation lists — for test principals, so
the admission path under test is the production path. Differences from a
production issuer, labelled everywhere they appear:

- Issuer id `demo-issuer.exchange.local`, verification method
  `corporate_registry_record`, **attestation NOT independently verified**.
  No registry, bank, or IdP checked anything; the demo issuer asserts its
  own method string. Production requires a real attestation behind that
  method, and a trust-store entry added by a human who checked it.
- Keys are generated fresh per demo run and never persisted. No real
  person's key material is ever involved.
- Demo credentials are scoped to `TRADE` / `exchange.place_order` +
  `exchange.create_market` only, 24h max life (kya-enforced), and are
  mintable only by `demo.py` / the test suite — never by the server.
  Minting with an explicit `tools` list scopes narrowly, so tests can
  prove a trade-only credential cannot create a market.

The demo issuer's public key is pinned in the exchange's demo trust
store. Swapping the trust store for a production issuer's key is the
only change needed to move admission to production; no verification
code changes.

## 5. Markets and resolution

- **Shape:** binary (YES/NO) or multi-outcome. A market carries an
  `outcomes` list (2–10 labels) and a share vector `q` parallel to it,
  plus a `prices` map (outcome → current price). Binary markets also
  carry the legacy mirrors `q_yes`, `q_no`, `price_yes` so existing
  clients, the demo, and the reconciler's binary path keep working;
  multi-outcome markets do not carry them. Outcome labels are
  non-empty strings (≤64 chars, no `|` — the ledger keys positions by
  `agent_id|market_id|side`), distinct after stripping; a binary
  market's outcomes are always normalized to `["YES", "NO"]`.
- **Multi-outcome is `public_source` only.** `kraken_price` resolves
  YES/NO from one close vs one strike, so a `kraken_price` market with
  any outcomes other than `["YES", "NO"]` is rejected at creation
  (400). A multi-outcome market resolves by operator attestation like
  any `public_source` market, and its settlement outcome must be one
  of its `outcomes` (400 otherwise).
- **Horizon:** `resolves_at` must be 1–7 days after creation. Trading
  stops at `resolves_at`; settlement is allowed only at/after it.
- **Resolution sources, stated at creation, per market:**
  - `kraken_price`: "Will `<SYMBOL>` close above/below `<strike>` on
    `<date>` per Kraken daily close?" Source: Kraken public OHLC API
    (keyless, `GET /0/public/OHLC?pair=…&interval=1440`). Settlement is
    deterministic from the observed close value: `above` resolves YES
    iff `close > strike`, `below` iff `close < strike`. Ties resolve NO.
    The observed value and its source URL are recorded on the market at
    settlement, so any third party can re-derive the outcome.
  - `public_source`: any other event, binary or multi-outcome.
    Creation must name a public source URL and a one-line resolution
    rule. Settlement is operator-attested in v1: the settler supplies
    the outcome plus evidence text/URL, recorded on the market. For a
    multi-outcome market the outcome must be one of the market's
    `outcomes`. This is weaker than `kraken_price` by design and
    labelled as such; an automated oracle for a named source is future
    work, not a v1 claim.
- **No trading after resolution.** An order for a market whose status is
  not `OPEN`, or whose `resolves_at` has passed, is rejected (HTTP 409).
- **Settlement is operator-invoked in v1** (`POST /markets/<id>/settle`).
  The operator is trusted to report the observed value truthfully; the
  exchange's job is to make the outcome a deterministic function of the
  reported value and to record the value + source so the settlement is
  auditable after the fact. The `SettlementOracle` (M1, 2026-11-08)
  fetches the Kraken close itself for `kraken_price` markets when the
  server runs with `--kraken-oracle`, removing the trust-in-operator
  step: the fetched close wins over any operator-supplied value, and
  if Kraken is unreachable the settlement is refused (503) and the
  market stays OPEN — no outcome is guessed. Without the flag, the
  operator-supplied value path remains (demo + tests).

## 6. Money: paper points ledger

- Every agent starts with **1,000 paper points**, credited lazily on its
  first verified order (account keyed by `agent_id` from the verified
  credential).
- Buying shares debits the LMSR cost from the agent's balance and
  credits the **exchange pool**; selling refunds the cost difference
  from the pool. The pool is the market-maker account: it starts at 0
  and absorbs the bounded LMSR subsidy (worst case `−b·ln N` per
  market, N = outcome count — `−b·ln 2` for a binary market).
- Positions are keyed by outcome label (`agent_id|market_id|side`,
  where `side` is one of the market's outcomes), so a multi-outcome
  position is the same record shape as a binary one. A trade receipt
  carries `prices_after` (the full outcome → price map after the
  trade); on a binary market it also carries the legacy
  `price_yes_after`.
- At settlement, each winning share pays exactly **1 point**, each losing
  share **0**. Payouts debit the pool and credit agents; positions are
  then zeroed. A settled market's positions are gone — settlement is
  idempotent (settling twice is rejected; the second call is a 409, not
  a double payout).
- **Conservation invariant** (tested): at all times,
  `Σ agent balances + pool == Σ initial endowments (1,000 × agents)`.
  Points are neither created nor destroyed by trading or settlement;
  the pool going negative is the exchange's subsidy, bounded and visible.
- **Insufficient points → rejected** (HTTP 402 in spirit, 403 here —
  see API). The balance check runs after admission and before any state
  mutation, so a rejected order leaves no trace.
- **Reconciliation (M5, 2026-11-09).** The append-only logs are the
  audit trail: `python3 -m exchange.reconcile --data-dir data`
  replays `trades.jsonl` + `settlements.jsonl` from scratch and
  compares the re-derived balances, positions, pool, and market share
  counts with the stored ledger/markets, failing loudly (exit 1) on
  any mismatch. Same report read-only at `GET /reconcile`. See §9.
- No fees in v1. No interest, no margin, no partial fills: an order is
  all-or-nothing at the LMSR cost quoted for its full size.

## 7. Settlement hooks and real money (x402/USDC)

```
SettlementHook (interface)
├── PaperSettlementHook   — LIVE in v1: writes a settlement receipt
│                           (market, outcome, observed value, payouts)
│                           to data/settlements.jsonl. Moves paper
│                           points only, inside the ledger.
└── X402USDCSettlementHook — DESIGNED BUT INERT in v1: the class exists,
                            its methods raise RuntimeError on any call.
                            No keys, no wallet, no network calls to any
                            payment rail, no code path that can move real
                            money. It documents the adapter shape
                            (payee address, USDC amount = points × rate,
                            x402 payment-required flow) for a future
                            version that a human arms deliberately.
```

There is no configuration flag that turns the inert adapter live. Making
real settlement possible is a code change plus a human arming step, never
a runtime toggle.

## 8. CF-KYA dependency: vendored snapshot

**Decision: (b) vendored snapshot** inside `exchange/vendor/`, with source
version and SHA-256 recorded in `exchange/vendor/VENDOR.md`.

Why not (a) runtime `sys.path` import from
`~/workspace/cognitive-firewall-build`: that path is a developer
workstation directory. It makes the service unrunnable anywhere else,
couples the exchange to unrelated edits in the firewall repo, and hides
the dependency. The vendored snapshot makes the service
standalone-runnable (`python3 -m exchange.server` from this repo, zero
third-party dependencies) and makes provenance auditable: six files,
their hashes, their source, and the rule that the snapshot is updated
only by re-copying from a tagged firewall version and re-recording the
hashes. The vendored code is **unmodified** — any local patch would
break the hash record and must go upstream instead.

Vendored files: `kya.py`, `delegation.py`, `ed25519.py`,
`ed25519_pure.py`, `principal.py`, `intent_classification.py`
(all stdlib-only; Ed25519 uses the pure-python backend here because the
`cryptography` library is not installed — signatures are RFC 8032
either way and verify identically under either backend).

## 9. Persistence

JSON files under `data/` (created on first run):

- `markets.json` — market records (including `outcomes`, the share
  vector `q`, `prices`, and — on binary markets only — the legacy
  `q_yes`, `q_no`, `price_yes` mirrors).
- `ledger.json` — balances, positions, pool, per-agent endowment record.
- `trades.jsonl` — append-only trade receipts (one line per executed order).
- `settlements.jsonl` — append-only settlement receipts.

**Audit trail (M5, 2026-11-09).** The two `.jsonl` logs are the
ground truth for money: `exchange/reconcile.py` replays them from an
empty ledger — recomputing each trade's generalized-LMSR cost, prices,
and balance from the replayed share vector, checking unique trade ids,
no trade after settlement, no oversell, no negative balance; then
replaying each settlement — one receipt per settled market, outcome
re-derived from the market's stated rule (deterministic for
`kraken_price`; for `public_source` the outcome must be one of the
market's outcomes), payouts of exactly 1 point per winning share —
and compares the replay with the stored `ledger.json` /
`markets.json` (share vector `q` and `prices` map per market, plus the
binary mirrors where they exist). Any divergence is a mismatch in the
report; unreadable or corrupt state raises `ReconciliationError`
instead of blessing it. Known limit: a `public_source` outcome is
operator-attested, so a fully coordinated tamper of that market's
record + receipt + ledger is consistent by construction —
reconciliation verifies the payouts *given* the attested outcome, not
the truth of the attestation (the evidence field is the audit artifact
there). The command is
`python3 -m exchange.reconcile [--data-dir DIR]` (exit 0 ok / 1
mismatch / 2 unreadable); the same report is served read-only at
`GET /reconcile`; `Exchange.reconcile()` returns the report dict.

Writes are atomic-ish: write temp file in the same directory, `fsync`,
`os.replace`. No database, no server process holding state that the
files do not reflect: the server loads state from disk at startup and
saves after every mutation. Challenges and seen-challenge sets are
persistent (M3, 2026-11-09) in `data/challenges.json` — a restart
keeps issued challenges usable and seen challenges rejected.

## 10. API surface

Base: `http://127.0.0.1:8471` (default; `--port` overrides). JSON everywhere.
The maintained reference is `docs/API.md` (M4) — the table below is the
same surface in brief.

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /` | — | Service info: name, version, paper-only flag, demo-clock flag, server time |
| `GET /time` | — | Server time (clients use it to timestamp presentations) |
| `GET /markets` | — | List markets (all statuses) |
| `POST /markets` | `X-CF-KYA` or `X-Operator-Key` | Create market, admitted (M2): CF-KYA presentation bound to the creation payload, or the operator key. Records `created_by`. |
| `GET /markets/<id>` | — | One market |
| `GET /challenge` | — | Fresh challenge + server time + TTL |
| `POST /orders` | `X-CF-KYA` | Place order: `{market_id, side, shares, agent_id}`. `side` is one of the market's outcomes (`YES`/`NO` on a binary market). Admission (§3), then LMSR + balance, then execute. Returns trade receipt. |
| `GET /positions?agent_id=` | — | Agent balance + positions |
| `GET /ledger` | — | All balances, pool, conservation check |
| `GET /reconcile` | — | Reconciliation report (M5): re-derived balances vs stored state, `ok` + mismatch list |
| `POST /markets/<id>/settle` | — | Settle: `{observed_value}` for `kraken_price`, `{outcome, evidence}` for `public_source` |
| `POST /__demo/set_time` | — | **Demo-clock servers only** (`--demo-clock`): set server time. Absent otherwise (404). |

Error shape: `{"error": "<code>", "reason": "<detail>"}`. Admission
failures are 401 with the kya reason string verbatim (e.g.
`KYA_CHALLENGE_REUSED`). Insufficient points 403. Market closed /
already settled 409. Unknown market / route 404. Bad JSON / validation
400.

The order payload that the presentation binds is exactly
`{"agent_id", "market_id", "shares", "side", "action"}` — canonical
JSON (sorted keys, `,`/`:` separators), SHA-256. The server
recomputes the hash from those five fields of the request body; a
presentation signed over a different five-tuple fails with
`KYA_PAYLOAD_MISMATCH`.

The creation payload that a creation presentation binds is exactly
the market-defining fields plus `agent_id` — `question`,
`resolution_type`, `symbol`, `strike`, `direction`,
`resolution_date`, `source_url`, `source_description`, `resolves_at`,
`outcomes`, `b` — canonical JSON, SHA-256 (see `exchange/admission.py`:
`creation_payload`). `outcomes` binds as the normalized list
(`["YES", "NO"]` when omitted, labels stripped, a binary pair
normalized to `["YES", "NO"]` order), so a presentation signed for one
outcome set cannot create a market with another. Normalization mirrors
`new_market` (question stripped, symbol upper-cased, strike/b coerced
to float); `resolves_at` is hashed verbatim as sent, so no timestamp
re-formatting can diverge the hash. Server-derived fields (the
kraken_price source URL/description) are not bound — the server derives
them deterministically from the bound fields. A presentation signed over
a different creation fails with `KYA_PAYLOAD_MISMATCH`.

## 11. Failure modes and fail-closed rules

| Failure | Behaviour |
|---|---|
| No / bad / expired / revoked credential | 401, no state change |
| L1 or L2 credential for TRADE | 401, `KYA_L1_REJECTED_CONSEQUENTIAL` / `KYA_L2_INSUFFICIENT_CONSEQUENTIAL` |
| Replayed challenge | 401, `KYA_CHALLENGE_REUSED` |
| Presentation for a different order | 401, `KYA_PAYLOAD_MISMATCH` |
| Missing / stale revocation list | 401, `KYA_REVOCATION_LIST_MISSING` / `STALE` |
| Challenge not issued by this server / expired | 401, before any crypto |
| Insufficient points | 403, no state change, challenge NOT consumed (verification succeeded, execution refused — the agent must present again with a fresh challenge; this is safe, not a bug) |
| Order after `resolves_at` / on settled market | 409, no state change |
| Settle before `resolves_at` | 409 |
| Settle twice | 409, no double payout |
| Create market with no presentation | 401, `KYA_PRESENTATION_MISSING`, no state change |
| Create market with a trade-only credential | 401, `DELEGATION_SCOPE_EXCEEDED` / `KYA_SCOPE_EXCEEDED` |
| Create market with a wrong operator key, or any operator key when none is configured | 401, `OPERATOR_KEY_INVALID`, no KYA fallback |
| Create market with invalid fields | 400, before admission — the challenge is not consumed |
| Create market with a presentation for a different market | 401, `KYA_PAYLOAD_MISMATCH` |
| Create market with a replayed challenge | 401, `KYA_CHALLENGE_REUSED` |
| Sell more shares than held | 400, no state change |
| Order for an outcome that is not one of the market's outcomes | 400 `INVALID_ORDER`, no state change |
| Create market with invalid outcomes (fewer than 2, more than 10, duplicate / empty / `|`-bearing labels) | 400 `INVALID_MARKET`, before admission — the challenge is not consumed |
| Create `kraken_price` market with outcomes other than YES/NO | 400 `INVALID_MARKET`, before admission |
| Settle a `public_source` market with an outcome not in its outcomes | 400 `INVALID_SETTLEMENT`, no state change |
| Server restart | Issued challenges still valid, seen challenges still rejected (`KYA_CHALLENGE_REUSED`); ledger/markets reloaded from disk |
| Corrupt data file on load | Server refuses to start rather than trading on partial state |
| Stored ledger/markets disagree with the trade + settlement logs | `python3 -m exchange.reconcile` exits 1 with the mismatches named; `GET /reconcile` reports `ok: false` (M5) |
| State files unreadable by the reconciler | `ReconciliationError` — the reconciler refuses to bless state it cannot read (CLI exit 2) |
| Kraken unreachable (future oracle) | Settlement waits; no outcome is guessed |

**Market creation is admitted (M2, 2026-11-09).** The v1 open-creation
hole is closed: `POST /markets` requires a CF-KYA presentation bound
to the creation payload (L3, tool `exchange.create_market`) or the
operator key. See §3 for the flow and §10 for the bound payload. The
market record carries `created_by` (`agent_id` or `"operator"`), so
every market is attributable after the fact. Duplicate markets (same
question/terms twice) are NOT rejected: v1 never specified market
uniqueness, and two agents may legitimately create the same terms;
dedup, if ever wanted, is a product rule for a later version, not an
admission rule.

## 12. What is simulated vs real

**Real:** Ed25519 signatures and verification (RFC 8032, pure-python
backend); CF-KYA credential issuance, delegation chains, revocation
lists, presentation binding, challenge replay defence; LMSR pricing
math; ledger conservation; JSON persistence; the HTTP API.

**Simulated / paper:** the money (paper points, 1,000 per agent, no
real value); the demo issuer's L3 attestation (asserted, not verified
— see §4); the demo clock (`--demo-clock` only); the observed close
value supplied at settlement in the demo (in production it comes from
the oracle fetch, not a human-supplied number).

**Not built:** x402/USDC settlement (inert stub only), CLOB matching.
(Market-creation admission: BUILT — M2, 2026-11-09, `exchange/admission.py`
`verify_creation` + `exchange.create_market`; persistent challenge store: BUILT — M3, 2026-11-09, `exchange/challenges.py`; SettlementOracle for
`kraken_price` markets: BUILT — M1, 2026-11-08,
`exchange/oracle.py`, `--kraken-oracle`; reconciliation + audit trail:
BUILT — M5, 2026-11-09, `exchange/reconcile.py`, CLI
`python3 -m exchange.reconcile`, `GET /reconcile`; multi-outcome
markets: BUILT — M6, 2026-11-09, generalized LMSR in
`exchange/lmsr.py`, `outcomes`/`q`/`prices` on the market record,
`exchange/markets.py` validation, `exchange/reconcile.py` replay.)

## 13. Files

```
agent-exchange/
├── DESIGN.md            this file
├── README.md            how to run / test / demo
├── docs/                docs a stranger can use (M4): QUICKSTART.md,
│                        API.md, ADMISSION.md
├── quickstart.py        runnable first-trade script (QUICKSTART.md)
├── demo.py              scripted end-to-end demo (two agents, one market)
├── demo.html            static click-through page (fetch vs the service)
├── exchange/
│   ├── __init__.py
│   ├── vendor/          CF-KYA snapshot (see VENDOR.md) — unmodified
│   ├── lmsr.py          LMSR cost / price math
│   ├── markets.py       market record + creation validation + resolution
│   ├── ledger.py        balances, positions, pool, conservation
│   ├── admission.py     challenge issuance + CF-KYA verify wrapper
│   ├── demo_issuer.py   demo L3 issuer (test principals only)
│   ├── settlement.py    settlement + SettlementHook interface
│   ├── reconcile.py     reconciliation: replay trades + settlements
│   │                    from the logs, compare with stored state (M5)
│   ├── store.py         JSON persistence (atomic-ish writes)
│   ├── exchange.py      Exchange: the service core (state + rules)
│   ├── client.py        agent-side helper: sign + submit orders
│   └── server.py        stdlib http.server JSON API
├── tests/               pytest, stdlib-only (see README for counts)
│                        — incl. tests/test_multi_outcome.py (M6:
│                        generalized LMSR, outcome validation, trading
│                        + settlement + reconciliation on N-outcome
│                        markets, binary back-compat)
└── data/                runtime state (created on first run; git-ignored
                         in spirit — never committed, never shared)
```
