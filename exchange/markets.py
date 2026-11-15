"""Markets: creation validation and resolution rules.

A market is a plain dict (JSON-native, so it persists as-is). Two
resolution types in v1:

- ``kraken_price``: "Will <SYMBOL> close above/below <strike> on
  <resolution_date> per Kraken daily close?" Settlement is deterministic
  from the observed close: ``above`` resolves YES iff close > strike,
  ``below`` iff close < strike. A tie resolves NO. Binary only.
- ``public_source``: any other event, binary or multi-outcome.
  Creation must name a public source URL and a one-line resolution
  rule. Settlement is operator-attested in v1 (outcome + evidence
  recorded on the market); the outcome must be one of the market's
  ``outcomes``.

Multi-outcome (M6): a market carries an ``outcomes`` list (2–10
labels), a share vector ``q`` parallel to it, and a ``prices`` map.
Binary markets also carry the legacy mirrors ``q_yes`` / ``q_no`` /
``price_yes``. Records written before M6 have no ``outcomes``/``q``/
``prices`` fields; they are binary — see :func:`market_outcomes` and
the load-time normalization in ``Exchange._load``.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from .lmsr import DEFAULT_B, prices_multi

RESOLUTION_TYPES = ("kraken_price", "public_source")
DIRECTIONS = ("above", "below")
MIN_RESOLVE = timedelta(days=1)
MAX_RESOLVE = timedelta(days=7)
MIN_OUTCOMES = 2
MAX_OUTCOMES = 10
MAX_LABEL_LEN = 64
BINARY_OUTCOMES = ["YES", "NO"]
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def normalize_outcomes(outcomes: Any) -> list[str]:
    """Validate + normalize an ``outcomes`` list (M6).

    ``None`` means the default binary market. Labels are stripped;
    a binary pair is normalized to ``["YES", "NO"]`` order so the
    share vector always lines up ``q[0] = YES, q[1] = NO``. Raises
    ValueError on any invalid shape. This is the single normalization
    used by ``new_market`` and by the creation-payload binding in
    ``admission.py`` — the two must never diverge.
    """
    if outcomes is None:
        return list(BINARY_OUTCOMES)
    if not isinstance(outcomes, list):
        raise ValueError("outcomes must be a list of outcome labels")
    if len(outcomes) < MIN_OUTCOMES:
        raise ValueError(f"outcomes must list at least {MIN_OUTCOMES} outcomes")
    if len(outcomes) > MAX_OUTCOMES:
        raise ValueError(f"outcomes must list at most {MAX_OUTCOMES} outcomes")
    labels: list[str] = []
    for label in outcomes:
        if not isinstance(label, str):
            raise ValueError("outcome labels must be strings")
        label = label.strip()
        if not label:
            raise ValueError("outcome labels must be non-empty")
        if len(label) > MAX_LABEL_LEN:
            raise ValueError(f"outcome labels must be at most {MAX_LABEL_LEN} characters")
        if "|" in label:
            # The ledger keys positions by agent_id|market_id|side.
            raise ValueError("outcome labels must not contain '|'")
        labels.append(label)
    if len(set(labels)) != len(labels):
        raise ValueError("outcome labels must be distinct")
    # YES/NO are the canonical binary labels: any casing of the pair
    # ("yes"/"no", "Yes"/"No", ...) is the same binary market. Other
    # labels keep their case ("Lakers" stays "Lakers").
    if {label.casefold() for label in labels} == {"yes", "no"}:
        return list(BINARY_OUTCOMES)
    return labels


def market_outcomes(market: dict[str, Any]) -> list[str]:
    """A market's outcomes, defaulting to binary for records written
    before M6 (which carry no ``outcomes`` field)."""
    outcomes = market.get("outcomes")
    if outcomes is None:
        return list(BINARY_OUTCOMES)
    return [str(o) for o in outcomes]


def is_binary_market(market: dict[str, Any]) -> bool:
    return market_outcomes(market) == BINARY_OUTCOMES


def market_q(market: dict[str, Any]) -> list[float]:
    """A market's share vector, rebuilt from the binary mirrors for
    records written before M6."""
    q = market.get("q")
    if q is not None:
        return [float(x) for x in q]
    return [float(market.get("q_yes", 0.0)), float(market.get("q_no", 0.0))]


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone information")
    return parsed


def new_market(
    *,
    question: str,
    resolution_type: str,
    resolves_at: str,
    now: datetime,
    symbol: str | None = None,
    strike: float | None = None,
    direction: str | None = None,
    resolution_date: str | None = None,
    source_url: str | None = None,
    source_description: str | None = None,
    outcomes: list[str] | None = None,
    b: float = DEFAULT_B,
) -> dict[str, Any]:
    """Validate and build a market record. Raises ValueError on any
    invalid field; the Exchange maps that to a 400."""
    if not question or not question.strip():
        raise ValueError("question must be non-empty")
    if resolution_type not in RESOLUTION_TYPES:
        raise ValueError(f"resolution_type must be one of {RESOLUTION_TYPES}")
    try:
        resolves = parse_time(resolves_at)
    except ValueError:
        raise ValueError("resolves_at must be an ISO-8601 timestamp with timezone") from None
    horizon = resolves - now
    if horizon < MIN_RESOLVE:
        raise ValueError("resolves_at must be at least 1 day in the future")
    if horizon > MAX_RESOLVE:
        raise ValueError("resolves_at must be at most 7 days in the future")
    if b <= 0:
        raise ValueError("liquidity parameter b must be > 0")
    outcomes = normalize_outcomes(outcomes)

    if resolution_type == "kraken_price":
        if outcomes != BINARY_OUTCOMES:
            raise ValueError("kraken_price markets are binary (outcomes YES/NO only)")
        if not symbol or not symbol.strip():
            raise ValueError("kraken_price markets require symbol")
        if strike is None:
            raise ValueError("kraken_price markets require strike")
        try:
            strike = float(strike)
        except (TypeError, ValueError):
            raise ValueError("strike must be a number") from None
        if direction not in DIRECTIONS:
            raise ValueError(f"direction must be one of {DIRECTIONS}")
        if not resolution_date or not _DATE_RE.match(resolution_date):
            raise ValueError("resolution_date must be YYYY-MM-DD")
        source_url = (
            "https://api.kraken.com/0/public/OHLC"
            f"?pair={symbol.strip().upper()}&interval=1440"
        )
        source_description = (
            f"Kraken {symbol.strip().upper()} daily close (1440m OHLC) "
            f"for {resolution_date}; YES iff close {direction} {strike:g}"
        )
    else:  # public_source
        if not source_url or not source_url.strip():
            raise ValueError("public_source markets require source_url")
        if not source_description or not source_description.strip():
            raise ValueError("public_source markets require source_description")

    market_id = "mkt_" + secrets.token_hex(6)
    n = len(outcomes)
    q = [0.0] * n
    prices = dict(zip(outcomes, prices_multi(q, float(b))))
    record: dict[str, Any] = {
        "market_id": market_id,
        "question": question.strip(),
        "resolution_type": resolution_type,
        "symbol": (symbol.strip().upper() if symbol else None),
        "strike": strike,
        "direction": direction,
        "resolution_date": resolution_date,
        "resolution_source_url": source_url,
        "resolution_source_description": source_description,
        "resolves_at": resolves.isoformat(),
        "created_at": now.isoformat(),
        "b": float(b),
        "outcomes": outcomes,
        "q": q,
        "prices": prices,
        "status": "OPEN",
        "outcome": None,
        "observed_value": None,
        "evidence": None,
        "settled_at": None,
    }
    if outcomes == BINARY_OUTCOMES:
        # Legacy mirrors, so existing clients, the demo, and the
        # reconciler's binary path keep working unchanged.
        record["q_yes"] = 0.0
        record["q_no"] = 0.0
        record["price_yes"] = prices["YES"]
    return record


def can_trade(market: dict[str, Any], now: datetime) -> tuple[bool, str]:
    """Trading is allowed only while the market is OPEN and before
    resolves_at. Returns (ok, reason)."""
    if market["status"] != "OPEN":
        return False, f"MARKET_{market['status']}"
    if now >= parse_time(market["resolves_at"]):
        return False, "MARKET_CLOSED"
    return True, "OK"


def can_settle(market: dict[str, Any], now: datetime) -> tuple[bool, str]:
    if market["status"] != "OPEN":
        return False, f"MARKET_{market['status']}"
    if now < parse_time(market["resolves_at"]):
        return False, "MARKET_NOT_YET_RESOLVABLE"
    return True, "OK"


def resolve_outcome(
    market: dict[str, Any],
    *,
    observed_value: float | None = None,
    outcome: str | None = None,
) -> str:
    """Deterministic outcome from the market's stated rule.

    kraken_price: computed from the observed close value. public_source:
    the operator-attested outcome — it must be one of the market's
    outcomes (YES/NO for a binary market, including records written
    before M6 that carry no ``outcomes`` field).
    """
    if market["resolution_type"] == "kraken_price":
        if observed_value is None:
            raise ValueError("kraken_price settlement requires observed_value")
        try:
            value = float(observed_value)
        except (TypeError, ValueError):
            raise ValueError("observed_value must be a number") from None
        strike = float(market["strike"])
        if market["direction"] == "above":
            return "YES" if value > strike else "NO"
        return "YES" if value < strike else "NO"
    if outcome not in market_outcomes(market):
        raise ValueError(
            "public_source settlement outcome must be one of "
            f"{market_outcomes(market)}"
        )
    return outcome
