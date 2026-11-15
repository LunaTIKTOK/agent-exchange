"""SettlementOracle: fetch the resolution value from a public source.

v1 ships one oracle, for ``kraken_price`` markets: it fetches the Kraken
daily close for the market's ``resolution_date`` from the public OHLC
endpoint (keyless, stdlib urllib) and derives the outcome from the
market's stated rule. The exchange no longer trusts a number an
operator typed in — the outcome is a deterministic function of a value
the exchange fetched itself, and the fetched close + source URL are
recorded on the market and the settlement receipt so any third party
can re-derive the outcome.

Fail-closed, always (DESIGN.md §11): if Kraken is unreachable, returns
an error, or has no candle for the resolution date, settlement is
refused with 503 and the market stays OPEN. No outcome is ever guessed.
The operator-supplied ``observed_value`` path still exists for servers
run without an oracle (demo + tests); when an oracle IS configured, the
fetched close wins and an operator-supplied value is ignored.

Error semantics (what the builder loop and operators must know):
- ``ORACLE_UNAVAILABLE`` — network error, HTTP non-200, Kraken
  ``error`` field set, or a payload that is not parseable JSON.
  Retry later; the market is untouched.
- ``ORACLE_NO_DATA`` — Kraken answered fine but has no daily candle
  for the resolution date (date too far in the past/future, or the pair
  has no history). Retry later; the market is untouched.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable

from .markets import resolve_outcome

KRAKEN_OHLC_URL = "https://api.kraken.com/0/public/OHLC?pair={pair}&interval=1440"
DEFAULT_TIMEOUT_SECONDS = 10


class OracleError(Exception):
    """An oracle fetch failed. ``code`` is ORACLE_UNAVAILABLE or
    ORACLE_NO_DATA; the message carries the detail."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _default_fetcher(url: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "agent-exchange/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise OracleError("ORACLE_UNAVAILABLE", f"Kraken HTTP {resp.status}")
            return json.loads(resp.read().decode("utf-8"))
    except OracleError:
        raise
    except (urllib.error.URLError, OSError, ValueError, UnicodeDecodeError) as exc:
        raise OracleError("ORACLE_UNAVAILABLE", f"fetch failed: {exc}") from exc


class KrakenPriceOracle:
    """Fetch Kraken daily closes for ``kraken_price`` settlement.

    ``fetcher`` is a callable ``(url) -> parsed JSON``; inject a stub in
    tests. The default fetcher is a stdlib urllib GET with a 10s timeout.
    """

    def __init__(
        self,
        fetcher: Callable[[str], dict[str, Any]] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ):
        self._fetcher = fetcher or (lambda url: _default_fetcher(url, timeout=timeout))
        self._timeout = timeout

    def fetch_daily_close(self, symbol: str, resolution_date: str) -> tuple[float, str]:
        """Return (close, source_url) for the daily candle opening on
        ``resolution_date`` (YYYY-MM-DD, 00:00 UTC)."""
        pair = symbol.strip().upper()
        url = KRAKEN_OHLC_URL.format(pair=pair)
        try:
            payload = self._fetcher(url)
        except OracleError:
            raise
        except Exception as exc:  # stub/network failures are all unavailable
            raise OracleError("ORACLE_UNAVAILABLE", f"fetch failed: {exc}") from exc
        if not isinstance(payload, dict):
            raise OracleError("ORACLE_UNAVAILABLE", "Kraken payload is not an object")
        errors = payload.get("error") or []
        if errors:
            raise OracleError("ORACLE_UNAVAILABLE", f"Kraken error: {errors}")
        result = payload.get("result")
        if not isinstance(result, dict):
            raise OracleError("ORACLE_UNAVAILABLE", "Kraken payload has no result object")
        candles = None
        for key, value in result.items():
            if key == "last":
                continue
            if isinstance(value, list):
                candles = value
                break
        if candles is None:
            raise OracleError("ORACLE_NO_DATA", f"no OHLC series for {pair}")
        try:
            day_start = int(datetime.fromisoformat(resolution_date).replace(tzinfo=timezone.utc).timestamp())
        except ValueError as exc:
            raise OracleError("ORACLE_NO_DATA", f"bad resolution_date {resolution_date!r}") from exc
        for candle in candles:
            try:
                if int(candle[0]) == day_start:
                    return float(candle[4]), url
            except (TypeError, ValueError, IndexError):
                continue
        raise OracleError("ORACLE_NO_DATA", f"no daily candle for {pair} on {resolution_date}")

    def resolve_market(self, market: dict[str, Any]) -> tuple[str, float, str]:
        """Fetch the close for a ``kraken_price`` market and derive its
        outcome. Returns (outcome, close, source_url)."""
        if market["resolution_type"] != "kraken_price":
            raise OracleError("ORACLE_UNAVAILABLE", "oracle only resolves kraken_price markets")
        close, source_url = self.fetch_daily_close(market["symbol"], market["resolution_date"])
        return resolve_outcome(market, observed_value=close), close, source_url
