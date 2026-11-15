"""SettlementOracle tests — M1.

The oracle fetches the Kraken daily close for a ``kraken_price`` market
at settlement time, so the outcome is a deterministic function of a
public value the exchange fetched itself — not a number an operator
typed in. Fail-closed: if Kraken is unreachable or has no candle for
the resolution date, settlement is refused (503) and the market stays
OPEN. No outcome is ever guessed.

These tests were written FIRST (2026-11-08, test-first per the
standing rule): they failed on import before ``exchange/oracle.py``
existed.
"""

from __future__ import annotations

import pytest

from datetime import datetime, timezone

from exchange.exchange import ExchangeError
from exchange.oracle import KrakenPriceOracle, OracleError
from tests.conftest import T0, iso, make_market_payload, make_order_payload
from tests.test_ledger import open_market, place


def _epoch(date_str):
    return int(datetime.fromisoformat(date_str).replace(tzinfo=timezone.utc).timestamp())


# Kraken OHLC payload shape: {"error": [], "result": {pair_key: [[time,
# open, high, low, close, vwap, volume, count], ...], "last": ...}}.
# Candle time is the candle OPEN (00:00 UTC for daily candles).
BTC_CANDLES = [
    [_epoch("2026-11-06"), "99400.0", "100500.0", "99000.0", "100200.0", "99700.0", "120.5", 45000],
    [_epoch("2026-11-07"), "100200.0", "101800.0", "100100.0", "101500.0", "101000.0", "140.2", 52000],
]


def kraken_payload(candles=None, pair_key="XXBTZUSD", error=None):
    return {
        "error": error if error is not None else [],
        "result": {pair_key: candles if candles is not None else BTC_CANDLES, "last": 1794086400},
    }


def stub_fetcher(payload=None, exc=None, **payload_kwargs):
    seen = {}

    def fetch(url):
        seen["url"] = url
        if exc is not None:
            raise exc
        if payload is not None:
            return payload
        return kraken_payload(**payload_kwargs)

    fetch.seen = seen
    return fetch


# -- fetch_daily_close -------------------------------------------------


def test_fetch_parses_kraken_ohlc_close_for_date():
    oracle = KrakenPriceOracle(fetcher=stub_fetcher())
    close, source_url = oracle.fetch_daily_close("BTCUSD", "2026-11-06")
    assert close == pytest.approx(100200.0)
    assert "api.kraken.com/0/public/OHLC" in source_url
    assert "pair=BTCUSD" in source_url
    assert "interval=1440" in source_url


def test_fetch_uses_second_day_candle():
    oracle = KrakenPriceOracle(fetcher=stub_fetcher())
    close, _ = oracle.fetch_daily_close("BTCUSD", "2026-11-07")
    assert close == pytest.approx(101500.0)


def test_fetch_handles_kraken_pair_key_naming():
    # Kraken answers under its own pair key ("XXBTZUSD"), not the
    # requested "BTCUSD". The oracle must find the pair, not assume it.
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(pair_key="XXBTZUSD"))
    close, _ = oracle.fetch_daily_close("BTCUSD", "2026-11-06")
    assert close == pytest.approx(100200.0)


def test_fetch_no_candle_for_date_is_oracle_no_data():
    oracle = KrakenPriceOracle(fetcher=stub_fetcher())
    with pytest.raises(OracleError) as excinfo:
        oracle.fetch_daily_close("BTCUSD", "2026-11-09")
    assert excinfo.value.code == "ORACLE_NO_DATA"


def test_fetch_kraken_error_field_is_oracle_unavailable():
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(payload=kraken_payload(error=["EGeneral:Internal error"])))
    with pytest.raises(OracleError) as excinfo:
        oracle.fetch_daily_close("BTCUSD", "2026-11-06")
    assert excinfo.value.code == "ORACLE_UNAVAILABLE"


def test_fetch_network_error_is_oracle_unavailable():
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(exc=ConnectionError("down")))
    with pytest.raises(OracleError) as excinfo:
        oracle.fetch_daily_close("BTCUSD", "2026-11-06")
    assert excinfo.value.code == "ORACLE_UNAVAILABLE"


def test_fetch_malformed_payload_is_oracle_unavailable():
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(payload={"error": [], "result": {}}))
    with pytest.raises(OracleError) as excinfo:
        oracle.fetch_daily_close("BTCUSD", "2026-11-06")
    assert excinfo.value.code in ("ORACLE_NO_DATA", "ORACLE_UNAVAILABLE")


# -- settle with oracle -----------------------------------------------


def _trade_and_advance(exchange, agent_a, agent_b, clock, **market_overrides):
    m = open_market(exchange, agent_a, clock, **market_overrides)
    mid = m["market_id"]
    place(exchange, agent_a, make_order_payload(agent_a["agent_id"], mid, "YES", 10), clock)
    place(exchange, agent_b, make_order_payload(agent_b["agent_id"], mid, "NO", 20), clock)
    clock.advance(days=1, hours=1)
    return mid


def test_settle_with_oracle_derives_yes_from_fetched_close(exchange, agent_a, agent_b, clock):
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    oracle = KrakenPriceOracle(fetcher=stub_fetcher())
    receipt = exchange.settle_market(mid, oracle=oracle)
    assert receipt["outcome"] == "YES"
    assert receipt["observed_value"] == pytest.approx(100200.0)
    assert "api.kraken.com/0/public/OHLC" in receipt["oracle_source_url"]
    market = exchange.get_market(mid)
    assert market["status"] == "RESOLVED"
    assert market["observed_value"] == pytest.approx(100200.0)
    assert market["evidence"] == receipt["oracle_source_url"]
    # Alice 10 YES -> +10; Bob 20 NO -> 0. Exact payouts.
    assert exchange.ledger.balance(agent_a["agent_id"]) == pytest.approx(1004.875052)
    assert exchange.ledger.balance(agent_b["agent_id"]) == pytest.approx(990.0)


def test_settle_with_oracle_derives_no_when_close_below_strike(exchange, agent_a, agent_b, clock):
    low = [
        [_epoch("2026-11-06"), "99400.0", "100500.0", "99000.0", "99500.0", "99700.0", "120.5", 45000],
    ]
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(payload=kraken_payload(candles=low)))
    receipt = exchange.settle_market(mid, oracle=oracle)
    assert receipt["outcome"] == "NO"
    assert receipt["observed_value"] == pytest.approx(99500.0)


def test_settle_with_oracle_tie_resolves_no(exchange, agent_a, agent_b, clock):
    tie = [
        [_epoch("2026-11-06"), "99400.0", "100500.0", "99000.0", "100000.0", "99700.0", "120.5", 45000],
    ]
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(payload=kraken_payload(candles=tie)))
    receipt = exchange.settle_market(mid, oracle=oracle)
    assert receipt["outcome"] == "NO"


def test_settle_oracle_unavailable_refuses_and_market_stays_open(exchange, agent_a, agent_b, clock):
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    before_a = exchange.ledger.balance(agent_a["agent_id"])
    before_b = exchange.ledger.balance(agent_b["agent_id"])
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(exc=ConnectionError("down")))
    with pytest.raises(ExchangeError) as excinfo:
        exchange.settle_market(mid, oracle=oracle)
    assert excinfo.value.status == 503
    assert "ORACLE_UNAVAILABLE" in excinfo.value.reason
    market = exchange.get_market(mid)
    assert market["status"] == "OPEN"
    assert market["outcome"] is None
    assert exchange.ledger.balance(agent_a["agent_id"]) == before_a
    assert exchange.ledger.balance(agent_b["agent_id"]) == before_b


def test_settle_oracle_no_data_refuses_and_market_stays_open(exchange, agent_a, agent_b, clock):
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    oracle = KrakenPriceOracle(fetcher=stub_fetcher(payload=kraken_payload(candles=[])))
    with pytest.raises(ExchangeError) as excinfo:
        exchange.settle_market(mid, oracle=oracle)
    assert excinfo.value.status == 503
    assert exchange.get_market(mid)["status"] == "OPEN"


def test_settle_without_oracle_operator_path_unchanged(exchange, agent_a, agent_b, clock):
    # Legacy operator-supplied close still works when no oracle is
    # configured (demo + existing tests). The oracle path replaces it
    # only when an oracle is passed.
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    receipt = exchange.settle_market(mid, observed_value=101000)
    assert receipt["outcome"] == "YES"
    assert "oracle_source_url" not in receipt


def test_settle_with_oracle_ignores_operator_value(exchange, agent_a, agent_b, clock):
    # When an oracle is configured, the fetched close wins — an
    # operator-supplied value cannot override the public source.
    mid = _trade_and_advance(exchange, agent_a, agent_b, clock)
    oracle = KrakenPriceOracle(fetcher=stub_fetcher())
    receipt = exchange.settle_market(mid, observed_value=1.0, oracle=oracle)
    assert receipt["outcome"] == "YES"
    assert receipt["observed_value"] == pytest.approx(100200.0)
