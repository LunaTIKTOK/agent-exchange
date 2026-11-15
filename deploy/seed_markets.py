#!/usr/bin/env python3
"""Seed paper markets on a live exchange (operator path).

Creates, via X-Operator-Key (env AGENT_EXCHANGE_OPERATOR_KEY):
  1. BTC kraken_price up/down — closes above a rounded strike tomorrow.
  2. ETH kraken_price up/down — same shape, 3 days out.
  3. SOL kraken_price up/down — same shape, 3 days out.
  4. A 3-outcome public_source market: which of BTC/ETH/SOL posts the
     largest % gain over the next 3 days (Kraken closes; evidence = the
     Kraken OHLC URLs recorded at settlement).

Strikes come from the live Kraken spot price (public API, keyless),
rounded to a round number. Idempotent: a market whose question already
exists as OPEN is skipped, so re-running the script never duplicates.

Usage:
    AGENT_EXCHANGE_OPERATOR_KEY=<key> python3 deploy/seed_markets.py --base-url https://<host>
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from exchange.client import ClientError, ExchangeClient  # noqa: E402

KRAKEN_TICKER = "https://api.kraken.com/0/public/Ticker?pair={pair}"


def kraken_spot(pair: str) -> float:
    req = urllib.request.Request(
        KRAKEN_TICKER.format(pair=pair),
        headers={"User-Agent": "agent-exchange-seed/0.1"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read())
    result = data["result"]
    key = next(k for k in result if k != "last")
    return float(result[key]["c"][0])


def round_strike(price: float, step: float) -> float:
    return math.floor(price / step) * step


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    args = parser.parse_args(argv)
    operator_key = os.environ.get("AGENT_EXCHANGE_OPERATOR_KEY")
    if not operator_key:
        print("AGENT_EXCHANGE_OPERATOR_KEY is not set", file=sys.stderr)
        return 2

    client = ExchangeClient(args.base_url)
    info = client.info()
    print(f"server: {args.base_url} (paper_only={info['paper_only']}, "
          f"kraken_oracle={info['kraken_oracle']}, server_time={info['server_time']})")
    now = datetime.fromisoformat(info["server_time"])
    existing = {m["question"] for m in client.list_markets() if m["status"] == "OPEN"}

    def create_if_new(fields):
        if fields["question"] in existing:
            print(f"  skip (already OPEN): {fields['question']}")
            return None
        market = client.create_market(operator_key=operator_key, **fields)
        print(f"  created {market['market_id']}: {market['question']}")
        px = market.get("prices") or {"YES": market.get("price_yes")}
        print(f"    prices={ {k: round(v, 4) for k, v in px.items()} } "
              f"resolves_at={market['resolves_at']}")
        return market

    # 1-3. kraken_price up/down markets.
    specs = [
        ("BTCUSD", "BTC", 1000.0, 1),
        ("ETHUSD", "ETH", 100.0, 3),
        ("SOLUSD", "SOL", 10.0, 3),
    ]
    for pair, name, step, days in specs:
        spot = kraken_spot(pair)
        strike = round_strike(spot, step)
        res_date = (now + timedelta(days=days)).date().isoformat()
        create_if_new({
            "question": f"Will {name} close above ${strike:,.0f} on {res_date} per Kraken daily close?",
            "resolution_type": "kraken_price",
            "symbol": pair,
            "strike": strike,
            "direction": "above",
            "resolution_date": res_date,
            "resolves_at": (now + timedelta(days=days, hours=1)).isoformat(),
            "b": 100.0,
        })
        print(f"    (spot ${spot:,.2f} -> strike ${strike:,.0f})")

    # 4. 3-outcome race, public_source, resolved from Kraken closes.
    res_date = (now + timedelta(days=3)).date().isoformat()
    create_if_new({
        "question": f"Which posts the largest % gain over the next 3 days (to {res_date}): BTC, ETH, or SOL?",
        "resolution_type": "public_source",
        "source_url": "https://api.kraken.com/0/public/OHLC?pair=BTCUSD&interval=1440",
        "source_description": (
            "Compare Kraken daily closes: % change from the close on the "
            f"day before {res_date} to the close on {res_date} for BTCUSD, "
            "ETHUSD, SOLUSD. Largest % gain wins; ties resolve to the "
            "first-listed tied outcome."
        ),
        "outcomes": ["BTC", "ETH", "SOL"],
        "resolves_at": (now + timedelta(days=3, hours=1)).isoformat(),
        "b": 100.0,
    })
    print("seed done.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ClientError as exc:
        print(f"seed FAILED: HTTP {exc.status}: {exc.payload}", file=sys.stderr)
        raise SystemExit(1)
