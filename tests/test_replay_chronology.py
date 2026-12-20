"""Paper receipts only: no keys, HTTP server, or external market data."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from exchange.ledger import Ledger
from exchange.lmsr import apply_trade_multi, prices_multi, trade_cost_multi
from exchange.reconcile import reconcile
from exchange.store import JsonStore


def two_markets(directory, *, tied=False, bad_balance=False, separate_agent=False):
    store = JsonStore(directory)
    ledger = Ledger()
    markets = {
        name: {"b": 100.0, "status": "OPEN", "resolution_type": "public_source",
               "resolves_at": "2026-01-02T00:00:00+00:00"}
        for name in ("first", "second")
    }

    def buy(name, ts, agent, balance_error=0):
        market = markets[name]
        q = [0.0, 0.0]
        cost = trade_cost_multi(q, 100.0, 0, 10)
        market["q"] = apply_trade_multi(q, 0, 10)
        price = prices_multi(market["q"], 100.0)[0]
        ledger.apply_trade(agent_id=agent, market_id=name, side="YES", shares=10, cost=cost)
        store.append_jsonl("trades.jsonl", {
            "trade_id": name, "timestamp": ts, "market_id": name, "agent_id": agent,
            "side": "YES", "action": "buy", "shares": 10, "cost_points": cost,
            "price_yes_after": price, "balance_after": ledger.balance(agent) + balance_error,
        })

    buy("first", "2026-01-01T00:00:00Z", "alice")
    at = "2026-01-02T00:00:00+00:00"
    details = {"outcome": "YES", "observed_value": None, "evidence": "fixture",
               "settled_at": at}
    markets["first"].update(status="RESOLVED", **details)
    store.append_jsonl("settlements.jsonl", {
        "market_id": "first", "payouts": ledger.settle_market("first", "YES"), **details,
    })
    buy("second", at if tied else "2026-01-01T18:00:01-06:00",
        "bob" if separate_agent else "alice", 1 if bad_balance else 0)
    store.save_json("ledger.json", ledger.to_dict())
    store.save_json("markets.json", markets)
    return reconcile(directory)


class ChronologyTests(unittest.TestCase):
    def scenario(self, **kwargs):
        with TemporaryDirectory() as directory:
            return two_markets(directory, **kwargs)

    def test_payout_precedes_next_market(self):
        result = self.scenario()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertTrue(result["conservation"]["ok"])

    def test_bad_recorded_balance_still_fails(self):
        result = self.scenario(bad_balance=True)
        self.assertFalse(result["ok"])
        self.assertTrue(any("balance_after" in message for message in result["mismatches"]))

    def test_same_time_across_markets_needs_sequence_when_payout_affects_trader(self):
        result = self.scenario(tied=True)
        self.assertFalse(result["ok"])
        self.assertTrue(any("ambiguous same-timestamp" in m for m in result["mismatches"]))

    def test_same_time_for_independent_agent_is_not_ambiguous(self):
        result = self.scenario(tied=True, separate_agent=True)
        self.assertTrue(result["ok"], result["mismatches"])


if __name__ == "__main__":
    unittest.main()
