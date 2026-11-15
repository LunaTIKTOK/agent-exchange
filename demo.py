#!/usr/bin/env python3
"""End-to-end demo: two bound agents trade one market, it settles, and
the balances come out exactly right.

Runs the real HTTP service (subprocess, ``--demo-clock``) and drives it
over the real API with the client helper. All keys are generated fresh
for this run; the demo issuer's L3 attestation is asserted, not verified
(see DESIGN.md §4).

Flow:
  1. Mint demo L3 credentials for two distinct test principals/agents.
  2. Create one kraken_price market (BTC above $100,000, resolves in 24h),
     admitted via Alice's CF-KYA creation presentation (M2), plus one
     3-outcome public_source market (championship winner: Lakers /
     Celtics / Other), also admitted via Alice.
  3. Alice buys 10 YES, Bob buys 20 NO — price moves 0.50 -> up -> down.
     On the multi-outcome market Alice buys 10 Lakers, Bob buys 10
     Celtics — Lakers/Celtics prices rise from 1/3, Other falls.
  4. Advance the demo clock past resolution, refresh the revocation list.
  5. Settle from a DEMO-STATED observed Kraken daily close ($101,500).
     (In production the SettlementOracle fetches this from Kraken; the
     demo states it so the full cycle runs in seconds. A live Kraken
     public-API spot check runs separately below as a connectivity proof.)
     Settle the multi-outcome market operator-attested (Celtics win).
  6. Assert exact final balances + ledger conservation, print everything.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from exchange.client import ClientError, ExchangeClient  # noqa: E402
from exchange.demo_issuer import DemoIssuer  # noqa: E402
from exchange.server import DemoClock  # noqa: E402

PORT = 8471
STRIKE = 100_000
OBSERVED_CLOSE = 101_500  # DEMO-STATED Kraken daily close (see module docstring)


def kraken_spot_check() -> None:
    """Live public-API connectivity proof (keyless). Best effort only:
    the demo does not depend on it."""
    try:
        req = urllib.request.Request(
            "https://api.kraken.com/0/public/Ticker?pair=XBTUSD",
            headers={"User-Agent": "agent-exchange-demo/0.1"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
        last = data["result"]["XXBTZUSD"]["c"][0]
        print(f"  [live Kraken check] BTCUSD spot ${float(last):,.2f} (public API reachable)")
    except Exception as exc:  # noqa: BLE001 - best effort by design
        print(f"  [live Kraken check] unreachable ({exc}) — continuing with demo-stated value")


def wait_for_server(client: ExchangeClient, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            client.info()
            return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("server did not come up")


def main() -> int:
    clock = DemoClock(datetime.now(timezone.utc))
    issuer = DemoIssuer(now_fn=clock)
    tmp = tempfile.mkdtemp(prefix="agent-exchange-demo-")
    data_dir = os.path.join(tmp, "data")
    trust_store_path = os.path.join(tmp, "trust_store.json")
    with open(trust_store_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "trusted_issuers": issuer.trust_store,
                "revocation_lists": {
                    issuer.issuer_id: issuer.revocation_list(),
                },
            },
            f,
        )

    server = subprocess.Popen(
        [
            sys.executable, "-m", "exchange.server",
            "--port", str(PORT),
            "--data-dir", data_dir,
            "--trust-store", trust_store_path,
            "--demo-clock",
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        client = ExchangeClient(f"http://127.0.0.1:{PORT}")
        wait_for_server(client)
        print(f"agent-exchange demo — service up at http://127.0.0.1:{PORT}")
        print(f"  server time: {client.server_time()} (demo clock)")
        print(f"  trust store: demo issuer {issuer.issuer_id} (DEMO attestation, not verified)")
        kraken_spot_check()

        # 1. Two distinct test principals/agents, real L3 credentials.
        alice = issuer.mint_agent(
            principal_id="principal-demo-alice",
            display_name="Alice Demo Principal",
            agent_id="agent-demo-alice",
        )
        bob = issuer.mint_agent(
            principal_id="principal-demo-bob",
            display_name="Bob Demo Principal",
            agent_id="agent-demo-bob",
        )
        print("  minted demo L3 credentials for agent-demo-alice and agent-demo-bob")
        # Demo fixtures for demo.html (test keys only, labelled in the page).
        # credential_json is the exact Python-canonical JSON of the
        # credential: the page splices it verbatim into the X-CF-KYA
        # header, because re-serializing from parsed JSON would turn
        # 100.0 into 100 and break the credential signature.
        with open(os.path.join(data_dir, "demo_agents.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "alice": {
                        "agent_id": "agent-demo-alice",
                        "credential": alice["credential"],
                        "credential_json": json.dumps(
                            alice["credential"], sort_keys=True, separators=(",", ":")
                        ),
                        "agent_seed_hex": alice["agent_seed"].hex(),
                    },
                    "bob": {
                        "agent_id": "agent-demo-bob",
                        "credential": bob["credential"],
                        "credential_json": json.dumps(
                            bob["credential"], sort_keys=True, separators=(",", ":")
                        ),
                        "agent_seed_hex": bob["agent_seed"].hex(),
                    },
                },
                f,
            )

        # 2. One market, resolving in 24h. Created by Alice through the
        #    admitted (M2) path: her credential covers create_market.
        server_now = datetime.fromisoformat(client.server_time())
        resolution_date = (server_now + timedelta(days=1)).date().isoformat()
        market = client.create_market(
            alice["credential"], alice["agent_seed"],
            question=f"Will BTC close above ${STRIKE:,} on {resolution_date} per Kraken daily close?",
            resolution_type="kraken_price",
            symbol="BTCUSD",
            strike=STRIKE,
            direction="above",
            resolution_date=resolution_date,
            resolves_at=(server_now + timedelta(days=1)).isoformat(),
            b=100.0,
        )
        mid = market["market_id"]
        print(f"  market {mid}: {market['question']}")
        print(f"    created by: {market['created_by']}")
        print(f"    resolution source: {market['resolution_source_url']}")
        print(f"    price_yes at open: {market['price_yes']:.4f}")

        # 2b. One 3-outcome public_source market (M6), same admitted path.
        multi = client.create_market(
            alice["credential"], alice["agent_seed"],
            question="Which team wins the 2026 championship?",
            resolution_type="public_source",
            source_url="https://example.com/league/standings",
            source_description="Official league standings page; the listed champion wins.",
            outcomes=["Lakers", "Celtics", "Other"],
            resolves_at=(server_now + timedelta(days=1)).isoformat(),
            b=100.0,
        )
        mid_multi = multi["market_id"]
        print(f"  market {mid_multi}: {multi['question']}")
        print(f"    created by: {multi['created_by']}")
        print(f"    outcomes: {multi['outcomes']} at open: "
              f"{ {k: round(v, 4) for k, v in multi['prices'].items()} }")

        # 3. Orders from both agents (challenge -> presentation -> order).
        r_alice = client.place_order(
            alice["credential"], alice["agent_seed"],
            {"agent_id": "agent-demo-alice", "market_id": mid,
             "side": "YES", "shares": 10, "action": "buy"},
        )
        print(f"  Alice buys 10 YES for {r_alice['cost_points']:.6f} pts "
              f"-> price_yes {r_alice['price_yes_after']:.4f}")
        assert r_alice["price_yes_after"] > 0.5
        r_bob = client.place_order(
            bob["credential"], bob["agent_seed"],
            {"agent_id": "agent-demo-bob", "market_id": mid,
             "side": "NO", "shares": 20, "action": "buy"},
        )
        print(f"  Bob buys 20 NO for {r_bob['cost_points']:.6f} pts "
              f"-> price_yes {r_bob['price_yes_after']:.4f}")
        assert r_bob["price_yes_after"] < 0.5
        # 3b. Multi-outcome trades: Alice 10 Lakers, Bob 10 Celtics.
        r_alice_m = client.place_order(
            alice["credential"], alice["agent_seed"],
            {"agent_id": "agent-demo-alice", "market_id": mid_multi,
             "side": "Lakers", "shares": 10, "action": "buy"},
        )
        print(f"  Alice buys 10 Lakers for {r_alice_m['cost_points']:.6f} pts "
              f"-> prices { {k: round(v, 4) for k, v in r_alice_m['prices_after'].items()} }")
        assert r_alice_m["prices_after"]["Lakers"] > 1 / 3
        assert "price_yes_after" not in r_alice_m
        r_bob_m = client.place_order(
            bob["credential"], bob["agent_seed"],
            {"agent_id": "agent-demo-bob", "market_id": mid_multi,
             "side": "Celtics", "shares": 10, "action": "buy"},
        )
        print(f"  Bob buys 10 Celtics for {r_bob_m['cost_points']:.6f} pts "
              f"-> prices { {k: round(v, 4) for k, v in r_bob_m['prices_after'].items()} }")
        assert r_bob_m["prices_after"]["Celtics"] > 1 / 3
        print(f"  balances after trading: Alice "
              f"{client.positions('agent-demo-alice')['balance_points']:.6f}, "
              f"Bob {client.positions('agent-demo-bob')['balance_points']:.6f}")

        # 4. Advance past resolution; refresh the revocation list at the
        #    new time (it would otherwise be stale: max age 3600s).
        new_time = server_now + timedelta(days=1, minutes=1)
        client.set_demo_time(new_time)
        clock.set(new_time)
        client.refresh_revocation_list(issuer.revocation_list())
        print(f"  clock advanced to {client.server_time()}; revocation list refreshed")

        # 5. Settle from the DEMO-STATED observed close.
        receipt = client.settle(mid, observed_value=OBSERVED_CLOSE)
        print(f"  settled: outcome {receipt['outcome']} "
              f"(observed Kraken daily close ${OBSERVED_CLOSE:,} vs strike ${STRIKE:,})")
        for p in receipt["payouts"]:
            print(f"    payout: {p['agent_id']} {p['side']} x{p['shares']:.0f} "
                  f"-> {p['payout_points']:.6f} pts")

        # 5b. Settle the multi-outcome market, operator-attested.
        receipt_m = client.settle(
            mid_multi, outcome="Celtics",
            evidence="https://example.com/league/standings")
        print(f"  settled multi-outcome: outcome {receipt_m['outcome']} "
              f"(operator-attested, evidence recorded)")
        for p in receipt_m["payouts"]:
            print(f"    payout: {p['agent_id']} {p['side']} x{p['shares']:.0f} "
                  f"-> {p['payout_points']:.6f} pts")

        # 6. Exact assertions.
        alice_final = client.positions("agent-demo-alice")["balance_points"]
        bob_final = client.positions("agent-demo-bob")["balance_points"]
        expected_alice = (1000.0 - r_alice["cost_points"] + 10.0  # 10 YES shares won
                          - r_alice_m["cost_points"])  # 10 Lakers shares lost: 0
        expected_bob = (1000.0 - r_bob["cost_points"]  # 20 NO shares lost: 0
                        - r_bob_m["cost_points"] + 10.0)  # 10 Celtics shares won
        assert abs(alice_final - expected_alice) < 1e-9, (alice_final, expected_alice)
        assert abs(bob_final - expected_bob) < 1e-9, (bob_final, expected_bob)
        ledger = client.ledger()
        assert ledger["conservation"]["ok"], ledger["conservation"]
        assert abs(ledger["conservation"]["total"] - 2000.0) < 1e-9
        print(f"  final balances: Alice {alice_final:.6f} (expected {expected_alice:.6f}), "
              f"Bob {bob_final:.6f} (expected {expected_bob:.6f})")
        print(f"  ledger conservation: total {ledger['conservation']['total']:.6f} "
              f"== expected 2000.000000; pool {ledger['pool']:.6f} (LMSR subsidy)")
        print("DEMO OK — balances exact, ledger conserved.")
        print(f"  (demo state kept at {data_dir}; server stopped)")
        return 0
    except ClientError as exc:
        print(f"DEMO FAILED: HTTP {exc.status}: {exc.payload}", file=sys.stderr)
        return 1
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    raise SystemExit(main())
