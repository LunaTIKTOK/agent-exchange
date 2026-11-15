#!/usr/bin/env python3
"""End-to-end live probe: admission -> trade -> reconcile -> settle.

Drives a LIVE exchange URL the way an agent would, using only the
public API + the client helper, and prints a JSON proof record.

Steps:
  1. Discover: GET / and GET /time.
  2. Mint two agents from the persistent demo issuer (seed from
     AGENT_EXCHANGE_DEMO_ISSUER_SEED) — real L3 credentials.
  3. Create one kraken_price market through the ADMITTED path (Alice's
     CF-KYA creation presentation) and one via the operator key.
  4. Alice buys 10 YES, Bob buys 20 NO on market 1; replay the same
     presentation and expect 401 KYA_CHALLENGE_REUSED (M3 live).
  5. GET /reconcile -> ok:true; GET /ledger conservation ok.
  6. --settle only (server must run --demo-clock): advance the demo
     clock past resolves_at, refresh the revocation list, settle
     market 1 with NO observed value — the Kraken oracle fetches the
     daily close for the market's resolution_date itself. The proof
     market uses resolution_date = yesterday, so the candle is a real
     closed daily candle. Then reconcile again + final balances.

No real money anywhere: paper points only. Proof is written to
deploy/proof/proof_<timestamp>.json (and printed to stdout).

Usage:
    AGENT_EXCHANGE_DEMO_ISSUER_SEED=<seed> \\
    AGENT_EXCHANGE_OPERATOR_KEY=<key> \\
    python3 deploy/e2e_probe.py --base-url https://<host> [--settle]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from exchange.client import ClientError, ExchangeClient  # noqa: E402
from exchange.demo_issuer import DemoIssuer  # noqa: E402
from kya import presentation_to_header  # noqa: E402

STRIKE = 100_000


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--settle", action="store_true",
                        help="also advance the demo clock and settle via the Kraken oracle (demo-clock server only)")
    args = parser.parse_args(argv)

    seed = os.environ.get("AGENT_EXCHANGE_DEMO_ISSUER_SEED")
    operator_key = os.environ.get("AGENT_EXCHANGE_OPERATOR_KEY")
    if not seed:
        print("AGENT_EXCHANGE_DEMO_ISSUER_SEED is not set", file=sys.stderr)
        return 2
    if not operator_key:
        print("AGENT_EXCHANGE_OPERATOR_KEY is not set", file=sys.stderr)
        return 2

    proof: dict = {"base_url": args.base_url, "steps": []}
    client = ExchangeClient(args.base_url)

    def step(name, data):
        proof["steps"].append({"step": name, **data})
        print(f"  [{name}] {json.dumps(data, default=str)[:400]}")

    print(f"e2e probe against {args.base_url} (settle={args.settle})")

    # 1. Discover.
    info = client.info()
    step("discover", info)
    assert info["paper_only"] is True
    server_now = datetime.fromisoformat(client.server_time())
    step("server_time", {"server_time": info["server_time"]})
    # In --settle mode the issuer shares the server's demo clock, so
    # credentials and revocation lists stay fresh when the clock moves.
    # (Credentials are 24h; no orders are placed after the advance —
    # only settlement, which needs no credential.)
    demo_clock = None
    if args.settle:
        from exchange.server import DemoClock  # noqa: E402
        demo_clock = DemoClock(server_now)
        issuer = DemoIssuer(now_fn=demo_clock, issuer_seed=seed)
    else:
        issuer = DemoIssuer(issuer_seed=seed)

    # 2. Mint two agents.
    alice = issuer.mint_agent(
        principal_id="principal-proof-alice", display_name="Proof Alice",
        agent_id="agent-proof-alice",
    )
    bob = issuer.mint_agent(
        principal_id="principal-proof-bob", display_name="Proof Bob",
        agent_id="agent-proof-bob",
    )
    step("admission_mint", {
        "alice": alice["agent_id"], "alice_credential": alice["credential_id"],
        "bob": bob["agent_id"], "bob_credential": bob["credential_id"],
        "issuer": issuer.issuer_id,
    })

    # 3. Create markets: admitted path + operator path.
    # The proof market resolves on yesterday's real Kraken daily close
    # when --settle runs; without --settle it resolves tomorrow.
    res_date = ((server_now - timedelta(days=1)) if args.settle
                else (server_now + timedelta(days=1))).date().isoformat()
    market = client.create_market(
        alice["credential"], alice["agent_seed"],
        question=f"Will BTC close above ${STRIKE:,} on {res_date} per Kraken daily close?",
        resolution_type="kraken_price", symbol="BTCUSD",
        strike=STRIKE, direction="above", resolution_date=res_date,
        # +25h, not +24h: on a real (advancing) clock, exactly +24h is
        # a hair under 1 day out by the time the request lands, and
        # creation requires resolves_at at least 1 day in the future.
        resolves_at=(server_now + timedelta(days=1, hours=1)).isoformat(), b=100.0,
    )
    mid = market["market_id"]
    step("create_market_admitted", {
        "market_id": mid, "created_by": market["created_by"],
        "price_yes": market["price_yes"],
    })
    op_market = client.create_market(
        operator_key=operator_key,
        question=f"Proof operator market (ETH above $3,000 on {res_date})?",
        resolution_type="kraken_price", symbol="ETHUSD",
        strike=3000, direction="above", resolution_date=res_date,
        resolves_at=(server_now + timedelta(days=1, hours=1)).isoformat(), b=100.0,
    )
    step("create_market_operator", {
        "market_id": op_market["market_id"], "created_by": op_market["created_by"],
    })

    # 4. Trade: Alice 10 YES, Bob 20 NO. Then replay Alice's exact
    # presentation and expect the challenge-reuse rejection (M3).
    r_alice = client.place_order(
        alice["credential"], alice["agent_seed"],
        {"agent_id": "agent-proof-alice", "market_id": mid,
         "side": "YES", "shares": 10, "action": "buy"},
    )
    step("trade_alice_buy_yes", {
        "trade_id": r_alice["trade_id"], "cost_points": r_alice["cost_points"],
        "price_yes_after": r_alice["price_yes_after"],
        "balance_after": r_alice["balance_after"],
    })
    # Rebuild one of Alice's exact presentations and replay it: the
    # first submit is valid, the identical second submit must be
    # rejected as a reused challenge (M3).
    ch = client.get_challenge()
    replay_payload = {"agent_id": "agent-proof-alice", "market_id": mid,
                      "side": "YES", "shares": 1, "action": "buy"}
    pres = client.sign_order(
        alice["credential"], alice["agent_seed"], challenge=ch["challenge"],
        payload=replay_payload, timestamp=ch["server_time"],
    )
    header = presentation_to_header(pres)
    client.place_order_raw(dict(replay_payload), header)
    try:
        client.place_order_raw(
            {"agent_id": "agent-proof-alice", "market_id": mid,
             "side": "YES", "shares": 1, "action": "buy"}, header)
        step("replay_defence", {"result": "FAILED — replay accepted!"})
        return 1
    except ClientError as exc:
        assert exc.status == 401 and "KYA_CHALLENGE_REUSED" in str(exc.payload), exc.payload
        step("replay_defence", {"result": "rejected as expected",
                                "status": exc.status, "reason": exc.payload.get("reason")})
    r_bob = client.place_order(
        bob["credential"], bob["agent_seed"],
        {"agent_id": "agent-proof-bob", "market_id": mid,
         "side": "NO", "shares": 20, "action": "buy"},
    )
    step("trade_bob_buy_no", {
        "trade_id": r_bob["trade_id"], "cost_points": r_bob["cost_points"],
        "price_yes_after": r_bob["price_yes_after"],
        "balance_after": r_bob["balance_after"],
    })

    # 5. Reconcile + ledger.
    rec = client._request("GET", "/reconcile")
    step("reconcile_before_settle", {"ok": rec["ok"], "counts": rec["counts"],
                                     "mismatches": rec["mismatches"]})
    assert rec["ok"] is True
    ledger = client.ledger()
    step("ledger_before_settle", {"conservation": ledger["conservation"]})
    assert ledger["conservation"]["ok"] is True

    # 6. Settle via the Kraken oracle (demo-clock server only).
    if args.settle:
        if not info["demo_clock"]:
            print("  --settle needs a --demo-clock server; this one has demo_clock=false",
                  file=sys.stderr)
            return 2
        new_time = server_now + timedelta(days=1, hours=1, minutes=1)
        client.set_demo_time(new_time)
        demo_clock.set(new_time)  # issuer signs the fresh list at the new time
        client.refresh_revocation_list(issuer.revocation_list())
        step("clock_advanced", {"server_time": client.server_time()})
        receipt = client.settle(mid)  # no observed_value: oracle fetches
        step("settle_oracle", {
            "market_id": receipt["market_id"], "outcome": receipt["outcome"],
            "observed_value": receipt["observed_value"],
            "oracle_source_url": receipt.get("oracle_source_url"),
            "payouts": receipt["payouts"],
        })
        assert receipt["observed_value"] is not None
        rec2 = client._request("GET", "/reconcile")
        step("reconcile_after_settle", {"ok": rec2["ok"], "counts": rec2["counts"],
                                        "mismatches": rec2["mismatches"]})
        assert rec2["ok"] is True
        balances = {
            "alice": client.positions("agent-proof-alice")["balance_points"],
            "bob": client.positions("agent-proof-bob")["balance_points"],
        }
        step("final_balances", balances)

    proof["ok"] = True
    proof["finished_at"] = datetime.now(timezone.utc).isoformat()
    out_dir = os.path.join(ROOT, "deploy", "proof")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(
        out_dir, f"proof_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(proof, f, indent=2)
    print(f"PROOF OK — wrote {out_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ClientError as exc:
        print(f"PROBE FAILED: HTTP {exc.status}: {exc.payload}", file=sys.stderr)
        raise SystemExit(1)
    except AssertionError as exc:
        print(f"PROBE FAILED (assertion): {exc}", file=sys.stderr)
        raise SystemExit(1)
