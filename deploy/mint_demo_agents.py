#!/usr/bin/env python3
"""Mint the Space demo-agent credentials from the persistent issuer.

Writes deploy/space/demo_agents.json: two test agents (Alice + Bob)
with real L3 demo credentials + agent seeds, in the shape demo.html
uses — the Space front-end loads this file so a visitor can trade
one click, no setup. Same exposure model as demo.py's /__demo/agents
fixtures: test principals only, paper points, anyone who reads the
file can trade as these agents.

Credentials live at most 24h (kya MAX_CREDENTIAL_VALIDITY_SECONDS),
so this script must be re-run (and the file re-pushed to the Space)
DAILY for one-click demo trading to keep working. The exact cron line
is in deploy/DEPLOY.md. The issuer seed comes from the environment
(AGENT_EXCHANGE_DEMO_ISSUER_SEED) — never from a file in the repo.

Usage:
    AGENT_EXCHANGE_DEMO_ISSUER_SEED=<seed> python3 deploy/mint_demo_agents.py
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from exchange.demo_issuer import DemoIssuer  # noqa: E402


def main() -> int:
    seed = os.environ.get("AGENT_EXCHANGE_DEMO_ISSUER_SEED")
    if not seed:
        print("AGENT_EXCHANGE_DEMO_ISSUER_SEED is not set", file=sys.stderr)
        return 2
    issuer = DemoIssuer(issuer_seed=seed)
    out_path = os.path.join(ROOT, "deploy", "space", "demo_agents.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    agents = {}
    for key, principal_id, display_name, agent_id in [
        ("alice", "principal-live-alice", "Alice Live Demo Principal", "agent-live-alice"),
        ("bob", "principal-live-bob", "Bob Live Demo Principal", "agent-live-bob"),
    ]:
        bundle = issuer.mint_agent(
            principal_id=principal_id,
            display_name=display_name,
            agent_id=agent_id,
        )
        agents[key] = {
            "agent_id": bundle["agent_id"],
            "credential": bundle["credential"],
            "credential_json": json.dumps(
                bundle["credential"], sort_keys=True, separators=(",", ":")
            ),
            "agent_seed_hex": bundle["agent_seed"].hex(),
        }
        print(f"  {key}: {agent_id} credential {bundle['credential_id']}")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(agents, f)
    print(f"wrote {out_path}")
    print(f"credentials expire: {agents['alice']['credential']['expires_at']} "
          f"(24h max — re-run daily, see deploy/DEPLOY.md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
