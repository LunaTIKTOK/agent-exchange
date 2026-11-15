#!/usr/bin/env python3
"""Generate the persistent live-deployment secrets (run ONCE).

Creates:
  - the demo-issuer seed (32 random bytes, hex) — the persistent
    identity of the live exchange's demo issuer. The server derives
    the issuer pubkey from it on every boot, so the pinned trust-store
    entry survives redeploys; the same seed mints the Space demo-agent
    credentials (deploy/mint_demo_agents.py).
  - the operator key (32 random bytes, hex) — the human-held secret
    for market creation via X-Operator-Key (deploy/seed_markets.py).

Secret material goes ONLY to the secrets dir (default
~/workspace/agent-exchange-secrets/, mode 0600, OUTSIDE the repo —
never pushed to GitHub, never printed). The repo gets only the public
half: deploy/trust_store.json with the issuer pubkey. The operator
copies the two secrets into the Render dashboard env vars
(AGENT_EXCHANGE_DEMO_ISSUER_SEED, AGENT_EXCHANGE_OPERATOR_KEY).

Refuses to overwrite existing secrets: re-keying would invalidate the
pinned pubkey and every minted credential. Pass --force only if you
mean to rotate (and then you must update the dashboard + trust store
+ re-mint demo agents).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import stat
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from exchange.demo_issuer import DemoIssuer  # noqa: E402

DEFAULT_SECRETS_DIR = os.path.expanduser("~/workspace/agent-exchange-secrets")


def _write_secret(path: str, value: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(value + "\n")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets-dir", default=DEFAULT_SECRETS_DIR)
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing secrets (rotation — see docstring)")
    args = parser.parse_args(argv)

    os.makedirs(args.secrets_dir, exist_ok=True)
    seed_path = os.path.join(args.secrets_dir, "issuer_seed.txt")
    opkey_path = os.path.join(args.secrets_dir, "operator_key.txt")
    if not args.force and (os.path.exists(seed_path) or os.path.exists(opkey_path)):
        print("secrets already exist in", args.secrets_dir)
        print("refusing to overwrite (re-keying invalidates the pinned pubkey).")
        print("Pass --force only for a deliberate rotation.")
        return 1

    issuer_seed_hex = secrets.token_hex(32)
    operator_key = secrets.token_hex(32)
    issuer = DemoIssuer(issuer_seed=issuer_seed_hex)

    _write_secret(seed_path, issuer_seed_hex)
    _write_secret(opkey_path, operator_key)

    trust_store_path = os.path.join(ROOT, "deploy", "trust_store.json")
    with open(trust_store_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "trusted_issuers": issuer.trust_store,
                "revocation_lists": {},
            },
            f,
            indent=2,
        )
    print(f"issuer id: {issuer.issuer_id}")
    print(f"issuer pubkey: {issuer.issuer_public_key_hex}")
    print(f"trust store: {trust_store_path} (pubkey only — safe to commit)")
    print(f"secrets dir: {args.secrets_dir} (mode 0600, outside the repo)")
    print("NEXT: set these two env vars in the Render dashboard (values are")
    print("in the secrets dir — never paste them in chat or a file in the repo):")
    print("  AGENT_EXCHANGE_DEMO_ISSUER_SEED  <- issuer_seed.txt")
    print("  AGENT_EXCHANGE_OPERATOR_KEY      <- operator_key.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
