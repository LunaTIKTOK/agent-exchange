"""Live-deployment support: persistent demo-issuer seed + revocation auto-refresh.

A live server's revocation list goes stale after 3600s (kya
DEFAULT_REVOCATION_MAX_AGE_SECONDS) and admission then fails closed,
so a deployment that must stay up needs two things:

1. A STABLE demo-issuer identity across restarts (seeded keypair), so
   the pinned trust-store pubkey survives a redeploy.
2. A revocation-list refresher that re-signs the list on a schedule
   (in-process thread; Render free tier has no cron).

Both are demo-issuer machinery only: the attestation stays asserted,
not verified, and the seed is operator-held (env var, never in the
repo). Tests use a fake clock so staleness is deterministic.
"""

from __future__ import annotations

import sys
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import kya as kya_module  # noqa: E402
from exchange.admission import payload_hash  # noqa: E402
from exchange.demo_issuer import DemoIssuer  # noqa: E402
from exchange.exchange import Exchange, ExchangeError  # noqa: E402
from exchange.server import (  # noqa: E402
    DemoClock,
    build_exchange,
    build_parser,
    refresh_revocation_once,
    start_revocation_refresher,
)
from tests.conftest import FakeClock, T0, create_market_admitted, iso, make_market_payload  # noqa: E402

SEED = bytes(range(32))
SEED_HEX = SEED.hex()
OTHER_SEED = bytes([255 - b for b in range(32)])


def test_seeded_issuer_is_deterministic():
    a = DemoIssuer(issuer_seed=SEED)
    b = DemoIssuer(issuer_seed=SEED)
    assert a.issuer_public_key_hex == b.issuer_public_key_hex
    c = DemoIssuer(issuer_seed=OTHER_SEED)
    assert c.issuer_public_key_hex != a.issuer_public_key_hex


def test_seeded_issuer_accepts_hex_string():
    a = DemoIssuer(issuer_seed=SEED)
    b = DemoIssuer(issuer_seed=SEED_HEX)
    assert a.issuer_public_key_hex == b.issuer_public_key_hex


def test_seeded_issuer_rejects_bad_seed():
    with pytest.raises(ValueError):
        DemoIssuer(issuer_seed=b"too short")
    with pytest.raises(ValueError):
        DemoIssuer(issuer_seed="not hex!!")


def _signed_order(exchange, bundle, market_id, clock, side="YES", shares=10):
    payload = {
        "agent_id": bundle["agent_id"],
        "market_id": market_id,
        "side": side,
        "shares": shares,
        "action": "buy",
    }
    challenge = exchange.issue_challenge()["challenge"]
    pres = kya_module.create_presentation(
        bundle["credential"],
        agent_seed=bundle["agent_seed"],
        challenge=challenge,
        payload_hash=payload_hash(payload),
        timestamp=iso(clock()),
    )
    return exchange.place_order(pres, payload)


def test_refresh_revocation_once_keeps_admission_alive(tmp_path):
    """Orders pass at T0, fail STALE after the clock advances 2h past
    the 3600s revocation max-age, and pass again after one refresh."""
    clock = FakeClock()
    issuer = DemoIssuer(now_fn=clock, issuer_seed=SEED)
    ex = Exchange(
        data_dir=str(tmp_path / "data"),
        now_fn=clock,
        trusted_issuers=issuer.trust_store,
    )
    ok, reason = ex.verifier.refresh_revocation_list(issuer.revocation_list())
    assert ok, reason
    agent = issuer.mint_agent(
        principal_id="principal-live-test",
        display_name="Live Test Principal",
        agent_id="agent-live-1",
    )
    market = create_market_admitted(ex, agent, make_market_payload(), clock)
    mid = market["market_id"]
    _signed_order(ex, agent, mid, clock)  # passes at T0

    clock.advance(hours=2)
    with pytest.raises(ExchangeError) as excinfo:
        _signed_order(ex, agent, mid, clock)
    assert excinfo.value.reason == "KYA_REVOCATION_LIST_STALE"

    ok, reason = refresh_revocation_once(ex, issuer)
    assert ok, reason
    receipt = _signed_order(ex, agent, mid, clock)
    assert receipt["agent_id"] == "agent-live-1"


def test_revocation_refresher_thread_refreshes_and_stops(tmp_path):
    """The background thread re-signs on schedule and stops cleanly."""
    issuer = DemoIssuer(issuer_seed=SEED)
    ex = Exchange(
        data_dir=str(tmp_path / "data"),
        trusted_issuers=issuer.trust_store,
    )
    calls = []
    orig = ex.verifier.refresh_revocation_list

    def counting(lst):
        calls.append(lst)
        return orig(lst)

    ex.verifier.refresh_revocation_list = counting
    thread, stop = start_revocation_refresher(ex, issuer, interval_seconds=0.05)
    assert thread.daemon
    time.sleep(0.3)
    stop.set()
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert len(calls) >= 2  # initial refresh + at least one scheduled


def test_build_exchange_pins_extra_trusted_issuer(tmp_path):
    clock = FakeClock()
    issuer = DemoIssuer(now_fn=clock, issuer_seed=SEED)
    # build_exchange takes the clock via demo_clock; without it the
    # Exchange would read real time and the fake-clock-dated list
    # would look stale.
    ex = build_exchange(
        str(tmp_path / "data"), None, DemoClock(T0), extra_trusted_issuers=issuer.trust_store
    )
    assert ex.verifier.trusted_issuers.get(issuer.issuer_id) == issuer.issuer_public_key_hex
    ok, reason = ex.verifier.refresh_revocation_list(issuer.revocation_list())
    assert ok, reason
    agent = issuer.mint_agent(
        principal_id="principal-live-test",
        display_name="Live Test Principal",
        agent_id="agent-live-1",
    )
    market = create_market_admitted(ex, agent, make_market_payload(), clock)
    receipt = _signed_order(ex, agent, market["market_id"], clock)
    assert receipt["agent_id"] == "agent-live-1"


def test_server_parser_accepts_demo_issuer_seed_flag():
    args = build_parser().parse_args(["--demo-issuer-seed", SEED_HEX])
    assert args.demo_issuer_seed == SEED_HEX
    args = build_parser().parse_args([])
    assert args.demo_issuer_seed is None
