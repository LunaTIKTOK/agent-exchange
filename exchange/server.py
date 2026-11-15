"""HTTP service — stdlib ``http.server`` only, JSON API.

Run: ``python3 -m exchange.server [--port N] [--data-dir DIR]
[--demo-clock] [--trust-store FILE]``

- ``--demo-clock`` enables ``POST /__demo/set_time`` (sets server time).
  Without it the route does not exist (404). Demo/test only.
- ``--trust-store`` points at a JSON file
  ``{"trusted_issuers": {...}, "revocation_lists": {issuer_id: list}}``
  loaded at startup. Without it the exchange starts with an empty trust
  store and every order is rejected until the operator posts a
  revocation list and the trust store is configured — fail closed.

Threading server; the Exchange holds a re-entrant lock around mutations.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .demo_issuer import DemoIssuer
from .exchange import Exchange, ExchangeError
from .markets import parse_time

DEFAULT_PORT = 8471
DEFAULT_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


class DemoClock:
    """Mutable clock for demo/test servers. ``--demo-clock`` only."""

    def __init__(self, start: datetime | None = None):
        self._now = start or datetime.now(timezone.utc)

    def __call__(self) -> datetime:
        return self._now

    def set(self, when: datetime) -> None:
        self._now = when


def make_server(
    exchange: Exchange,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    demo_clock: DemoClock | bool = False,
) -> ThreadingHTTPServer:
    """``demo_clock`` may be True (fresh DemoClock), False (no demo
    endpoint), or a mutable clock object with ``.set(datetime)`` — in
    which case the exchange MUST already use that same object as its
    clock, so the demo endpoint moves exchange time too."""
    if isinstance(demo_clock, bool):
        demo_clock = DemoClock() if demo_clock else None

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # keep stdout clean
            sys.stderr.write(f"{self.address_string()} {fmt % args}\n")

        # -- helpers ---------------------------------------------------
        def _send(self, status: int, obj: Any) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            # Local demo service: allow the static demo.html page
            # (opened via file://) to call the API from any origin.
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CF-KYA")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            # CORS preflight: headers only, no body (204 must be empty).
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CF-KYA")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _read_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise ExchangeError(400, "INVALID_JSON")
            if not isinstance(data, dict):
                raise ExchangeError(400, "INVALID_JSON: body must be an object")
            return data

        def _handle(self, fn) -> None:
            try:
                status, obj = fn()
            except ExchangeError as exc:
                status, obj = exc.status, {"error": "exchange_error", "reason": exc.reason}
            except Exception as exc:  # never leak a stack trace as a 500 body
                status, obj = 500, {"error": "internal", "reason": str(exc)}
            self._send(status, obj)

        # -- routing ---------------------------------------------------
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            def route():
                if path == "/":
                    return 200, exchange.info(demo_clock=demo_clock is not None)
                if path == "/time":
                    return 200, {"server_time": exchange.now().isoformat()}
                if path == "/markets":
                    return 200, exchange.list_markets()
                if path.startswith("/markets/"):
                    return 200, exchange.get_market(path.split("/", 2)[2])
                if path == "/challenge":
                    return 200, exchange.issue_challenge()
                if path == "/positions":
                    agent_id = (query.get("agent_id") or [None])[0]
                    if not agent_id:
                        raise ExchangeError(400, "INVALID_REQUEST: agent_id required")
                    return 200, exchange.positions(agent_id)
                if path == "/ledger":
                    return 200, exchange.ledger_view()
                if path == "/reconcile":
                    # M5: read-only audit — re-derives every balance
                    # from the logs; 200 with the report either way,
                    # the report's "ok" flag is the verdict.
                    return 200, exchange.reconcile()
                if path == "/__demo/agents":
                    # Demo fixtures only: test credentials written by
                    # demo.py (throwaway keys, labelled in the page).
                    if demo_clock is None:
                        raise ExchangeError(404, "NOT_FOUND")
                    agents = exchange.store.load_json("demo_agents.json", None)
                    if agents is None:
                        raise ExchangeError(404, "DEMO_AGENTS_NOT_FOUND")
                    return 200, agents
                raise ExchangeError(404, "NOT_FOUND")

            self._handle(route)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            def route():
                if path == "/markets":
                    # Operator key, when present, is authoritative: the
                    # KYA header is not even parsed on that path, so a
                    # stale/garbage KYA header cannot shadow it.
                    operator_key = self.headers.get("X-Operator-Key")
                    presentation = None
                    if operator_key is None:
                        from kya import presentation_from_header

                        header = self.headers.get("X-CF-KYA")
                        if header:
                            try:
                                presentation = presentation_from_header(header)
                            except ValueError:
                                raise ExchangeError(401, "KYA_PRESENTATION_INVALID") from None
                    return 201, exchange.create_market(
                        presentation,
                        operator_key=operator_key,
                        **self._read_body(),
                    )
                if path == "/orders":
                    from kya import presentation_from_header

                    header = self.headers.get("X-CF-KYA")
                    presentation = None
                    if header:
                        try:
                            presentation = presentation_from_header(header)
                        except ValueError:
                            raise ExchangeError(401, "KYA_PRESENTATION_INVALID") from None
                    return 200, exchange.place_order(presentation, self._read_body())
                if path.startswith("/markets/") and path.endswith("/settle"):
                    market_id = path.split("/")[2]
                    body = self._read_body()
                    return 200, exchange.settle_market(
                        market_id,
                        observed_value=body.get("observed_value"),
                        outcome=body.get("outcome"),
                        evidence=body.get("evidence"),
                    )
                if path == "/revocation-lists":
                    ok, reason = exchange.refresh_revocation_list(self._read_body())
                    if not ok:
                        raise ExchangeError(400, reason)
                    return 200, {"ok": True, "reason": reason}
                if path == "/__demo/set_time":
                    if demo_clock is None:
                        raise ExchangeError(404, "NOT_FOUND")
                    body = self._read_body()
                    try:
                        demo_clock.set(parse_time(body["time"]))
                    except (KeyError, ValueError):
                        raise ExchangeError(400, "INVALID_REQUEST: time required (ISO-8601)") from None
                    return 200, {"server_time": exchange.now().isoformat()}
                raise ExchangeError(404, "NOT_FOUND")

            self._handle(route)

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def build_exchange(data_dir: str, trust_store_path: str | None, demo_clock: DemoClock | None, kraken_oracle: bool = False, operator_key: str | None = None, extra_trusted_issuers: dict[str, str] | None = None) -> Exchange:
    trusted_issuers: dict[str, str] = {}
    revocation_lists: dict[str, dict[str, Any]] = {}
    if trust_store_path:
        with open(trust_store_path, "r", encoding="utf-8") as f:
            store = json.load(f)
        trusted_issuers = store.get("trusted_issuers", {})
        revocation_lists = store.get("revocation_lists", {})
    if extra_trusted_issuers:
        # A live deployment pins its (seeded) demo-issuer pubkey here;
        # extra entries win over the file for the same issuer id.
        trusted_issuers.update(extra_trusted_issuers)
    settlement_oracle = None
    if kraken_oracle:
        from .oracle import KrakenPriceOracle

        settlement_oracle = KrakenPriceOracle()
    exchange = Exchange(
        data_dir=data_dir,
        now_fn=(demo_clock or (lambda: datetime.now(timezone.utc))),
        trusted_issuers=trusted_issuers,
        settlement_oracle=settlement_oracle,
        operator_key=operator_key,
    )
    for issuer_id, rev_list in revocation_lists.items():
        ok, reason = exchange.refresh_revocation_list(rev_list)
        if not ok:
            print(f"warning: revocation list for {issuer_id} not accepted: {reason}", file=sys.stderr)
    return exchange


def refresh_revocation_once(exchange: Exchange, issuer: DemoIssuer) -> tuple[bool, str]:
    """Post one freshly signed revocation list from ``issuer``.

    The exchange's verifier accepts it only if it verifies against
    the pinned key for the issuer — a wrong-issuer list is refused
    and the previous list stands."""
    return exchange.refresh_revocation_list(issuer.revocation_list())


def start_revocation_refresher(
    exchange: Exchange,
    issuer: DemoIssuer,
    *,
    interval_seconds: float = 1500,
    stop_event: threading.Event | None = None,
) -> tuple[threading.Thread, threading.Event]:
    """Background thread re-signing the revocation list on schedule.

    A live server's list goes stale after 3600s (kya
    DEFAULT_REVOCATION_MAX_AGE_SECONDS) and admission then fails
    closed — with no cron on a free-tier host, the server must refresh
    itself. Runs every ``interval_seconds`` (default 1500s, safely
    inside the 3600s window), starting with one immediate refresh.
    Failures are logged to stderr and retried next cycle; the thread
    never raises, so a bad list can never take the server down. The
    thread is a daemon: it dies with the process. Returns
    (thread, stop_event); set the event and join to stop cleanly.
    """
    stop = stop_event or threading.Event()

    def _loop() -> None:
        while not stop.is_set():
            try:
                ok, reason = refresh_revocation_once(exchange, issuer)
                if not ok:
                    print(f"warning: revocation refresh refused: {reason}", file=sys.stderr)
            except Exception as exc:  # noqa: BLE001 - refresher must never crash the server
                print(f"warning: revocation refresh failed: {exc}", file=sys.stderr)
            stop.wait(interval_seconds)

    thread = threading.Thread(target=_loop, name="revocation-refresher", daemon=True)
    thread.start()
    return thread, stop


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Agent exchange — paper-only, stdlib-only.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
    parser.add_argument("--trust-store", default=None,
                        help="JSON file with trusted_issuers + revocation_lists")
    parser.add_argument("--demo-clock", action="store_true",
                        help="enable POST /__demo/set_time (demo/test only)")
    parser.add_argument("--kraken-oracle", action="store_true",
                        help="settle kraken_price markets from a live Kraken daily-close fetch (M1); without it, settlement uses an operator-supplied observed_value")
    parser.add_argument("--operator-key", default=None,
                        help="human-held secret for market creation via the X-Operator-Key header (M2); "
                        "prefer the AGENT_EXCHANGE_OPERATOR_KEY env var — a flag value shows in the process list. "
                        "Without a key the operator path is closed and creation needs a CF-KYA presentation.")
    parser.add_argument("--demo-issuer-seed", default=None,
                        help="hex seed (64 chars) of the persistent demo issuer (M7-live). "
                        "Pins the issuer's pubkey in the trust store and starts the "
                        "revocation-list refresher, so admission keeps working past "
                        "the 3600s list staleness window. Prefer the "
                        "AGENT_EXCHANGE_DEMO_ISSUER_SEED env var — a flag value shows "
                        "in the process list. Demo issuer only: its attestation is "
                        "asserted, not verified. The seed is operator-held; never "
                        "commit it.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    demo_clock = DemoClock() if args.demo_clock else None
    operator_key = args.operator_key or os.environ.get("AGENT_EXCHANGE_OPERATOR_KEY")
    demo_issuer_seed = args.demo_issuer_seed or os.environ.get("AGENT_EXCHANGE_DEMO_ISSUER_SEED")
    demo_issuer = None
    extra_trusted_issuers = None
    if demo_issuer_seed:
        # Persistent demo-issuer identity for a live deployment: the
        # seed reproduces the same pubkey on every restart, so the
        # pinned trust-store entry survives a redeploy.
        demo_issuer = DemoIssuer(issuer_seed=demo_issuer_seed)
        extra_trusted_issuers = demo_issuer.trust_store
    exchange = build_exchange(args.data_dir, args.trust_store, demo_clock, kraken_oracle=args.kraken_oracle, operator_key=operator_key, extra_trusted_issuers=extra_trusted_issuers)
    if demo_issuer is not None:
        # Revocation lists go stale after 3600s; without a fresh one
        # admission fails closed. Refresh now, then on a schedule in
        # the background (no cron on a free-tier host).
        ok, reason = refresh_revocation_once(exchange, demo_issuer)
        if not ok:
            print(f"warning: initial revocation refresh refused: {reason}", file=sys.stderr)
        start_revocation_refresher(exchange, demo_issuer)
        print(f"demo issuer {demo_issuer.issuer_id} pinned (seeded); revocation refresher running", flush=True)
    server = make_server(exchange, host=args.host, port=args.port, demo_clock=demo_clock)
    print(
        f"agent-exchange v{__version__} listening on http://{args.host}:{args.port} "
        f"(paper-only, demo_clock={args.demo_clock})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
