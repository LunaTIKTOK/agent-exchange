"""M4 — docs a stranger can use.

Tests that the docs are real, accurate, and executable:

- the three doc files exist and cover the required ground;
- every endpoint in docs/API.md exists on the live server (no stale
  route, no stale method);
- every CLI flag named in the docs exists in ``exchange.server --help``;
- every relative link in the docs resolves inside the repo;
- the quickstart actually runs discovery -> first paper trade in
  under ten minutes, measured wall-clock, and its python code blocks
  at least parse.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

# -- doc inventory ------------------------------------------------------

REQUIRED_DOCS = {
    "QUICKSTART.md": [
        "# Quickstart",
        "## 0.",
        "## 1.",
        "## 2.",
        "## 3.",
        "## 4.",
        "first paper trade",
        "10 minutes",
    ],
    "API.md": [
        "# API reference",
        "GET /",
        "GET /time",
        "GET /markets",
        "POST /markets",
        "GET /markets/<id>",
        "GET /challenge",
        "POST /orders",
        "GET /positions",
        "GET /ledger",
        "POST /markets/<id>/settle",
        "POST /revocation-lists",
        "POST /__demo/set_time",
        "GET /__demo/agents",
        "Error shape",
    ],
    "ADMISSION.md": [
        "# How admission works",
        "L3",
        "challenge",
        "revocation",
        "replay",
        "operator key",
        "payload",
    ],
}


@pytest.mark.parametrize("name,required", list(REQUIRED_DOCS.items()))
def test_doc_exists_and_covers_ground(name, required):
    path = DOCS / name
    assert path.is_file(), f"docs/{name} missing — M4 deliverable"
    text = path.read_text(encoding="utf-8")
    assert len(text) > 800, f"docs/{name} is suspiciously short ({len(text)} chars)"
    for needle in required:
        assert needle in text, f"docs/{name} does not mention {needle!r}"


# -- helpers: parse docs -------------------------------------------------

ENDPOINT_RE = re.compile(r"\|\s*`(GET|POST)\s+([^`]+)`\s*\|")


def documented_endpoints() -> list[tuple[str, str]]:
    """(method, path-template) rows from the API reference table."""
    text = (DOCS / "API.md").read_text(encoding="utf-8")
    rows = ENDPOINT_RE.findall(text)
    assert rows, "docs/API.md has no endpoint table rows"
    return [(method, path.strip()) for method, path in rows]


def documented_flags() -> set[str]:
    flags = set()
    for path in DOCS.glob("*.md"):
        flags |= set(re.findall(r"--[a-z][a-z0-9-]+", path.read_text(encoding="utf-8")))
    return flags


def doc_links() -> list[tuple[Path, str]]:
    out = []
    for path in DOCS.glob("*.md"):
        text = path.read_text(encoding="utf-8")
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            out.append((path, target.split("#")[0]))
    return out


# -- live server fixture (same shape as demo.py) -------------------------

@pytest.fixture(scope="module")
def live_server():
    """Real server on an ephemeral port, demo clock, demo issuer trust
    store — the same wiring quickstart.py and demo.py use."""
    sys.path.insert(0, str(ROOT))
    from exchange.demo_issuer import DemoIssuer  # noqa: E402
    from exchange.server import DemoClock, make_server  # noqa: E402
    from exchange.exchange import Exchange  # noqa: E402

    from datetime import datetime, timezone  # noqa: E402
    import threading  # noqa: E402

    clock = DemoClock(datetime.now(timezone.utc))
    issuer = DemoIssuer(now_fn=clock)
    tmp = tempfile.mkdtemp(prefix="agent-exchange-docs-")
    exchange = Exchange(
        data_dir=str(Path(tmp) / "data"),
        now_fn=clock,
        trusted_issuers=issuer.trust_store,
    )
    ok, reason = exchange.verifier.refresh_revocation_list(issuer.revocation_list())
    assert ok, reason
    server = make_server(exchange, host="127.0.0.1", port=0, demo_clock=clock)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()


def _raw(base: str, method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(
        base + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"reason": raw.decode("utf-8", "replace")}


# -- accuracy tests ------------------------------------------------------

@pytest.mark.parametrize("method,path", documented_endpoints())
def test_api_reference_route_exists(live_server, method, path):
    """Every documented endpoint must exist on the live server: a
    missing route answers 404/NOT_FOUND; a real route answers anything
    else (200 for reads, 400/401/403/409 for a deliberately empty call).
    Path params are filled with a nonexistent id, so a 404 there must
    carry MARKET_NOT_FOUND, not NOT_FOUND."""
    probe = path.replace("<id>", "no-such-market")
    if method == "GET" and "?" not in probe and probe == "/positions":
        probe = "/positions?agent_id=agent-doc-test"
    status, payload = _raw(live_server, method, probe, {} if method == "POST" else None)
    # Reads that return collections (GET /markets -> []) are a success:
    # the route exists. Only a dict error body can carry NOT_FOUND.
    reason = payload.get("reason") if isinstance(payload, dict) else None
    assert reason != "NOT_FOUND", (
        f"{method} {path} is documented but the server has no such route "
        f"(HTTP {status}: {payload})"
    )
    if method == "GET":
        # A probe with a nonexistent id legitimately answers 404
        # MARKET_NOT_FOUND; a missing route would answer NOT_FOUND
        # (checked above). Anything in this set means the route exists.
        assert status in (200, 400, 404), f"GET {path} -> unexpected {status}: {payload}"


def test_documented_flags_exist_in_server_help():
    result = subprocess.run(
        [sys.executable, "-m", "exchange.server", "--help"],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    for flag in sorted(documented_flags()):
        assert flag in result.stdout, f"docs name {flag} but server --help does not"


def test_doc_links_resolve():
    missing = [
        (doc.name, target)
        for doc, target in doc_links()
        if not (DOCS / target).is_file() and not (ROOT / target).is_file()
    ]
    assert not missing, f"docs link to missing files: {missing}"


def test_quickstart_python_blocks_parse():
    text = (DOCS / "QUICKSTART.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, re.DOTALL)
    assert blocks, "QUICKSTART.md has no python code blocks"
    for block in blocks:
        compile(block, "<quickstart>", "exec")


# -- the timed bar -------------------------------------------------------

def test_quickstart_runs_under_ten_minutes():
    """Run the documented quickstart end to end and measure it:
    discovery -> first paper trade must complete in < 600 s and print
    a trade receipt. The script is what QUICKSTART.md tells a stranger
    to run, so this is the doc's claim tested, not a paraphrase."""
    start = time.monotonic()
    result = subprocess.run(
        [sys.executable, "quickstart.py"],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    elapsed = time.monotonic() - start
    assert result.returncode == 0, (
        f"quickstart.py failed after {elapsed:.1f}s:\n{result.stdout}\n{result.stderr}"
    )
    assert "TRADE OK" in result.stdout, result.stdout
    assert "first paper trade" in result.stdout.lower(), result.stdout
    assert elapsed < 600, f"quickstart took {elapsed:.1f}s — over the 10-minute bar"
    # The doc must state the measured time, not just the bar.
    text = (DOCS / "QUICKSTART.md").read_text(encoding="utf-8")
    m = re.search(r"measured[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*s", text, re.IGNORECASE)
    assert m, "QUICKSTART.md must state a measured run time in seconds"
    assert float(m.group(1)) < 600, "QUICKSTART.md states a measured time over the bar"
