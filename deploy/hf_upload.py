#!/usr/bin/env python3
"""Commit files to the LennyLapin/agent-exchange HuggingFace Space.

Uses the Hub commit API (POST /api/spaces/{id}/commit/{revision},
NDJSON payload — the same protocol huggingface_hub uses) with the
stored custom.huggingface credential via the dynamic-credentials
surrogate (the token never appears in files, args, env or logs), the
same pattern as custom.huggingface/bin/hf_api.py. Each run is one
commit on main; the static Space rebuilds from it.

Usage:
    python3 deploy/hf_upload.py --message "msg" <local> <remote-path> [<local> <remote-path> ...]
    # e.g. python3 deploy/hf_upload.py --message "live front-end" \
    #        deploy/space/index.html index.html deploy/space/demo_agents.json demo_agents.json
"""
import base64
import json
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request  # noqa: E402

HOST = "huggingface.co"
SPACE = "LennyLapin/agent-exchange"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused, verify the endpoint")


def commit(files: list[tuple[str, str]], message: str) -> dict:
    lines = [{"key": "header", "value": {"summary": message, "description": ""}}]
    for local_path, remote_path in files:
        with open(local_path, "rb") as f:
            content = base64.b64encode(f.read()).decode()
        lines.append({"key": "file", "value": {
            "content": content, "path": remote_path, "encoding": "base64"}})
    data = b"".join(json.dumps(item).encode() + b"\n" for item in lines)
    url = f"https://{HOST}/api/spaces/{SPACE}/commit/main"
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/x-ndjson")
    add_surrogate_to_request(req, "custom.huggingface", allowed_hosts=[HOST])
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=120) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {"status": resp.status}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            detail = json.loads(raw)
        except ValueError:
            detail = {"raw": raw.decode("utf-8", "replace")}
        return {"error": f"HTTP {exc.code}", "detail": detail}


def main(argv) -> int:
    if "--message" not in argv or len(argv) < 5 or (len(argv) - 3) % 2 != 0:
        print(__doc__)
        return 2
    message = argv[argv.index("--message") + 1]
    rest = [a for a in argv[1:] if a != "--message" and a != message]
    files = [(rest[i], rest[i + 1]) for i in range(0, len(rest), 2)]
    result = commit(files, message)
    print(json.dumps(result, indent=2))
    return 0 if "error" not in result else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
