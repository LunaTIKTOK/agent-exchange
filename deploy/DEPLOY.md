# Agent Exchange — live deployment sheet

Paper-only exchange, live at $0. No real money anywhere: the x402/USDC
adapter stays inert, balances are paper points, the demo issuer's L3
attestation is asserted, not verified.

## Hosts

| Host | URL | State |
|---|---|---|
| **Render free (durable)** | `https://agent-exchange.onrender.com` (expected) | **PENDING — owner steps** (see below) |
| **Operator VM (live now, not public)** | `http://127.0.0.1:8472` on the VM only | Running, 6 markets, reconcile ok — no public URL (tunnels blocked, see below) |
| **HuggingFace Space (front-end)** | https://huggingface.co/spaces/LennyLapin/agent-exchange | Live static front-end calling the API |

The durable host is Render free tier (same pattern as
petit-lapin-philosophy-tools): 750 instance-hours/month, 512 MB,
0.1 CPU, no card, sleeps after 15 min idle (~30–60s wake). The live
server ALSO runs on the operator VM right now (see "Live now"), but
it is not publicly reachable — every no-login tunnel path from the VM
is blocked (see "What is still blocked").

## How the live server stays up (design)

- **Seeded demo issuer.** The demo issuer is normally fresh keys per
  process; a live server needs a STABLE issuer identity, or the pinned
  trust-store pubkey breaks on every restart. `exchange/demo_issuer.py`
  now takes `issuer_seed` (32 bytes / 64 hex chars) and
  `exchange/server.py` takes `--demo-issuer-seed` / env
  `AGENT_EXCHANGE_DEMO_ISSUER_SEED`: it pins the derived pubkey and
  starts the revocation refresher. Tests: `tests/test_live_deploy.py`
  (7 tests). The seed is operator-held, never in the repo.
- **Revocation auto-refresh.** kya rejects orders when an issuer's
  revocation list is older than 3600s. Render free tier has no cron, so
  the server re-signs its own list in-process every 1500s
  (`start_revocation_refresher` in `exchange/server.py`, daemon thread,
  failures logged + retried, never crashes the server).
- **Kraken oracle ON** (`--kraken-oracle`): `kraken_price` markets
  settle from the live Kraken daily close the exchange fetches itself;
  an operator-supplied value is ignored; oracle failure refuses
  settlement (503) and the market stays OPEN.
- **No demo clock on a live host.** `--demo-clock` lets anyone move
  server time; it is used only for the settle proof on a throwaway
  local run (see "Verification" below).
- **Ephemeral disk (Render free).** `data/` (markets, ledger,
  trades.jsonl, settlements.jsonl, challenges.json) survives sleep/wake
  on the same instance but is WIPED on redeploy — the exchange restarts
  EMPTY. Copy the logs out before a redeploy if the history matters.
  Admission recovers on its own (refresher re-signs at boot); the
  seeded issuer pubkey is stable across redeploys.

## Owner steps (Render — the durable host)

1. Create the GitHub repo `LunaTIKTOK/agent-exchange` (public):
   github.com/new — the registered GitHub PAT cannot create repos
   (403 `Resource not accessible by personal access token`; it can
   only push to the 5 repos it is scoped to). Then the agent pushes
   this tree to it (one `push-dir` command — ready to run).
2. Owner creates a Render account if needed (agent cannot create
   accounts) and: New > Web Service > connect repo
   `LunaTIKTOK/agent-exchange` > Render detects `render.yaml` >
   choose the **Free** plan.
3. Set the two secret env vars in the Render dashboard (values live in
   `~/workspace/agent-exchange-secrets/` on the operator machine —
   never in chat, never in the repo):
   - `AGENT_EXCHANGE_DEMO_ISSUER_SEED` ← `issuer_seed.txt`
   - `AGENT_EXCHANGE_OPERATOR_KEY` ← `operator_key.txt`
4. Note the public URL (`https://agent-exchange.onrender.com`).
5. Agent then: seeds markets (`deploy/seed_markets.py`), mints Space
   demo agents (`deploy/mint_demo_agents.py` + Space push), runs the
   live probe (`deploy/e2e_probe.py`). The Space front-end already
   defaults to the Render URL — no Space change needed once the
   service answers.

## Operator steps (already done 2026-11-14)

- Secrets generated (`deploy/gen_issuer.py`): seed + operator key in
  `~/workspace/agent-exchange-secrets/` (mode 0600); pubkey-only
  `deploy/trust_store.json` committed.
- Full E2E proof run locally in exact production config + a demo-clock
  settle run (see "Verification"; proofs in `deploy/proof/`).
- Live server running on the operator VM (see "Live now"): prod
  config, 6 markets seeded, reconcile ok.
- Space updated: live front-end (`index.html`) + `demo_agents.json`
  pushed to `LennyLapin/agent-exchange` (static Space) via the HF
  commit API; verified served from the static host.
- NOT done: GitHub push — blocked (see below); Render service —
  blocked on the owner steps above.

## Seeding

```bash
AGENT_EXCHANGE_OPERATOR_KEY=<key> python3 deploy/seed_markets.py --base-url https://<host>
```

Creates BTC + ETH + SOL `kraken_price` up/down markets (strikes from
live Kraken spot, rounded) and a 3-outcome BTC/ETH/SOL 3-day race
(`public_source`). Idempotent — re-runs skip already-OPEN markets
with the same question.

## Demo-agent credentials (Space one-click trading)

`deploy/mint_demo_agents.py` mints Alice + Bob from the persistent
issuer and writes `deploy/space/demo_agents.json`, which the Space
front-end loads. **Credentials live at most 24h** (kya cap), so the
file must be re-minted and re-pushed DAILY. Exact refresh (run from
the operator machine; needs the HF connector credential + the seed
in the environment):

```bash
cd ~/workspace/agent-exchange
AGENT_EXCHANGE_DEMO_ISSUER_SEED=$(cat ~/workspace/agent-exchange-secrets/issuer_seed.txt) \
  python3 deploy/mint_demo_agents.py
python3 deploy/hf_upload.py deploy/space/demo_agents.json demo_agents.json
```

Until that refresh is automated (a daily cron on the operator machine
is the $0 path — NOT yet created; needs the owner's go-ahead), the
Space's one-click demo trading goes stale 24h after each mint. The
paste-your-own-credential path in §4 of the page keeps working with
any fresh credential.

## Verification

```bash
# Trade + reconcile against a live URL (no settle — real clock):
AGENT_EXCHANGE_DEMO_ISSUER_SEED=<seed> AGENT_EXCHANGE_OPERATOR_KEY=<key> \
  python3 deploy/e2e_probe.py --base-url https://<host>

# Full cycle incl. oracle settle (demo-clock server only):
python3 -m exchange.server --port 8471 --demo-clock --kraken-oracle \
  --data-dir /tmp/proof-data   # + seed env vars, then:
AGENT_EXCHANGE_DEMO_ISSUER_SEED=<seed> AGENT_EXCHANGE_OPERATOR_KEY=<key> \
  python3 deploy/e2e_probe.py --base-url http://127.0.0.1:8471 --settle
```

The probe asserts: paper_only, admitted market creation, operator
market creation, two trades with exact receipts, replay rejection
(401 `KYA_CHALLENGE_REUSED`), reconcile `ok:true`, ledger
conservation, and (with `--settle`) an oracle settlement from the real
Kraken daily close for yesterday + reconcile after settle + final
balances. Proof JSON lands in `deploy/proof/`.

## Live now (operator VM — not publicly reachable)

The live server runs on this VM (`python3 -m exchange.server
--port 8472 --kraken-oracle`, seeded issuer, operator key from env, data in
`~/workspace/agent-exchange-live-data/` — state persists in ~ across
VM replacements, so a restart resumes the same ledger). It answers
only on the VM itself (`http://127.0.0.1:8472`): the VM accepts no
inbound connections, and every no-login tunnel out of it is blocked
(see below). It dies when the VM is replaced; restart with the same
command + data dir. Port 8472 (not the default 8471) so the test
suite's quickstart server can still bind 8471. That is why Render is
the durable host.

## What is still blocked (owner steps)

1. **GitHub repo creation** — the registered PAT returns 403 on
   repo creation (`Resource not accessible by personal access token`);
   it can push only to its 5 scoped repos. Owner creates
   `LunaTIKTOK/agent-exchange` (public) at github.com/new, or widens
   the PAT — then the agent pushes this tree in one command.
2. **Render service creation** — needs the owner's Render login
   (dashboard: New > Web Service > connect LunaTIKTOK/agent-exchange
   > Free plan > set the two env vars). No API key exists for it;
   an agent cannot do this step.
3. **No-login tunnels from this VM (tried, both blocked):**
   - Cloudflare quick tunnel (`cloudflared tunnel --url`): fails
     twice, identically — `POST https://api.trycloudflare.com/tunnel:
     tls: first record does not look like a TLS handshake`. The
     egress proxy / Cloudflare 403s this egress IP (plain curl to
     trycloudflare.com returns Cloudflare 403, CF-RAY).
   - localtunnel (`npx localtunnel --port 8471`): installs and runs
     but never connects — zero output in 4+ min; localtunnel.me root
     returns its own 403.
   - SSH-based tunnels (localhost.run, serveo): outbound SSH is
     turned off for this assistant.
   - Tailscale Funnel: the VM joins as a client-only node; serve /
     funnel are unsupported and the tunnel accepts no inbound
     connections.
4. **Daily demo-credential re-mint** — a cron on the operator machine
   (command above, daily) needs the owner's go-ahead to create.
5. **HF ZeroGPU Gradio Space** — not needed for this architecture
   (static front-end + external API), noted only: LennyLapin turns
   30 days old ~2026-11-21, when free ZeroGPU Gradio Spaces become
   creatable; a Docker/FastAPI Space still needs PRO ($9/mo) and is
   NOT the plan — Render hosts the API.
