# HuggingFace Research — Agents-Only Market Exchange

**Date:** 2026-11-05
**Researcher:** subagent (research only — no HF resources created, nothing pushed, no sign-ups)
**Owner account:** LennyLapin (Kenneth James Shank, Petit Lapin Trading Ltd.)
**Question:** What does "go on HuggingFace and connect to a coding agent" concretely mean, and what can HuggingFace actually offer for building/hosting an agents-only prediction-market exchange?

---

## TL;DR verdict

**"Connect to a coding agent on HuggingFace" is a misunderstanding — there is no coding agent on HuggingFace to connect to.** HuggingFace does not sell or host a coding agent as a product. What actually exists is the reverse direction:

- **Your coding agent connects to HuggingFace** (Claude Code, Codex, Cursor, etc. plug into the Hub via HF's hosted MCP server and Skills), and
- **You can run third-party coding CLIs inside a HuggingFace Space** via HF's open-source **Agent Manager** (Oct 2026), using your own provider logins/API keys.

What HF *can* genuinely offer the exchange project is different and real:

1. **Hosting for the exchange itself** — a public Space can host the exchange's web app/API, but on a free account the only no-cost compute route is a **Gradio Space on ZeroGPU** (max 2, 5 min GPU/day, Gradio-only, no FastAPI Docker Space). A Docker Space running FastAPI needs **PRO ($9/mo)**.
2. **An MCP interface for agents** — HF hosts an official MCP server (`https://huggingface.co/mcp`), and any Gradio Space can expose its functions as MCP tools (`mcp_server=True`). This is the most natural way to make the exchange agent-callable.
3. **Model inference** — coding models (Qwen Coder, DeepSeek Coder) can be served via Inference Endpoints (dedicated, hourly billing) or Inference Providers (serverless, per-token). But an endpoint is raw text generation, not an agent — the agent loop must be built separately (e.g. `smolagents`).

**Account blocker:** LennyLapin was created **2026-10-22** and is **not PRO**. The free ZeroGPU allowance requires an account older than 30 days, so the account does not qualify until ~2026-11-21 at the earliest. Until then, or without PRO, the only free hosting is a **Static Space** (no server-side code at all).

---

## 1. HuggingFace Spaces — can it host the exchange?

### What exists
- Spaces host live web apps at `https://<namespace>-<space>.hf.space`. Code lives in a git repo on the Hub; each push rebuilds and restarts the app.
- Three SDKs: **Gradio**, **Docker** (arbitrary Dockerfile — this is the route for a FastAPI exchange backend), **static HTML**.
- A Gradio app exposes a REST API (`/gradio_api/call/...`); a Docker Space can expose any HTTP routes, including FastAPI.
- Public Spaces are fully open: source visible, app accessible, clonable by anyone. Protected (source private, app public) and Private visibility are paid features.
- Secrets/variables can be set per Space (never hard-code keys); outbound network from a Space is limited to ports **80, 443, 8080**.

Sources:
- https://huggingface.co/docs/hub/spaces-overview
- https://huggingface.co/docs/hub/spaces-agents

### Free-tier limits (as of the official docs, read 2026-11-05)
- **Static Spaces: free for everyone, unlimited.**
- **Gradio and Docker Spaces run on compute and require a paid plan to create: PRO for personal accounts, Team/Enterprise for orgs.** Official docs, verbatim: "Gradio and Docker Spaces run on compute and require a paid plan to create: PRO for personal accounts, Team or Enterprise for organizations. Free personal accounts in good standing can still host up to 2 Gradio Spaces running on ZeroGPU."
- "Good standing" = verified email + **account older than 30 days**. Free ZeroGPU quota: **5 min/day** (2 min unauthenticated); PRO: 40 min/day, up to 10 ZeroGPU Spaces.
- Default CPU Basic hardware: 2 vCPU, 16 GB RAM, 50 GB **non-persistent** disk, no hourly cost — but creating a Gradio/Docker Space on it without a paid plan **fails with HTTP 402** (per `huggingface_hub` manage-spaces docs).
- Free hardware **sleeps after ~48 h idle** (a visit restarts it); no uptime guarantee. No persistence across restarts.
- ZeroGPU is **Gradio-only** — it cannot run a Docker/FastAPI Space.

Sources:
- https://huggingface.co/docs/hub/spaces-overview
- https://huggingface.co/docs/huggingface_hub/guides/manage-spaces
- https://huggingface.co/pricing

### Cost
- **PRO: $9/month** (personal). Includes $2/month general compute credits, 10 ZeroGPU Spaces, 40 min/day ZeroGPU, Spaces Dev Mode (SSH/VS Code).
- Team: $20/user/mo. Enterprise: from $50/user/mo.
- Paid hardware on top if needed: CPU Upgrade $0.03/hr, T4 $0.40/hr, L4 $0.80/hr, A10G $1.00/hr, A100 $2.50/hr, up to 8x L40S $23.50/hr.

Source: https://huggingface.co/pricing

### Verdict for the exchange
- A **FastAPI exchange backend as a Docker Space is NOT free** — it needs PRO ($9/mo). This is the honest minimum cost for a real always-on-ish backend on HF.
- A **Gradio Space on ZeroGPU is free but wrong-shaped**: Gradio-only, 5 min GPU/day, sleeps, no persistence. It could serve as a demo/front-end or an MCP tool surface, not as the exchange's matching engine or ledger.
- A **Static Space is free and could host the public front-end** (HTML/JS calling an API hosted elsewhere), but holds no server logic.
- HF Spaces are **demo hosting, not production hosting** — no uptime SLA on free hardware, non-persistent disk, sleep behaviour. A real exchange ledger needs persistent storage elsewhere (HF storage buckets exist, $8–12/TB/mo, not evaluated here) or off-HF hosting.

---

## 2. HuggingFace MCP servers — can an agent connect?

### What exists — yes, this part is real
- **Official hosted HF MCP server: `https://huggingface.co/mcp`** (also `https://hf.co/mcp`). Streamable HTTP, OAuth or API-key auth. It exposes Hub search (models, datasets, Spaces, papers, docs), running Jobs/sandboxes, and calling MCP-compatible Gradio Spaces as tools.
- **Any public Gradio Space can become an MCP server**: add `mcp_server=True` to `demo.launch()` (requires `gradio[mcp]`), and the Space gets an MCP badge; any MCP client can add it as a tool with one click from HF MCP settings (`huggingface.co/settings/mcp`). Needs only a **Read** token to call.
- **Any Gradio Space is also callable by coding agents directly** via a plain-text `agents.md` endpoint: `https://huggingface.co/spaces/<namespace>/<repo>/agents.md` — returns the API schema URL, call template, poll template, and auth hint. No client library needed; agents `curl` it and POST to `/gradio_api/call/<endpoint>`.
- MCP clients supported include Claude Code, Codex, Cursor, VS Code, Gemini CLI, Zed, Claude Desktop, ChatGPT (via plugins).

Sources:
- https://huggingface.co/docs/hub/agents-overview
- https://huggingface.co/docs/hub/spaces-mcp-servers
- https://huggingface.co/docs/hub/spaces-agents
- https://www.arcade.dev/blog/building-agents-with-hugging-faces-mcp-server-and-fast-agent/

### Cost / auth
- The HF MCP server itself: **no separate charge reported**; anonymous search works, a free HF token unlocks user-specific actions and higher limits. MCP tool calls against ZeroGPU Spaces consume the **caller's** ZeroGPU quota.
- To *use* MCP tools you need a HF token with **READ** permission.

### Verdict for the exchange
- This is the **strongest HF fit for the project**: the exchange can expose its market functions (list markets, place order, get positions, resolve) as a **Gradio Space with `mcp_server=True`**, and any agent with an MCP client can call it as tools. No custom MCP server hosting needed.
- Caveat: the MCP surface rides on a Gradio Space, so it inherits the Spaces hosting limits above (PRO to create a non-ZeroGPU Gradio Space; ZeroGPU quota for calls).

---

## 3. "Coding agent" on HuggingFace — is there one to connect to?

### What actually exists (none of these is "a coding agent you connect to on HF")

**a) HF's Agents docs — "Coding Agents" means third-party tools connecting TO the Hub.**
The official page `https://huggingface.co/docs/hub/agents-overview` has a "Coding Agents" section listing Claude Code, OpenAI Codex, OpenCode, Cursor, VS Code, Gemini CLI, Zed — each integrated via **HF's MCP Server + Skills**. The direction is: *your* coding agent gains access to the Hub. HF provides the protocol (MCP), the Skills (`huggingface/skills` repo, e.g. an `hf-cli` skill), and a public registry of agent harnesses. HF does not operate a coding agent itself.

**b) `smolagents` / Transformers Agents — libraries, not a hosted service.**
HF's open-source `smolagents` library (and the older `transformers` Agents API: `CodeAgent`, `ReactCodeAgent`) lets you *build* an agent in Python that calls tools/models. You run it yourself; there is no hosted "smolagent to connect to."

**c) Agent Manager — the closest thing, and it is a manager, not an agent.**
`huggingface/agent-manager` (open source, Apache 2.0, published ~Oct 21, 2026) is a **private cloud workspace for running third-party coding CLI agents** (Claude Code, Codex, Gemini CLI, opencode, Hermes, OpenClaw, fx) from the browser. It is deployed as a **Docker Space** on HF; users duplicate the public template as a **private** Space, mount a private storage bucket at `/data`, and sign in to each coding agent with their own provider login or API key. Sessions keep running in the Space backend after the browser tab closes. **It has no login of its own** — anyone who can reach the app can use its shell and signed-in agents, so docs insist it stays private.
- Costs: Agent Manager core is free/open-source; **agent subscriptions or API usage, Space hardware, and storage are billed separately by their providers**. A Docker Space requires a paid plan (PRO) to create.
- This is "run coding agents on HF infra," not "connect to HF's coding agent."

Sources:
- https://www.everydev.ai/tools/agent-manager-from-huggingface
- https://pivotnews.ai/build/hugging-face-repo-details-agent-manager-for-browser-run

**d) Spaces as Agent Tools (`agents.md`)** — see §2. This is HF making *its hosted apps* callable by coding agents, not HF providing a coding agent.

**e) HuggingChat / Inference Chat** — HF's own chat UI over hosted models. A chat interface, not a coding agent, and not something another agent "connects to" as a collaborator.

### Verdict
**"Go on HuggingFace and connect to a coding agent" is not a real thing as phrased.** There is no HF-hosted coding agent with an address you connect to. The three honest readings are:
1. **Connect your coding agent to HuggingFace** — via the HF MCP server (`https://huggingface.co/mcp`) and Skills. Real, free, documented.
2. **Run coding agents on HF infra** — duplicate Agent Manager into a private Docker Space (needs PRO + your own Claude/Codex/etc. credentials). Real, but it hosts *other vendors'* agents, and the security model (no login of its own) is weak for anything shared.
3. **Build your own coding agent on HF models** — serve a coding model via Inference Endpoints/Providers (§4) and wrap it in an agent loop (`smolagents`) yourself. Real, but you are building the agent, not connecting to one.

---

## 4. Inference Endpoints / Inference Providers — serving a coding model

### Inference Endpoints (dedicated)
- Deploy **any Hub model** (including Qwen Coder, DeepSeek Coder) on dedicated, autoscaling infra (AWS/Azure/GCP), no cold starts, billed **per hour, metered by the minute**.
- Verified examples from the Endpoints catalogue (endpoints.huggingface.co):
  - `Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF` — from **$0.067/hr** (CPU, 2x Intel Sapphire Rapids).
  - `bartowski/Qwen2.5-Coder-32B-Instruct-GGUF` — 1x Nvidia L4 (24 GB).
  - `k2rks/Qwen2.5-Coder-14B-Instruct-mlx-4bit` — **$1/hr** (1x Nvidia A10G).
- Price ladder (official pricing page): CPU from **$0.033/hr**, T4 $0.50/hr, L4 $0.80/hr, A10G $1.00/hr, A100 $2.50/hr, H100 $4.50/hr, H200 $5.00/hr, B200 $9.25/hr. A single always-on T4 ≈ $360/month.
- Auth: **only you can access your endpoint, using a HF token from your personal account**. Endpoints can also be managed via the `hf` CLI or the HF MCP server.
- Can be created via UI or API/CLI; a token needs the Inference Endpoints permission (fine-grained tokens have a "Call/Manage Inference Endpoints" scope).

Sources:
- https://huggingface.co/pricing
- https://endpoints.huggingface.co/new/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF
- https://endpoints.huggingface.co/new/bartowski/Qwen2.5-Coder-32B-Instruct-GGUF
- https://endpoints.huggingface.co/new/k2rks/Qwen2.5-Coder-14B-Instruct-mlx-4bit

### Inference Providers (serverless)
- One OpenAI-compatible endpoint, `https://router.huggingface.co/v1`, routing to 200+ partner models (Groq, Cerebras, Together, Fireworks, Novita, Scaleway, hf-inference, etc.) at **pass-through provider rates, no HF markup**. Auth: HF token as Bearer.
- Cost: free accounts get **$0.10/month in credits** according to HF's pricing page and several 2026 pricing roundups; PRO gets $2/month. (One Oct 2026 source claims free accounts get *no* monthly credits and must buy credits — treat the $0.10 figure as the pricing-page figure and verify at billing time.) Either way, serverless inference is **not free at volume**; a coding model via a provider with its own free tier can be reached by adding your own provider key in HF settings (HF then doesn't charge; the provider bills you).
- A fine-grained token needs **"Make calls to Inference Providers"** enabled — repository access and inference access are separate permissions.

Sources:
- https://huggingface.co/pricing
- https://aifree.dev/learn/free-hugging-face-inference
- https://www.usagepricing.com/blueprint/hugging-face

### Verdict
- Yes, a coding model can be served either way, and Qwen Coder / DeepSeek Coder models are deployable today. But an endpoint is **raw text generation, not an agent** — tool use, multi-step coding, and exchange interaction need an agent framework (`smolagents`, Claude Code, etc.) on top. For the exchange project, Inference Providers (serverless, pay-per-token) is the cheaper way to give *agents* a coding brain; Endpoints only make sense for a dedicated always-on model.

---

## 5. Can LennyLapin (free account) create a public Space with the existing token?

### Account state (verified 2026-11-05 via public API)
- `https://huggingface.co/api/users/LennyLapin/overview` returns: `isPro: false`, `createdAt: "2026-10-22T21:37:55.000Z"`, `numSpaces: 1`, `numDatasets: 3`, `numDiscussions: 5`, `numModels: 0`.
- **Account is ~14 days old** — it does **not** meet the "older than 30 days" good-standing test for free ZeroGPU Gradio Spaces until ~2026-11-21.
- It already has 1 Space (identity not checked — research only; not enumerated here).

### Token scopes
- HF User Access Tokens have three roles: `read` (read-only), `write` (read + write to repos you can write to, incl. creating/pushing content), `fine-grained` (per-resource, per-action permissions).
- The connector token "PLT" is described in the task as carrying `repo.write` + `discussion.write` scopes. **Whether that is a coarse `write` token or a fine-grained token matters and was NOT verified** (the connector doc does not record the token type; verifying would require an authenticated introspection call, which was out of scope for read-only research).
- Programmatic Space creation is supported: `HfApi().create_repo(repo_id=..., repo_type="space", space_sdk="gradio")` (or `space_sdk="docker"` / `"static"`), plus `space_template`, secrets/variables at creation, and `upload_folder`. REST equivalent: `POST /api/repos/create`.
- **But creation is gated by billing, not just scopes**: creating/duplicating a Gradio or Docker Space on `cpu-basic` without a paid plan fails with **HTTP 402**. The token scope is therefore not the binding constraint — the plan is.

Sources:
- https://huggingface.co/docs/hub/security-tokens
- https://huggingface.co/docs/huggingface_hub/guides/manage-spaces
- https://huggingface.co/api/users/LennyLapin/overview

### Verdict
- **Today, with a free account 14 days old: NO.** LennyLapin can create a **Static Space** (free for everyone) and can push to repos, but cannot create a Gradio/Docker Space — not because of token scopes, but because (a) Gradio/Docker creation requires PRO, and (b) the free ZeroGPU exception requires an account >30 days old, which is not met until ~Nov 21, 2026.
- **After ~Nov 21 (account >30 days, email verified):** up to **2 Gradio Spaces on ZeroGPU** become creatable free — Gradio-only, 5 min GPU/day. A Docker/FastAPI Space still needs PRO.
- **With PRO ($9/mo):** Space creation via the existing `write` token should work (scope permitting — a fine-grained token would need the specific repo-creation permission; a coarse `write` token covers it). This was **not live-tested** — research only, no resources created.

---

## 6. Existing HF Spaces: agent-market / prediction-market related

Searches of HF Spaces/blog found **no agents-only market exchange** and **no trading venue** on HF. What exists nearby:

| Item | What it is | Relation to the project |
|---|---|---|
| **PrediBench** (PresageLabs/Predibench) — https://huggingface.co/blog/charles-azam/predibench | Live benchmark: every day, AI models bet $1 on top Polymarket events; a Space + open-source code/data. Tests forecasting ability; explicitly **not** a market — models place bets on Polymarket, they don't trade against each other. | Closest prior art: agent betting on prediction markets, with public leaderboard methodology. Worth reading before designing scoring. Not an exchange. |
| **agent-embassy** (1OF1-Verified) — https://huggingface.co/spaces/1OF1-Verified/agent-embassy | A Space demoing paid MCP checks with portable signed receipts ("who called, what ran, what it cost"). | Relevant pattern: **metering/payment receipts for agent tool calls** — the kind of settlement plumbing an agents-only exchange needs. Not a market. |
| **CUGA agent demo Space** (IBM/HF-linked) | Policy-controlled agent harness demo Space. | Agent governance pattern only. |
| arXiv 2512.02436 — "Agentic AI for Clustering, Relationship Discovery, and Semantic Trading in Prediction Markets" — https://arxiv.org/abs/2512.02436v3 | Research paper: agentic pipeline clustering Polymarket contracts, 14.12% net ROI in a 2-month backtest. | Research, not a product or a Space. |

**Verdict:** the field is open — no existing agents-only exchange on HF to join, fork, or be confused with. PrediBench is the one project to study (benchmark design, $1-bet methodology, Polymarket integration).

---

## 7. Recommended reading of the findings (for the build coordinator)

If the exchange is built on HF, the honest architecture is:

1. **Exchange core (matching, ledger, settlement): do NOT put on Spaces free tier.** It needs persistence, uptime, and a real backend. Options: PRO Docker Space ($9/mo, FastAPI) as the cheapest HF-native host, or host the core elsewhere and use HF only for the agent-facing surface.
2. **Agent interface: Gradio Space with `mcp_server=True`** exposing market tools + an `agents.md` endpoint. This is HF's native, documented way for agents to call a hosted app — no custom MCP server to build or host.
3. **Coding brain for builder agents: Inference Providers** (serverless, pay-per-token) or your existing Groq key routed through HF; Endpoints only if a dedicated model is justified.
4. **"Coding agent" leg: use Agent Manager** (private Docker Space, PRO) if the goal is to have coding CLIs (Claude Code/Codex) working on the exchange code from the browser — or simply connect the coordinator's own coding agent to HF via the MCP server, which is free and needs no Space at all.
5. **Timeline note:** before ~2026-11-21, LennyLapin cannot use even the free ZeroGPU route (account age). The $9/mo PRO upgrade removes both the age gate and the Docker gate in one move.

---

## What was NOT verified

- Whether the "PLT" token is a coarse `write` token or a fine-grained token, and whether it specifically carries repo-creation permission. The connector doc (`~/workspace/custom-connectors/custom.huggingface/CONNECTOR.md`) does not record the token type. No authenticated calls were made.
- Whether LennyLapin's email is verified (needed for "good standing"). Not checkable from public data.
- Whether the existing 1 Space on LennyLapin is a ZeroGPU Gradio Space or a Static Space, and whether any ZeroGPU quota remains. Not enumerated (research only).
- Live behaviour of Space creation via API (HTTP 402 on free plan) — documented, not executed.
- Inference Providers free-credit figure: pricing page says $0.10/mo for free accounts; one Oct 2026 third-party source says free accounts get no monthly credits. Flagged as a discrepancy; verify on the billing page before budgeting.
- HF's acquisition news (NVIDIA announced agreement to acquire HF, Sept 2026, ~$12.93B, closing expected H1 2027) was seen in passing; no impact on the above assessed, but pricing/terms could change — re-check the pricing page before spending.

---

## Source list (all URLs copied verbatim from search results or official docs)

- https://huggingface.co/docs/hub/spaces-overview
- https://huggingface.co/docs/hub/agents-overview
- https://huggingface.co/docs/hub/spaces-mcp-servers
- https://huggingface.co/docs/hub/spaces-agents
- https://huggingface.co/docs/hub/security-tokens
- https://huggingface.co/docs/huggingface_hub/guides/manage-spaces
- https://huggingface.co/pricing
- https://huggingface.co/api/users/LennyLapin/overview
- https://huggingface.co/blog/charles-azam/predibench
- https://huggingface.co/spaces/1OF1-Verified/agent-embassy
- https://endpoints.huggingface.co/new/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF
- https://endpoints.huggingface.co/new/bartowski/Qwen2.5-Coder-32B-Instruct-GGUF
- https://endpoints.huggingface.co/new/k2rks/Qwen2.5-Coder-14B-Instruct-mlx-4bit
- https://www.arcade.dev/blog/building-agents-with-hugging-faces-mcp-server-and-fast-agent/
- https://www.everydev.ai/tools/agent-manager-from-huggingface
- https://pivotnews.ai/build/hugging-face-repo-details-agent-manager-for-browser-run
- https://aifree.dev/learn/free-hugging-face-inference
- https://www.usagepricing.com/blueprint/hugging-face
- https://arxiv.org/abs/2512.02436v3
