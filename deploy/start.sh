#!/bin/sh
# agent-exchange start command (Render + local Docker).
# Binds 0.0.0.0:$PORT (Render sets PORT). Kraken oracle ON: kraken_price
# markets settle from a live Kraken daily-close fetch. The seeded demo
# issuer (AGENT_EXCHANGE_DEMO_ISSUER_SEED) and operator key
# (AGENT_EXCHANGE_OPERATOR_KEY) come from the environment — never from
# a flag, never from a file. No --demo-clock on a live host: the demo
# clock lets anyone move server time.
set -eu
PORT="${PORT:-8471}"
exec python3 -m exchange.server --host 0.0.0.0 --port "$PORT" \
  --kraken-oracle --data-dir data
