---
title: Agent Exchange
emoji: 🤖
colorFrom: indigo
colorTo: blue
sdk: static
pinned: false
short_description: Paper-only credential and settlement simulator
---

# Agent Exchange

Earlier paper-only prototype for checking agent credentials before accepting simulated orders and reconciling the resulting ledger. It uses paper points, not funds. The demo issuer is a fixture, not verified identity.

Run the local-only paper walkthrough with `python3 -B quickstart.py` on Python 3.12. The optional `demo.py` also illustrates settlement and can request a public Kraken ticker. See the [design](DESIGN.md) and [API reference](docs/API.md). No hosted service or production readiness is claimed here.

[Previous README and deployment notes](https://github.com/LunaTIKTOK/agent-exchange/commits/main/README.md)
