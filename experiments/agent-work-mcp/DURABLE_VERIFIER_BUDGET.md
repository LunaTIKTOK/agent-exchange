# Durable local verification budget pilot

This research experiment extends the [bounded verification budget](VERIFIER_BUDGET_LAB.md) from one in-memory instance to cooperating processes using one trusted local SQLite file. It does not add a new cipher.

## Run

```sh
node experiments/agent-work-mcp/durable-verifier-budget-lab.mjs
```

Node 24.24.0; built-in SQLite; existing verifier and audit fixture. The script creates and retains isolated synthetic temporary databases. No network service, real credentials, funds, or production integration is involved.

## Invariant

For a stable deployment, let (C) be the fixed lifetime cap and (r) the persisted consumed count. A reservation is an autocommitted conditional increment only when the deployment and generation match and (r < C). Owner rotation increments generation without changing (C) or (r). SQLite serializes the writes. Starting expensive verification follows a successful completed reservation; no refund follows malformed encoding, a callback exception, or interruption after commitment. Under cooperative-worker and trusted-storage assumptions, induction on committed transitions yields (0 \le r \le C) and verifier starts \(\le r\). An ambiguous failure is rejected, not treated as permission to retry the same logical work for free.

## Verified local run

| Test | Observed |
|---|---|
| Four independently started processes, 20 attempted calls, cap 7 | 7 admitted (2/5/0/0), 13 blocked, durable count 7 |
| Independent held writer lock | No callback; count stayed 0 after release; subsequent request succeeded |
| Process exit before claim | Exit 72; count 0 |
| Process exit after committed reservation, before callback | Exit 73; count 1, no refund |
| Owner generation rotation while quota available | Stale open worker blocked; current generation consumes remaining 2 slots; final count 3 of 3 |
| Malformed encoding and thrown verifier | 3 reservations consumed; only 1 callback |
| Missing/malformed store | Rejected, no accidental missing-store creation |
| Actual portable-work verifier | Valid accepted, altered signature rejected; exactly 2 calls, exhaustion persists across reopen and rotation |

All assertions passed. Separate read-only SQLite inspection confirmed final persisted counts, including race 7/7, pre-claim 0/3, rotated death fixture 3/3, and real verifier 2/2. Independent static review of the exact source found no blocker **within the stated scope**. Source commit 03bd57cfd5ec8e9ba3347dae01a4ecb8999025bb, SHA-256 `3af898a665b17f4cd695bc25e5271fc7dc2cad1d5672bde4b474842dfea1693a`.

## Boundaries

This is single-host local SQLite, not multi-host consensus. The owner, file identity, workers and storage are trusted; no database deletion/rollback/restore, physical outage, mid-transaction crash, dishonest worker, signed key rotation, authenticated principal, ingress-byte budget, or per-principal fairness proof. Generation is checked at reservation; previously admitted work may execute after rotation. Repeated logical requests can consume separate slots. The lifetime quota has no clock, refill or administrative reset. The held-lock test is a busy rejection, not proof of ambiguous commit behavior. No attacker-cost estimate or production deployment claim.

Next: authenticated principal admission, isolated resource shares, a receiver-owned ledger spanning independently operated workers, and explicit recovery of uncertain commitment.
