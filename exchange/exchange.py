"""Exchange: the service core — state + rules, no HTTP.

Owns markets, the ledger, and the admission verifier. Every mutation
saves state to disk. Raises ``ExchangeError`` (with an HTTP status and
a reason string) on any refusal; callers map that to the API response.
"""

from __future__ import annotations

import hmac
import secrets
import threading
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .admission import (
    ExchangeVerifier,
    creation_payload,
    order_payload,
    payload_hash,
)
from .challenges import PersistentChallengeStore
from .ledger import STARTING_POINTS, Ledger
from .lmsr import apply_trade_multi, prices_multi, trade_cost_multi
from .markets import (
    BINARY_OUTCOMES,
    can_settle,
    can_trade,
    market_outcomes,
    market_q,
    new_market,
    parse_time,
    resolve_outcome,
)
from .oracle import OracleError
from .settlement import PaperSettlementHook, SettlementHook
from .store import JsonStore


class ExchangeError(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


class Exchange:
    def __init__(
        self,
        *,
        data_dir: str,
        now_fn=None,
        trusted_issuers: dict[str, str] | None = None,
        domain_keys: dict[str, str] | None = None,
        settlement_hook: SettlementHook | None = None,
        settlement_oracle=None,
        operator_key: str | None = None,
    ):
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.store = JsonStore(data_dir)
        self.settlement_oracle = settlement_oracle
        # Operator key for market creation (M2): a human-held secret
        # supplied at startup (env/flag, never in code or state files).
        # None means the operator-key path is closed entirely.
        self.operator_key = operator_key
        self.verifier = ExchangeVerifier(
            trusted_issuers=trusted_issuers or {},
            domain_keys=domain_keys,
            now_fn=self._now_fn,
            # M3: issued + seen challenges persist in data/challenges.json,
            # so the replay defence survives a restart.
            challenge_store=PersistentChallengeStore(
                self.store, now_fn=self._now_fn
            ),
        )
        self.settlement_hook = settlement_hook or PaperSettlementHook(self.store)
        self._lock = threading.RLock()
        self._load()

    # -- clock ---------------------------------------------------------
    def now(self) -> datetime:
        return self._now_fn()

    # -- persistence ---------------------------------------------------
    def _load(self) -> None:
        try:
            markets = self.store.load_json("markets.json", {})
            ledger_state = self.store.load_json("ledger.json", {})
        except (ValueError, OSError) as exc:
            # Refuse to trade on partial/corrupt state.
            raise RuntimeError(f"refusing to start: unreadable state: {exc}") from exc
        if not isinstance(markets, dict) or not isinstance(ledger_state, dict):
            raise RuntimeError("refusing to start: corrupt state (not objects)")
        # M6: records written before multi-outcome markets carry no
        # outcomes/q/prices fields. They are binary — rebuild the
        # generalized shape from the legacy mirrors so the rest of the
        # code can assume every market has them.
        for market in markets.values():
            if not isinstance(market, dict):
                raise RuntimeError("refusing to start: corrupt state (market not an object)")
            if "outcomes" not in market:
                market["outcomes"] = list(BINARY_OUTCOMES)
                market["q"] = [
                    float(market.get("q_yes", 0.0)),
                    float(market.get("q_no", 0.0)),
                ]
                py = float(market.get("price_yes", 0.5))
                market["prices"] = {"YES": py, "NO": 1.0 - py}
        self.markets: dict[str, dict[str, Any]] = markets
        self.ledger = Ledger(ledger_state)

    def save(self) -> None:
        self.store.save_json("markets.json", self.markets)
        self.store.save_json("ledger.json", self.ledger.to_dict())

    # -- markets -------------------------------------------------------
    def create_market(
        self,
        presentation: dict[str, Any] | None = None,
        *,
        operator_key: str | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Create a market, admitted (M2). Two auth paths, fail closed:

        - ``X-Operator-Key`` present: it is authoritative. It must
          match the key configured at startup (constant-time compare);
          a wrong key — or any key when none is configured — is 401
          ``OPERATOR_KEY_INVALID`` with no KYA fallback. A match
          creates the market as ``created_by="operator"``.
        - Otherwise CF-KYA, same admission as orders: the body must
          carry ``agent_id`` (400 if missing) and the presentation must
          verify L3 against the creation payload (401 on any failure).
          The creator's ``agent_id`` is recorded on the market.

        Ordering: the operator-key check runs first (before any
        validation), then a missing presentation is 401, then market
        validation (400), then KYA verification (401). A 400 therefore
        never burns a challenge, and a 401 never creates a market. No
        state changes on refusal.
        """
        with self._lock:
            # 1. Operator-key path — authoritative when the header is
            # present; checked before validation or any KYA work.
            created_by: str | None = None
            if operator_key is not None:
                if (
                    self.operator_key is None
                    or not hmac.compare_digest(str(operator_key), self.operator_key)
                ):
                    raise ExchangeError(401, "OPERATOR_KEY_INVALID")
                created_by = "operator"
                fields.pop("agent_id", None)
            else:
                # No presentation at all is 401 before any field
                # complaint: an unauthenticated caller gets the auth
                # error, not validation detail.
                if presentation is None:
                    raise ExchangeError(401, "KYA_PRESENTATION_MISSING")
                agent_id = fields.pop("agent_id", None)
                if agent_id is None:
                    raise ExchangeError(400, "INVALID_MARKET: agent_id required")
                created_by = str(agent_id)
            # 2. Market validation — before verification, so a 400
            # never consumes a challenge.
            try:
                market = new_market(now=self.now(), **fields)
            except (ValueError, TypeError) as exc:
                raise ExchangeError(400, f"INVALID_MARKET: {exc}") from exc
            # 3. KYA admission (skipped on the operator path).
            if operator_key is None:
                try:
                    bound = creation_payload(agent_id=created_by, **fields)
                except (KeyError, TypeError, ValueError) as exc:
                    raise ExchangeError(400, f"INVALID_MARKET: {exc}") from exc
                ok, reason, _info = self.verifier.verify_creation(
                    presentation, bound, agent_id=created_by
                )
                if not ok:
                    raise ExchangeError(401, reason)
            market["created_by"] = created_by
            self.markets[market["market_id"]] = market
            self.save()
            return dict(market)

    def list_markets(self) -> list[dict[str, Any]]:
        return [dict(m) for m in self.markets.values()]

    def get_market(self, market_id: str) -> dict[str, Any]:
        market = self.markets.get(market_id)
        if market is None:
            raise ExchangeError(404, "MARKET_NOT_FOUND")
        return dict(market)

    # -- admission -----------------------------------------------------
    def issue_challenge(self) -> dict[str, Any]:
        return {
            "challenge": self.verifier.issue_challenge(),
            "server_time": self.now().isoformat(),
            "ttl_seconds": 300,
        }

    def refresh_revocation_list(self, revocation_list: dict[str, Any], **kwargs) -> tuple[bool, str]:
        return self.verifier.refresh_revocation_list(revocation_list, **kwargs)

    # -- orders --------------------------------------------------------
    def place_order(
        self, presentation: dict[str, Any] | None, payload: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock:
            now = self.now()
            # 1. Payload shape — before any crypto runs.
            try:
                agent_id = str(payload["agent_id"])
                market_id = str(payload["market_id"])
                side = str(payload["side"])
                shares = float(payload["shares"])
                action = str(payload.get("action", "buy"))
            except (KeyError, TypeError, ValueError):
                raise ExchangeError(400, "INVALID_ORDER: agent_id, market_id, side, shares required") from None
            if action not in ("buy", "sell"):
                raise ExchangeError(400, "INVALID_ORDER: action must be buy or sell")
            if shares <= 0:
                raise ExchangeError(400, "INVALID_ORDER: shares must be > 0")
            bound = order_payload(
                agent_id=agent_id, market_id=market_id, side=side, shares=shares, action=action
            )
            market = self.markets.get(market_id)
            if market is None:
                raise ExchangeError(404, "MARKET_NOT_FOUND")
            # The side must be one of this market's outcomes (YES/NO on
            # a binary market, any label on a multi-outcome market).
            outcomes = market_outcomes(market)
            if side not in outcomes:
                raise ExchangeError(400, "INVALID_ORDER: side must be one of the market outcomes")
            # 2. Market open?
            ok, reason = can_trade(market, now)
            if not ok:
                raise ExchangeError(409, reason)
            # 3. Admission — CF-KYA, L3 only. No credential, no trade.
            ok, reason, info = self.verifier.verify_order(presentation, bound, agent_id=agent_id)
            if not ok:
                raise ExchangeError(401, reason)
            # 4. Position check for sells (before any state change).
            signed_shares = shares if action == "buy" else -shares
            if action == "sell" and self.ledger.position(agent_id, market_id, side) < shares - 1e-9:
                raise ExchangeError(400, "INSUFFICIENT_SHARES")
            # 5. LMSR cost + balance check (before any state change).
            # A brand-new agent's effective balance is the 1,000-point
            # endowment; the account is only created at execution, so a
            # rejected order leaves no trace at all.
            # Generalized LMSR (M6): the binary market is the N=2 case
            # of the same function — one code path for every market.
            index = outcomes.index(side)
            q = market_q(market)
            cost = trade_cost_multi(q, market["b"], index, signed_shares)
            effective_balance = (
                self.ledger.balance(agent_id)
                if agent_id in self.ledger.agents
                else STARTING_POINTS
            )
            if cost > 0 and cost > effective_balance + 1e-9:
                raise ExchangeError(403, "INSUFFICIENT_POINTS")
            # 6. Execute.
            new_q = apply_trade_multi(q, index, signed_shares)
            prices_after = dict(zip(outcomes, prices_multi(new_q, market["b"])))
            market["q"] = new_q
            market["prices"] = prices_after
            if outcomes == BINARY_OUTCOMES:
                market["q_yes"], market["q_no"] = new_q
                market["price_yes"] = prices_after["YES"]
            self.ledger.apply_trade(
                agent_id=agent_id, market_id=market_id, side=side,
                shares=signed_shares, cost=cost,
            )
            receipt = {
                "trade_id": "trd_" + secrets.token_hex(6),
                "timestamp": now.isoformat(),
                "market_id": market_id,
                "agent_id": agent_id,
                "principal_id": info.get("principal_id"),
                "credential_id": info.get("credential_id"),
                "side": side,
                "action": action,
                "shares": shares,
                "cost_points": cost,
                "prices_after": prices_after,
                "balance_after": self.ledger.balance(agent_id),
                "payload_hash": payload_hash(bound),
            }
            if outcomes == BINARY_OUTCOMES:
                # Legacy field, kept so existing clients, the demo,
                # and the reconciler's binary path keep working.
                receipt["price_yes_after"] = prices_after["YES"]
            self.store.append_jsonl("trades.jsonl", receipt)
            self.save()
            return receipt

    # -- positions / ledger views --------------------------------------
    def positions(self, agent_id: str) -> dict[str, Any]:
        return {
            "agent_id": agent_id,
            "balance_points": self.ledger.balance(agent_id),
            "positions": self.ledger.positions_for(agent_id),
        }

    def ledger_view(self) -> dict[str, Any]:
        return {
            "balances": dict(self.ledger.balances),
            "pool": self.ledger.pool,
            "conservation": self.ledger.conservation(),
        }

    # -- reconciliation (M5) -------------------------------------------
    def reconcile(self) -> dict[str, Any]:
        """Re-derive money state from the append-only logs and compare
        with the stored ledger/markets. See exchange/reconcile.py.
        Read-only: never mutates state."""
        from .reconcile import reconcile as _reconcile

        return _reconcile(self.store.data_dir)

    # -- settlement ----------------------------------------------------
    def settle_market(
        self,
        market_id: str,
        *,
        observed_value: float | None = None,
        outcome: str | None = None,
        evidence: str | None = None,
        oracle=None,
    ) -> dict[str, Any]:
        with self._lock:
            now = self.now()
            market = self.markets.get(market_id)
            if market is None:
                raise ExchangeError(404, "MARKET_NOT_FOUND")
            ok, reason = can_settle(market, now)
            if not ok:
                raise ExchangeError(409, reason)
            # Oracle path (M1): when an oracle is configured, a
            # kraken_price market settles from the fetched public close.
            # The fetched close wins; an operator-supplied value is
            # ignored. Oracle failure refuses settlement (503) and the
            # market stays OPEN — no outcome is ever guessed.
            effective_oracle = oracle if oracle is not None else self.settlement_oracle
            oracle_source_url = None
            if market["resolution_type"] == "kraken_price" and effective_oracle is not None:
                try:
                    outcome, observed_value, oracle_source_url = effective_oracle.resolve_market(market)
                except OracleError as exc:
                    raise ExchangeError(503, f"{exc.code}: {exc.detail}") from exc
                evidence = oracle_source_url
            try:
                resolved = resolve_outcome(
                    market, observed_value=observed_value, outcome=outcome
                )
            except ValueError as exc:
                raise ExchangeError(400, f"INVALID_SETTLEMENT: {exc}") from exc
            if market["resolution_type"] == "public_source" and not evidence:
                raise ExchangeError(400, "INVALID_SETTLEMENT: public_source settlement requires evidence")
            payouts = self.ledger.settle_market(market_id, resolved)
            market["status"] = "RESOLVED"
            market["outcome"] = resolved
            market["observed_value"] = observed_value
            market["evidence"] = evidence
            market["settled_at"] = now.isoformat()
            receipt = {
                "market_id": market_id,
                "question": market["question"],
                "resolution_type": market["resolution_type"],
                "resolution_source_url": market["resolution_source_url"],
                "outcome": resolved,
                "observed_value": observed_value,
                "evidence": evidence,
                "settled_at": now.isoformat(),
                "payouts": payouts,
            }
            if oracle_source_url is not None:
                receipt["oracle_source_url"] = oracle_source_url
            self.settlement_hook.on_settlement(receipt)
            self.save()
            return receipt

    # -- info ----------------------------------------------------------
    def info(self, *, demo_clock: bool = False) -> dict[str, Any]:
        return {
            "name": "agent-exchange",
            "version": __version__,
            "paper_only": True,
            "demo_clock": demo_clock,
            "kraken_oracle": self.settlement_oracle is not None,
            "operator_key_configured": self.operator_key is not None,
            "server_time": self.now().isoformat(),
            "markets": len(self.markets),
        }
