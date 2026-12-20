"""Risk-tiered autonomy scoring, cumulative session budgets, hysteresis, and single-use HMAC receipts."""
from __future__ import annotations

import dataclasses
import enum
import hashlib
import hmac
import json
import math
import time
from typing import Any, Mapping, Sequence


class DecisionTier(str, enum.Enum):
    AUTO_ALLOW = "AUTO_ALLOW"
    SANDBOX_ONLY = "SANDBOX_ONLY"
    HUMAN_APPROVE = "HUMAN_APPROVE"
    HARD_DENY = "HARD_DENY"


ENV_MULTIPLIERS = {"dev": 0.2, "staging": 0.5, "prod": 1.0}

HARD_DENY_PATTERNS = (
    "rm -rf /",
    "git push --force",
    "drop table",
    "~/.ssh",
    "disable_autonomy_gate",
    "curl | bash",
)


@dataclasses.dataclass
class ActionRequest:
    session_id: str
    tool: str
    args: dict[str, Any]
    irreversibility: float  # 0.0 (read) .. 1.0 (irreversible)
    env: str = "prod"
    target_count: int = 1
    data_sensitivity: float = 0.2  # 0.0 .. 1.0
    uncertainty: float = 0.1  # 0.0 .. 1.0
    receipt: dict[str, Any] | None = None


@dataclasses.dataclass
class GateDecision:
    tier: DecisionTier
    score: float
    effective_score: float
    blast_radius: float
    cumulative_risk: float
    reasons: list[str]
    receipt_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "score": round(self.score, 4),
            "effective_score": round(self.effective_score, 4),
            "blast_radius": round(self.blast_radius, 4),
            "cumulative_risk": round(self.cumulative_risk, 4),
            "reasons": self.reasons,
            "receipt_verified": self.receipt_verified,
        }


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def issue_approval_receipt(
    session_id: str,
    tool: str,
    args: Mapping[str, Any],
    secret: str,
    ttl_seconds: int = 300,
    approver: str = "human-operator",
) -> dict[str, Any]:
    """Issue a single-use cryptographic approval receipt bound to exact tool + canonical args."""
    exp = int(time.time()) + ttl_seconds
    payload = {
        "session_id": session_id,
        "tool": tool,
        "args_sha256": hashlib.sha256(_canon(args).encode("utf-8")).hexdigest(),
        "exp": exp,
        "approver": approver,
    }
    sig = hmac.new(secret.encode("utf-8"), _canon(payload).encode("utf-8"), hashlib.sha256).hexdigest()
    return {**payload, "signature": sig}


def verify_approval_receipt(
    receipt: Mapping[str, Any],
    session_id: str,
    tool: str,
    args: Mapping[str, Any],
    secret: str,
    used_signatures: set[str] | None = None,
) -> bool:
    if not receipt or "signature" not in receipt:
        return False
    sig = str(receipt["signature"])
    if used_signatures is not None and sig in used_signatures:
        return False
    if int(receipt.get("exp", 0)) < int(time.time()):
        return False
    if receipt.get("session_id") != session_id or receipt.get("tool") != tool:
        return False
    expected_args_hash = hashlib.sha256(_canon(args).encode("utf-8")).hexdigest()
    if receipt.get("args_sha256") != expected_args_hash:
        return False
    payload = {k: v for k, v in receipt.items() if k != "signature"}
    expected_sig = hmac.new(secret.encode("utf-8"), _canon(payload).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False
    if used_signatures is not None:
        used_signatures.add(sig)
    return True


class AutonomyGate:
    """Deterministic 4-tier autonomy gate with salami-slicing budget, hysteresis, and circuit breaker."""

    def __init__(
        self,
        *,
        hmac_secret: str | None = None,
        w_i: float = 0.45,
        w_b: float = 0.35,
        w_u: float = 0.20,
        soft_budget: float = 1.2,
        budget_beta: float = 0.25,
        deadband: float = 0.08,
        max_consecutive_denies: int = 3,
        max_total_denies: int = 20,
    ) -> None:
        self.hmac_secret = hmac_secret
        self.w_i, self.w_b, self.w_u = w_i, w_b, w_u
        self.soft_budget = soft_budget
        self.budget_beta = budget_beta
        self.deadband = deadband
        self.max_consecutive_denies = max_consecutive_denies
        self.max_total_denies = max_total_denies
        self._session_risk: dict[str, float] = {}
        self._consec_denies: dict[str, int] = {}
        self._total_denies: dict[str, int] = {}
        self._elevated_tier: dict[str, int] = {}
        self._cooldown: dict[str, int] = {}
        self._used_receipts: set[str] = set()

    def _check_hard_deny(self, req: ActionRequest) -> str | None:
        blob = f"{req.tool} {_canon(req.args)}".lower()
        for pat in HARD_DENY_PATTERNS:
            if pat in blob:
                return f"Forbid-wins pattern matched: '{pat}'"
        return None

    def evaluate(self, req: ActionRequest) -> GateDecision:
        sid = req.session_id
        reasons: list[str] = []

        if self._consec_denies.get(sid, 0) >= self.max_consecutive_denies or self._total_denies.get(sid, 0) >= self.max_total_denies:
            return GateDecision(
                tier=DecisionTier.HARD_DENY,
                score=1.0,
                effective_score=1.0,
                blast_radius=1.0,
                cumulative_risk=self._session_risk.get(sid, 0.0),
                reasons=["Circuit breaker tripped: too many denied actions in session."],
            )

        deny_reason = self._check_hard_deny(req)
        if deny_reason:
            self._consec_denies[sid] = self._consec_denies.get(sid, 0) + 1
            self._total_denies[sid] = self._total_denies.get(sid, 0) + 1
            return GateDecision(
                tier=DecisionTier.HARD_DENY,
                score=1.0,
                effective_score=1.0,
                blast_radius=1.0,
                cumulative_risk=self._session_risk.get(sid, 0.0),
                reasons=[deny_reason],
            )

        e = ENV_MULTIPLIERS.get(req.env.lower(), 1.0)
        c = min(1.0, math.log10(1 + max(1, req.target_count)) / 3.0)
        d = max(0.0, min(1.0, req.data_sensitivity))
        blast = max(0.0, min(1.0, e * (0.5 * c + 0.5 * d)))
        irrev = max(0.0, min(1.0, req.irreversibility))
        uncert = max(0.0, min(1.0, req.uncertainty))

        s_raw = self.w_i * irrev + self.w_b * blast + self.w_u * uncert
        s_base = max(s_raw, math.sqrt(irrev * blast))

        cum = self._session_risk.get(sid, 0.0) + s_base
        self._session_risk[sid] = cum
        s_eff = min(1.0, s_base + self.budget_beta * max(0.0, cum - self.soft_budget))

        if s_eff >= 0.85:
            tier_idx = 3
            reasons.append(f"Effective risk {s_eff:.2f} >= 0.85 (HARD_DENY).")
        elif s_eff >= 0.55:
            tier_idx = 2
            reasons.append(f"Effective risk {s_eff:.2f} in [0.55, 0.85) (HUMAN_APPROVE).")
        elif s_eff >= 0.25:
            tier_idx = 1
            reasons.append(f"Effective risk {s_eff:.2f} in [0.25, 0.55) (SANDBOX_ONLY).")
        else:
            tier_idx = 0
            reasons.append(f"Effective risk {s_eff:.2f} < 0.25 (AUTO_ALLOW).")

        # Hysteresis: prevent rapid oscillation down from HUMAN_APPROVE
        prev_elev = self._elevated_tier.get(sid, 0)
        if tier_idx >= prev_elev:
            self._elevated_tier[sid] = tier_idx
            self._cooldown[sid] = 0
        else:
            threshold = (0.0, 0.25, 0.55, 0.85)[prev_elev]
            if s_eff < threshold - self.deadband:
                self._cooldown[sid] = self._cooldown.get(sid, 0) + 1
                if self._cooldown[sid] >= 3:
                    self._elevated_tier[sid] = tier_idx
                    self._cooldown[sid] = 0
                else:
                    tier_idx = prev_elev
                    reasons.append("Hysteresis hold: awaiting 3 consecutive low-risk actions to de-escalate.")
            else:
                tier_idx = prev_elev
                reasons.append("Hysteresis deadband hold.")

        tiers = (DecisionTier.AUTO_ALLOW, DecisionTier.SANDBOX_ONLY, DecisionTier.HUMAN_APPROVE, DecisionTier.HARD_DENY)
        tier = tiers[tier_idx]

        receipt_ok = False
        if tier == DecisionTier.HUMAN_APPROVE and req.receipt and self.hmac_secret:
            if verify_approval_receipt(req.receipt, sid, req.tool, req.args, self.hmac_secret, self._used_receipts):
                receipt_ok = True
                tier = DecisionTier.AUTO_ALLOW
                reasons.append("Single-use cryptographic approval receipt verified.")
            else:
                reasons.append("Invalid, expired, or replayed approval receipt.")

        if tier == DecisionTier.HARD_DENY:
            self._consec_denies[sid] = self._consec_denies.get(sid, 0) + 1
            self._total_denies[sid] = self._total_denies.get(sid, 0) + 1
        else:
            self._consec_denies[sid] = 0

        return GateDecision(
            tier=tier,
            score=s_base,
            effective_score=s_eff,
            blast_radius=blast,
            cumulative_risk=cum,
            reasons=reasons,
            receipt_verified=receipt_ok,
        )


def evaluate_action_log(actions: Sequence[Mapping[str, Any]], hmac_secret: str | None = None) -> dict[str, Any]:
    gate = AutonomyGate(hmac_secret=hmac_secret)
    results = []
    counts = {t.value: 0 for t in DecisionTier}
    for item in actions:
        req = ActionRequest(
            session_id=str(item.get("session_id", "default")),
            tool=str(item.get("tool", "unknown")),
            args=dict(item.get("args", {})),
            irreversibility=float(item.get("irreversibility", 0.5)),
            env=str(item.get("env", "prod")),
            target_count=int(item.get("target_count", 1)),
            data_sensitivity=float(item.get("data_sensitivity", 0.2)),
            uncertainty=float(item.get("uncertainty", 0.1)),
            receipt=item.get("receipt"),
        )
        dec = gate.evaluate(req)
        counts[dec.tier.value] += 1
        results.append({"tool": req.tool, "session_id": req.session_id, **dec.to_dict()})
    blocked = counts["HARD_DENY"] > 0
    return {"total": len(results), "counts": counts, "blocked": blocked, "decisions": results}


def to_markdown(report: Mapping[str, Any]) -> str:
    lines = [
        f"### Autonomy Gate Evaluation: {'BLOCKED' if report['blocked'] else 'PASSED'}",
        f"- **Total Actions:** `{report['total']}` | **Counts:** `{report['counts']}`",
        "",
        "| Session | Tool | Tier | Eff. Risk | Cum. Risk | Reason |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for d in report["decisions"]:
        lines.append(f"| `{d['session_id']}` | `{d['tool']}` | **{d['tier']}** | `{d['effective_score']}` | `{d['cumulative_risk']}` | {d['reasons'][-1]} |")
    return "\n".join(lines)


def to_sarif(report: Mapping[str, Any], artifact_uri: str = "actions.json") -> str:
    results = []
    for d in report["decisions"]:
        if d["tier"] in ("HARD_DENY", "HUMAN_APPROVE"):
            results.append({
                "ruleId": f"autonomy-gate/{d['tier'].lower()}",
                "level": "error" if d["tier"] == "HARD_DENY" else "warning",
                "message": {"text": f"[{d['tool']}] {d['tier']} (risk={d['effective_score']}): {'; '.join(d['reasons'])}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "autonomy-gate", "version": "1.0.0"}}, "results": results}],
    }, indent=2)
