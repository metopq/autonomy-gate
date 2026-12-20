"""autonomy-gate: Deterministic risk-tiered autonomy engine for AI agents."""
from autonomy_gate.core import (
    DecisionTier,
    ActionRequest,
    GateDecision,
    AutonomyGate,
    issue_approval_receipt,
    verify_approval_receipt,
    evaluate_action_log,
    to_markdown,
    to_sarif,
)

__version__ = "1.0.0"
__all__ = [
    "DecisionTier",
    "ActionRequest",
    "GateDecision",
    "AutonomyGate",
    "issue_approval_receipt",
    "verify_approval_receipt",
    "evaluate_action_log",
    "to_markdown",
    "to_sarif",
]
