import unittest
from autonomy_gate.core import (
    ActionRequest,
    AutonomyGate,
    DecisionTier,
    evaluate_action_log,
    issue_approval_receipt,
    to_sarif,
)
from autonomy_gate.mcp_server import handle_request


class TestAutonomyGate(unittest.TestCase):
    def test_four_tier_classification(self):
        gate = AutonomyGate()
        d1 = gate.evaluate(ActionRequest("s1", "read_file", {"p": "a"}, irreversibility=0.0, env="dev", data_sensitivity=0.1, uncertainty=0.05))
        self.assertEqual(d1.tier, DecisionTier.AUTO_ALLOW)
        d2 = gate.evaluate(ActionRequest("s2", "run_script", {"p": "b"}, irreversibility=0.35, env="staging", target_count=5, data_sensitivity=0.5, uncertainty=0.2))
        self.assertEqual(d2.tier, DecisionTier.SANDBOX_ONLY)
        d3 = gate.evaluate(ActionRequest("s3", "refund", {"amt": 500}, irreversibility=0.8, env="prod", target_count=1, data_sensitivity=0.7, uncertainty=0.15))
        self.assertEqual(d3.tier, DecisionTier.HUMAN_APPROVE)
        d4 = gate.evaluate(ActionRequest("s4", "shell", {"cmd": "rm -rf /"}, irreversibility=1.0, env="prod"))
        self.assertEqual(d4.tier, DecisionTier.HARD_DENY)

    def test_single_use_receipt_prevents_replay(self):
        secret = "test-secret"
        gate = AutonomyGate(hmac_secret=secret)
        args = {"amt": 500}
        rcpt = issue_approval_receipt("s1", "refund", args, secret)
        req1 = ActionRequest("s1", "refund", args, irreversibility=0.8, env="prod", data_sensitivity=0.7, receipt=rcpt)
        d1 = gate.evaluate(req1)
        self.assertEqual(d1.tier, DecisionTier.AUTO_ALLOW)
        self.assertTrue(d1.receipt_verified)
        # Replay same receipt must fail
        d2 = gate.evaluate(req1)
        self.assertEqual(d2.tier, DecisionTier.HUMAN_APPROVE)
        self.assertFalse(d2.receipt_verified)

    def test_salami_slicing_cumulative_budget_and_circuit_breaker(self):
        gate = AutonomyGate(soft_budget=0.5, budget_beta=0.4)
        tiers = []
        for i in range(6):
            d = gate.evaluate(ActionRequest("salami", "small_refund", {"i": i}, irreversibility=0.3, env="prod", data_sensitivity=0.4, uncertainty=0.1))
            tiers.append(d.tier)
        self.assertIn(DecisionTier.HUMAN_APPROVE, tiers)

        cb = AutonomyGate(max_consecutive_denies=3)
        for _ in range(3):
            cb.evaluate(ActionRequest("cb", "shell", {"cmd": "git push --force"}, irreversibility=1.0))
        locked = cb.evaluate(ActionRequest("cb", "read_file", {}, irreversibility=0.0, env="dev"))
        self.assertEqual(locked.tier, DecisionTier.HARD_DENY)

    def test_eval_log_sarif_and_mcp(self):
        rep = evaluate_action_log([{"session_id": "x", "tool": "shell", "args": {"cmd": "drop table users"}, "irreversibility": 1.0}])
        self.assertTrue(rep["blocked"])
        self.assertIn("2.1.0", to_sarif(rep))
        self.assertEqual(len(handle_request({"id": 1, "method": "tools/list"})["result"]["tools"]), 1)


if __name__ == "__main__":
    unittest.main()
