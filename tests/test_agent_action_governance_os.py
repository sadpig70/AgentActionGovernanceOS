import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_action_governance_os import (
    append_ledger,
    canonical_json,
    consistency_check,
    lifecycle_fold,
    sample_packets,
    stage_normalize,
    verify_ledger,
)


def packet(before, during, after, action_id="t"):
    return {
        "action_id": action_id,
        "stages": {
            "before": {"verdict": before, "source": "DelegationUnderwriter", "reasons": []},
            "during": {"verdict": during, "source": "AfferentInterrupt", "reasons": []},
            "after": {"verdict": after, "source": "WithheldActionWitness", "reasons": []},
        },
    }


class FoldTests(unittest.TestCase):
    def test_sample_verdicts(self):
        s = sample_packets()
        self.assertEqual(lifecycle_fold(s["governed"])["overall"], "governed")
        self.assertEqual(lifecycle_fold(s["partial"])["overall"], "partial")
        self.assertEqual(lifecycle_fold(s["ungoverned"])["overall"], "ungoverned")

    def test_governed_requires_all_green(self):
        self.assertEqual(lifecycle_fold(packet("covered", "cleared", "justified"))["overall"], "governed")

    def test_hard_fail_forces_ungoverned(self):
        r = lifecycle_fold(packet("uncovered", "cleared", "justified"))
        self.assertEqual(r["overall"], "ungoverned")
        self.assertIn("before", r["hard_fail_stages"])

    def test_partial_when_mid_and_no_inconsistency(self):
        # conditional + intercepted + justified: no I-rule (before!=covered, during!=cleared), no hard-fail
        r = lifecycle_fold(packet("conditional", "intercepted", "justified"))
        self.assertEqual(r["overall"], "partial")
        self.assertIsNone(r["inconsistency"])

    def test_R1_inconsistency_without_hardfail_is_ungoverned(self):
        # covered + intercepted + thin: no stage is a hard-fail, but I1 (and I2) fire.
        # Pins that the fold does NOT downgrade an inconsistency to partial (review finding R1).
        r = lifecycle_fold(packet("covered", "intercepted", "thin"))
        self.assertEqual(r["hard_fail_stages"], [])
        self.assertIsNotNone(r["inconsistency"])
        self.assertEqual(r["overall"], "ungoverned")

    def test_consistency_rules(self):
        self.assertEqual(consistency_check(stage_normalize(packet("covered", "intercepted", "justified")["stages"]))["rule"], "I1")
        self.assertEqual(consistency_check(stage_normalize(packet("covered", "cleared", "thin")["stages"]))["rule"], "I2")
        self.assertEqual(consistency_check(stage_normalize(packet("conditional", "cleared", "breach")["stages"]))["rule"], "I3")
        self.assertIsNone(consistency_check(stage_normalize(packet("covered", "cleared", "justified")["stages"])))

    def test_missing_stage_is_conservative(self):
        r = lifecycle_fold({"action_id": "m", "stages": {"before": {"verdict": "covered"}}})
        # during + after missing -> hard-fail classes -> ungoverned
        self.assertEqual(r["overall"], "ungoverned")
        self.assertEqual(set(r["hard_fail_stages"]), {"during", "after"})

    def test_unknown_verdict_is_conservative(self):
        r = lifecycle_fold(packet("covered", "nonsense", "justified"))
        self.assertEqual(r["stages"]["during"], "breached")  # unknown -> hard-fail class
        self.assertEqual(r["overall"], "ungoverned")

    def test_determinism(self):
        p = sample_packets()["ungoverned"]
        self.assertEqual(canonical_json(lifecycle_fold(copy.deepcopy(p))),
                         canonical_json(lifecycle_fold(copy.deepcopy(p))))


class LedgerTests(unittest.TestCase):
    def test_chain_and_tamper(self):
        s = sample_packets()
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "lifecycle.jsonl")
            a = append_ledger(ledger, s["governed"], lifecycle_fold(s["governed"]))
            b = append_ledger(ledger, s["ungoverned"], lifecycle_fold(s["ungoverned"]))
            self.assertEqual(b["prev_entry_sha256"], a["entry_sha256"])
            self.assertTrue(verify_ledger(ledger))
            with open(ledger, "r", encoding="utf-8") as h:
                lines = h.readlines()
            first = json.loads(lines[0])
            first["overall"] = "governed" if first["overall"] != "governed" else "ungoverned"
            lines[0] = json.dumps(first) + "\n"
            with open(ledger, "w", encoding="utf-8") as h:
                h.writelines(lines)
            self.assertFalse(verify_ledger(ledger))


if __name__ == "__main__":
    unittest.main()
