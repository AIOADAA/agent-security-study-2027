"""Unit tests for Cohen's kappa calculation and dual-model agreement artifact."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import compute_inter_rater_kappa as irk


class TestInterRaterKappa(unittest.TestCase):
    def test_perfect_agreement_kappa_is_one(self) -> None:
        pairs = [("apparently_benign", "apparently_benign"), ("review_worthy", "review_worthy")]
        res = irk.cohen_kappa(pairs, irk.LABELS)
        self.assertEqual(res["kappa"], 1.0)
        self.assertEqual(res["p_o"], 1.0)

    def test_chance_agreement_kappa_is_zero(self) -> None:
        pairs = [("a", "a"), ("a", "b"), ("b", "a"), ("b", "b")]
        res = irk.cohen_kappa(pairs, ("a", "b"))
        self.assertEqual(res["kappa"], 0.0)

    def test_saved_dual_model_kappa_artifact_is_consistent(self) -> None:
        p = ROOT / "results" / "inter_rater_kappa.json"
        if not p.is_file():
            self.skipTest("inter_rater_kappa.json not generated yet")
        d = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(d["n_cases"], 30)
        self.assertEqual(sum(d["gpt62sol_counts"].values()), 30)
        self.assertEqual(sum(d["gpt63astra_counts"].values()), 30)
        self.assertLessEqual(d["three_class"]["kappa"], 1.0)
        self.assertGreaterEqual(d["three_class"]["kappa"], -1.0)


if __name__ == "__main__":
    unittest.main()
