"""Integrity tests for the v4.6.0 longitudinal ablation and n=300 3-model blind review."""
from __future__ import annotations

import json
from pathlib import Path

RESULTS = Path(__file__).resolve().parents[1] / "results"


def test_v460_ablation_and_blind_300_summary():
    s460 = json.loads((RESULTS / "summary_v460.json").read_text(encoding="utf-8"))
    assert s460["scanner_version"] == "4.6.0"
    assert s460["rules_count"] == 74
    assert s460["units_scanned"] == 1340
    assert s460["repos_scanned"] == 8

    kappa = json.loads((RESULTS / "inter_rater_kappa_300.json").read_text(encoding="utf-8"))
    assert kappa["n_total"] == 300
    assert kappa["n_clean"] >= 270
    assert -1.0 <= kappa["fleiss_three_class"]["kappa"] <= 1.0
    assert -1.0 <= kappa["fleiss_binary_review_worthy"]["kappa"] <= 1.0
    total_maj = sum(v["count"] for v in kappa["majority_consensus"].values())
    assert total_maj == kappa["n_clean"]
    assert len(kappa["pairwise_cohen"]) == 3
    assert kappa["rule_count"] >= 30
