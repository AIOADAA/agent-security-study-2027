from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import compute_fleiss_100 as cf  # noqa: E402


def test_fleiss_kappa_perfect_agreement():
    ratings = [
        ["apparently_benign", "apparently_benign", "apparently_benign"],
        ["review_worthy", "review_worthy", "review_worthy"],
        ["uncertain", "uncertain", "uncertain"],
        ["apparently_benign", "apparently_benign", "apparently_benign"],
    ]
    res = cf.fleiss_kappa(ratings, cf.LABELS)
    assert res["kappa"] == 1.0
    assert res["p_bar"] == 1.0


def test_fleiss_kappa_mixed_exact():
    # 4 items, 3 raters, 2 classes:
    # item1: [A,A,A] -> p_i = 1
    # item2: [A,A,B] -> p_i = (4+1-3)/6 = 1/3
    # item3: [B,B,A] -> p_i = 1/3
    # item4: [B,B,B] -> p_i = 1
    # p_bar = (1 + 1/3 + 1/3 + 1)/4 = 2/3, p_e = 0.5^2 + 0.5^2 = 0.5 -> kappa = 1/3
    ratings = [["A", "A", "A"], ["A", "A", "B"], ["B", "B", "A"], ["B", "B", "B"]]
    res = cf.fleiss_kappa(ratings, ("A", "B"))
    assert abs(res["p_bar"] - 0.6667) < 0.001
    assert abs(res["p_e"] - 0.5) < 0.001
    assert abs(res["kappa"] - 0.3333) < 0.001


def test_wilson_ci_bounds():
    ci0 = cf.wilson_ci(0, 100)
    assert ci0["p"] == 0.0 and ci0["low"] == 0.0 and 0.03 < ci0["high"] < 0.05
    ci50 = cf.wilson_ci(50, 100)
    assert ci50["p"] == 0.5 and 0.40 < ci50["low"] < 0.41 and 0.59 < ci50["high"] < 0.60
    ci_empty = cf.wilson_ci(0, 0)
    assert ci_empty == {"p": 0.0, "low": 0.0, "high": 0.0}
