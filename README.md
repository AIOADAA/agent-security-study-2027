# State of AI Agent & MCP Ecosystem Security 2027

Empirical, **static-only, non-executing** security study of **8 flagship public AI agent skill, plugin, cursor-rule, and MCP repositories** (**884,011 stars** in `v4.3.0` baseline / **884,082 stars** in `v4.4.0` calibrated snapshot, **1,340 units**, **4,308 files**).

- **Author:** Dohyeon Kim (`@AIOADAA`) · Dept. of Information Security, Chosun University · Gwangju Information Security Support Center Director's Award (2026 Honam Regional Information Security Hackathon, Team `0xDEADBEEF`, Nov 2026)
- **Scanner:** [`skill-audit-guard v4.8.0`](https://github.com/AIOADAA/skill-audit-guard) (74 rules, MIT, `405+15` tests, clean-room `{C,S,U}` AST taint + Ruff 0)
- **Runtime Companion:** [`mcp-runtime-guard v0.6.0`](https://github.com/AIOADAA/mcp-runtime-guard) (MIT, `287+112` tests, 85-case adversarial stdio benchmark + HTTP/1.1/SSE guard)
- **Config Auditor:** [`agent-audit-kit v2.2.0`](https://github.com/AIOADAA/agent-audit-kit) (MIT, OWASP `ASI01–ASI10`, 178 tests)
- **Reports & Live Explorer:** [English (`REPORT_EN.md`)](REPORT_EN.md) · [한국어 (`REPORT_KO.md`)](REPORT_KO.md) · [Paper Draft V2 Summary](docs/PAPER_DRAFT_V2_SUMMARY.md) · [Paper Draft V2 LaTeX](docs/PAPER_DRAFT_V2.tex) · [Reproducibility Appendix](docs/REPRODUCIBILITY_APPENDIX.md) · [Interactive Paired Results](https://aioadaa.github.io/research/empirical-study-2027/#paired-results)

## Headline Results (Static Study)

| Metric | `v4.3.0` Baseline | `v4.4.0` Calibrated |
|---|---:|---:|
| Flagship Repositories Audited | 8 | 8 |
| Combined GitHub Stars | 884,011 | 884,082 |
| Auditable Units / Files Scanned | 1,340 / 4,308 | 1,340 / 4,308 |
| Security-Signal Findings | 2,010 | **1,966 (-2.2%)** |
| Security-Signal `BLOCK` Units | 208 (15.5%) | **199 (14.9%)** |
| `hardcoded-secret` Matches / Units | 99 / 32 | **55 / 18 (-44.4%)** |
| Confirmed True Positives Retained | 4 / 4 | **4 / 4 (100%)** |

## Longitudinal Follow-Up (v4.7.0 Calibration · Blind Proxy Triage · v4.8.0 Clean-Room Holdout)

| Study Track | Metric | Result |
|---|---|---|
| Closed-loop calibration (`v4.3.0 → v4.7.0`, same 1,340 units) | Security findings / `BLOCK` units | `1,951 → 1,238 (-36.5%)` / `208 → 159 (-23.6%)` |
| Blind 3-model proxy triage (`3,600` cumulative judgments) | `v4.6.0` (`n=600`) vs `v4.7.0` (`n=600`) | 3-class `κ=0.6113` vs `κ=0.5905` (binary `κ=0.6643`, review-worthy `4.3% → 4.8%`) — *LLM-assisted proxy triage, not human ground truth* |
| Dual-key adversarial code audits (`Waves 1–6`) | Confirmed defects patched | **`220`** confirmed defects (`93/93 HTTP 200`) |
| Untouched blind `holdout100_v24` (`v4.7/v0.5/v2.1 → v4.8/v0.6/v2.2`) | Matched pairs / TP / FP / Prec / Rec / FPR | `5/50 → 8/50` · `TP 18 → 21` · `FP 13 → 13` (0 added FP) · `Prec 58.1% → 61.8%` · `Rec 36.0% → 42.0%` · `FPR 26.0%` |

## Companion Runtime Benchmark (85 Synthetic stdio Cases)

| Metric | `mcp-runtime-guard v0.2.0` | `mcp-runtime-guard v0.3.0` |
|---|---:|---:|
| Expected-Block Cases (`deny`) | 52 / 55 (0/3 Base64 secrets) | **55 / 55 (100%)** |
| Benign Controls False-Blocked | 6 / 30 (20.0%) | **0 / 30 (0.0%)** |
| Proxy Latency Delta (32B / 4KB p50) | 0.161 ms / 0.364 ms | **0.173 ms / 0.409 ms** |
| Determinism / Errors | 85/85 · 0 errors | **85/85 · 0 errors** |

## Reproduce

```bash
python scripts/run_study.py
pytest tests/
```

Third-party repositories are shallow-cloned into `_corpus_cache/` (git-ignored) and **never executed**.

## Files

- `scripts/run_study.py` — Reproducible clone + unit discovery + static audit + aggregation pipeline
- `data/corpus_manifest.json` — Exact commit SHAs, stars, unit caps, and excluded link-only indices
- `results/summary.json`, `results/by_repo.csv`, `results/by_rule.csv`, `results/by_standard.csv`
- `results/top_findings_audit.json` — 30 sanitized `BLOCK` samples for manual precision/FP review
- `tests/test_study_pipeline.py` — Unit discovery, redaction, and output-integrity tests
