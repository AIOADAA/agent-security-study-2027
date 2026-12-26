# Testing AI Agent and MCP Security Guards with Matched Controls

Dohyeon Kim (AIOADAA) · Dept. of Information Security, Chosun University · [Author website](https://aioadaa.github.io/)

**The upgraded suite flagged 21 positives, but it left the matching control unflagged in only 8 of those cases.** A maintainer looking only at recall would miss the distinction between flagging a risky input and distinguishing it from its legitimate counterpart.

## Primary comparison

The blind, zero-tuning evaluation used the same frozen `holdout100_v24` in both runs. Each of five families contributed ten positive–control pairs. The upgrade followed a clean-room process. A strict success means that only the positive was flagged.

| Metric | Before | After |
| --- | ---: | ---: |
| True positives | 18 | 21 |
| False positives | 13 | 13 |
| True negatives | 37 | 37 |
| False negatives | 32 | 29 |
| Precision | 58.1% | 61.8% |
| Recall | 36.0% | 42.0% |
| False-positive rate | 26.0% | 26.0% |
| Strict successes | 5/50 | 8/50 |
| Strict success rate | 10.0% | 16.0% |

The version triples are `v4.7.0/v0.5.0/v2.1.0` and `v4.8.0/v0.6.0/v2.2.0`, in scanner, runtime guard and audit kit order.

**What changed?** Strict successes increased by three pairs in aggregate. The `ast-taint` count rose from 0/10 to 1/10 and `mcp-transport` from 0/10 to 2/10. After the upgrade, `path-config` scored 1/10, `tool-injection` 0/10 and `unicode-spoof` 4/10. The last three baseline cells are unreported. Counts alone cannot identify individual regressions.

**What stayed hidden in the record totals?** Subtract strict successes from true positives to count pairs where both members were flagged. That yields 13 before and 13 after. In each run this accounts for every false alarm. The guard flagged neither member in 32 pairs before and 29 after. These are derived counts, conditional on one binary decision per record.

## Evidence that answers different questions

- **Release scans.** Across 1,340 units with 0 errors, findings fell from 1,951 to 1,238 in the last step (36.5%). Security BLOCK counts fell from 208 to 159 across the full series (23.6%). Broader web and markup coverage also added 1,572 domain hygiene hits. The 884,011 combined stars belong to the sampled repositories. They provide no evidence of tool adoption.
- **LLM-assisted proxy triage, not human ground truth.** The three models completed 3,600/3,600 judgments with 0 API errors. Majority review rose from 26/600 (4.33%) to 29/600 (4.83%), a change of +0.50 percentage points. Agreement reflects model voting. These samples cannot establish scanner precision.
- **Code audits.** The hunter and line verifier confirmed 200 defects under the two-model procedure. The count does not establish that a person verified them or that all were fixed.
- **Benchmark scope.** The core result of 120/120 and F1=1.0 belongs to `mcp-redteam-bench v2.4.0`. The historical blind split of 130 records and the current matched holdout are distinct evaluations.

## Reading and verification

The paper presents the repository snapshot on page 2, scan and triage tables on page 3, and the paired analysis on page 4. Page 5 separates audit results from benchmark performance. Page 6 covers threats to validity, reproducibility and the conclusion.

Run `python -B validate_paper.py` and `python -B -m unittest discover -s tests -v` in the extracted directory. See [the appendix](REPRODUCIBILITY_APPENDIX.md) for the build sequence, all reported values and the evidence required for an independent rerun. The local checks verify the publication package and aggregate arithmetic. They do not replay the experiments.
