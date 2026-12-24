# Case-Level Ablation Diff Report (`v4.3.0` → `v4.4.0`)

- **Corpus:** 8 public repos · 1340 units · 4308 files
- **Security-signal findings:** `2010` → `1966` (`-44`, `-2.2%`)
- **Security-signal BLOCK units:** `208` → `199` (`-9`, `-4.3%`)
- **Security-signal PASS units:** `1086` → `1092` (`+6`)
- **Rule-delta reconciliation:** `sum(rule_deltas) = -44` vs aggregate `-44` (✅ EXACT MATCH)

> **Validity Warning:** Aggregate reductions cannot prove removed alerts were false positives. Population recall across all unflagged units remains unknown. Use `--blind-export` to generate a verdict-stripped file for independent manual review.

## Rule-Level Deltas (Full CSV Reconciliation)

| Rule | v4.3.0 Hits | v4.4.0 Hits | Delta | v4.3.0 Units | v4.4.0 Units | Severity Shift |
|---|---:|---:|---:|---:|---:|---|
| `cross-file-kill-chain` | 45 | 42 | -3 | 45 | 42 | BLOCK |
| `dynamic-execution` | 537 | 542 | +5 | 63 | 58 | BLOCK |
| `hardcoded-secret` | 99 | 55 | -44 | 32 | 18 | BLOCK |
| `remote-shell` | 11 | 10 | -1 | 7 | 6 | BLOCK |
| `reveal` | 25 | 24 | -1 | 21 | 20 | BLOCK |
| `ssrf-internal-network` | 3 | 3 | +0 | 1 | 1 | BLOCK → WARN |
| **Total** | — | — | **-44** | — | — | Reconciled against `by_rule_v430.csv` & `by_rule.csv` |

## Fixed-Version Policy Sensitivity (Policy Filtering vs Engine Changes)

Separates the effect of excluding hygiene rules (`unregistered-domain`, `license-review`) on a **fixed** scanner version from the `v4.3.0 → v4.4.0` engine changes.

| Configuration | Findings | BLOCK Units | WARN Units | PASS Units | BLOCK Rate |
|---|---:|---:|---:|---:|---:|
| v4.3.0 default (incl. hygiene) | 11,191 | 829 | 500 | 11 | 61.9% |
| v4.3.0 filtered (security-signal only) | 2,010 | 208 | 46 | 1,086 | 15.5% |
| v4.4.0 default (incl. hygiene) | 11,147 | 829 | 500 | 11 | 61.9% |
| v4.4.0 filtered (security-signal only) | 1,966 | 199 | 49 | 1,092 | 14.9% |

## Retained Known Controls (Must Remain BLOCK)

| Control Case | Retained BLOCK |
|---|---|
| anthropics/skills with_server.py shell=True | ✅ True |
| obra/superpowers server.cjs cp.exec | ✅ True |
| obra/superpowers stop-server.sh rm -rf | ✅ True |
| anthropics/skills docx extractall | ✅ True |

## Manual Audit Pool (`top_findings_audit.json`, `30` sampled records)

Review these records **blind** (without displaying scanner severity/verdict) before claiming precision or false-positive rates.

