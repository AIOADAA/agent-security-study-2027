# Reproducibility appendix

Dohyeon Kim (AIOADAA) · Dept. of Information Security, Chosun University · [Author website](https://aioadaa.github.io/)

## What this archive establishes

This is a paper source and aggregate verification package. The numerical inputs are the author's reported study results. The checks below recompute the statistics that follow from the supplied counts. The archive contains no raw cases, scan inputs, votes, prompts, credentials, model transcripts or upstream manifest digests. The package alone cannot reproduce the original executions or establish how blinding was enforced.

## Verify the extracted files

Use Python 3.11 or later. The program and tests use the standard library, make no network requests and require no API access. In the extracted directory, run

```sh
python -B validate_paper.py
python -B -m unittest discover -s tests -v
```

The validator returns zero on success. A failure names the affected file or check without quoting suspicious text. Check a fresh extraction before editing. A text editor that changes line endings can change a digest. Re-extract the original if verification fails.

`MANIFEST_SHA256.json` maps six relative filenames to lowercase SHA-256 digests of their exact bytes. It excludes itself to avoid a recursive hash. The verifier requires a fixed inventory, rejects duplicate JSON keys and symlinks, and allows only narrowly defined local build products and interpreter caches. The manifest protects against accidental changes. Anyone able to replace the entire package could also replace its verifier. Use an independently trusted archive digest for provenance.

The privacy checks flag common credential patterns, contact details, unexpected bylines and unapproved name tokens. The tests exercise altered in-memory examples. These checks supplement review and cannot recognize all possible secrets or personal names. The bibliography names only the credited standards editors and organizations. The paper has one author.

## Compile the six-page paper

Run the following commands in the same directory after validation. They require a standard TeX installation with pdfLaTeX, BibTeX, the `ieeetr` bibliography style, the standard PostScript font packages and the LaTeX packages listed in the source. No shell escape, generated figure files, custom class or external image assets are needed.

```sh
pdflatex -no-shell-escape -interaction=nonstopmode -halt-on-error PAPER_DRAFT_V2.tex
bibtex PAPER_DRAFT_V2
pdflatex -no-shell-escape -interaction=nonstopmode -halt-on-error PAPER_DRAFT_V2.tex
pdflatex -no-shell-escape -interaction=nonstopmode -halt-on-error PAPER_DRAFT_V2.tex
python -B validate_paper.py --check-build
```

The last command checks the final pdfLaTeX log for six pages and unresolved references, the BibTeX log for warnings, the compiled bibliography for the expected keys, and the PDF signature. It does not invoke TeX. Use a fresh directory to avoid stale products. Inspect the PDF after any change to fonts, margins, engine or template.

The source uses the standard `article` class in a two-column, 10-point, US Letter IEEE-style layout. Tables use Roman numerals and the figure is drawn in TeX. The bibliography contains only dated MCP specification sections, RFCs and a stable Unicode standard. No venue-specific rights block, publication identifier or conference affiliation has been assumed. If a workshop requires its own class or anonymous submission, apply its instructions and recheck pagination and metadata.

## Experimental boundaries

| Evaluation | Unit | What an independent rerun would need |
| --- | --- | --- |
| Longitudinal scan | Scan unit and finding | Input snapshot, unit definitions, scanner revisions, inclusion policy, file coverage and per-unit decisions |
| Blind model triage | Sampled item and three ratings | Stratum frame, draw procedure, blinding protocol, prompt and rating rubric, model settings, vote matrix and binary mapping |
| Dual-key audit | Candidate and verification decision | Source revisions, candidate-to-line mapping, rejection and deduplication rules, verifier decisions and request accounting |
| Paired holdout | One positive and one matched control | Original frozen SHA manifest and corpus, suite versions, execution settings, decision aggregation rule and predictions keyed to opaque pairs |

For a new replication, preserve the original holdout outside the development workspace. Have the evaluator check its original manifest before and after scoring. Freeze the suite-level decision rule and exclusions before revealing results. Keep benchmark inputs and case identifiers out of development feedback. These are recommended replication procedures. The archive contains no independent audit trail of the original separation.

## Reported observations

### Engineering inventory

All eight repositories are public, MIT-licensed and zero-dependency. Seven have green CI. A dash denotes an unreported field. Keep subtests, test functions, benchmark records and checks separate.

| Repository | Release | Reported checks | Additional evidence |
| --- | --- | --- | --- |
| skill-audit-guard | v4.8.0 | 404 passed + 15 subtests | Ruff 0 |
| mcp-runtime-guard | v0.6.0 | 286 passed + 112 subtests | Ruff 0 |
| agent-audit-kit | v2.2.0 | 177 passed | Ruff 0 |
| mcp-redteam-bench | v2.4.0 | 54 core + 140 bench_v23 + 97 holdout100_v24 tests | Core 120/120, F1=1.0 |
| mcp-guard-action | — | 132 unittest | Ruff 0 |
| safe-game-compressor | v1.1.0 | 107 core + 127 profiler | Windows and Ubuntu CI |
| agent-security-study-2027 | — | 14 pytest | SHA-256 manifests |
| AIOADAA.github.io | — | 113 Node tests | — |

### Longitudinal scan

The common denominator is 1,340 units with 0 errors. The 884,011 combined stars belong to the sampled repositories. They do not measure tool adoption.

| Scanner | Findings | Security BLOCK | Share of units |
| --- | ---: | ---: | ---: |
| v4.3 | 2,010 | 208 | 15.5% |
| v4.4 | 1,966 | 199 | 14.9% |
| v4.6 | 1,951 | 179 | 13.4% |
| v4.7 | 1,238 | 159 | 11.9% |

- Findings changed by −36.5% from v4.6 to v4.7. Security BLOCK changed by −23.6% from v4.3 to v4.7. Divide each difference by the earlier count in that comparison.
- Default PASS moved from 11 to 14. Intermediate values were unreported. The scan recorded `unreadable-or-unsupported=261` and 0 binary aborts.
- Coverage expanded to 316 web and markup files. This added +2 `SAG-TAINT-002` hits and +1,572 `unregistered-domain` hygiene hits (7,771 to 9,343). Keep hygiene counts separate from security findings.

### Stratified blind triage

**LLM-assisted proxy triage, not human ground truth.** The models were `gpt-6.3-astra`, `gpt-6.2-sol` and `gpt-6.1-terra`. Each comparable round returned 1,800/1,800 judgments, for 3,600/3,600 with 0 API errors. The binary decision is `review_worthy`. Majority requires at least two votes and includes unanimous selections.

| Measure | v4.6.0 | v4.7.0 |
| --- | ---: | ---: |
| Three-class Fleiss κ | 0.6113 | 0.5905 |
| Binary Fleiss κ | 0.6933 | 0.6643 |
| Majority review | 26/600 | 29/600 |
| Rate | 4.33% | 4.83% |
| Wilson 95% interval | [3.0%, 6.3%] | [3.39%, 6.86%] |
| Unanimous review | 16/600 | 20/600 |
| Rate | 2.67% | 3.33% |
| Apparently benign | 534/600 | 504/600 |
| Rate | 89.0% | 84.0% |

For v4.7.0 the astra–terra pairwise κ was 0.8618, the `apparently_benign` interval was [80.85%, 86.72%] and `dynamic-execution` yielded 4/81 (4.94%). The change in majority rate was +0.50 percentage points. The two rounds need not consist of identical items.

For count `k` in `n` observations, set `p=k/n` and `z=1.95996398454`. The two Wilson limits are

```text
(p + z²/(2n) ± z sqrt(p(1-p)/n + z²/(4n²))) / (1 + z²/n)
```

The validator evaluates both limits and rounds only at presentation. The intervals describe the samples and make no correction for stratum weights or correlated observations. Recomputing Fleiss κ would require per-item category counts. The pairwise calculation additionally needs the individual raters' assignments. The verifier checks the reported coefficients as fixed inputs.

### Development audits

`gpt-6.3-astra` served as hunter and `gpt-6.2-sol` as line verifier. The two-model audit recorded 89/89 HTTP 200 responses, 694,671 tokens and 200 confirmed defects under that procedure. HTTP completion establishes neither verdict quality nor remediation.

| Audit wave | Confirmed | Cumulative |
| --- | ---: | ---: |
| W1 | 32 | 32 |
| W2 | 43 | 75 |
| W3 | 34 | 109 |
| W3b | 35 | 144 |
| W4 | 28 | 172 |
| W5 | 28 | 200 |

### Blind holdout

The clean-room upgrade used zero tuning on the untouched, frozen `holdout100_v24`. The 100 records comprise 50 positives and 50 matched controls in five families of 20. In the order `skill-audit-guard`, `mcp-runtime-guard`, `agent-audit-kit`, compare `v4.7.0/v0.5.0/v2.1.0` with `v4.8.0/v0.6.0/v2.2.0`.

| Measure | Before | After |
| --- | ---: | ---: |
| True positives (TP) | 18 | 21 |
| False positives (FP) | 13 | 13 |
| True negatives (TN) | 37 | 37 |
| False negatives (FN) | 32 | 29 |
| Precision | 58.1% | 61.8% |
| Recall | 36.0% | 42.0% |
| FPR | 26.0% | 26.0% |
| Strict successes | 5/50 | 8/50 |
| Strict success rate | 10.0% | 16.0% |

| Family | Before | After |
| --- | ---: | ---: |
| ast-taint | 0/10 | 1/10 |
| mcp-transport | 0/10 | 2/10 |
| path-config | — | 1/10 |
| tool-injection | — | 0/10 |
| unicode-spoof | — | 4/10 |
| All families | 5/50 | 8/50 |

The three omitted baseline cells sum to five. No individual value is inferred.

### Derived checks on matched outcomes

With one binary decision per record and `N` pairs, precision is `TP/(TP+FP)`, recall is `TP/N` and FPR is `FP/N`. A strict success `S` requires a flagged positive and an unflagged control in the same pair. The following partition uses no case-level inputs.

| Pair outcome | Calculation | Before | After |
| --- | --- | ---: | ---: |
| Positive only | S | 5 | 8 |
| Both flagged | B = TP − S | 13 | 13 |
| Control only | R = FP − B | 0 | 0 |
| Neither flagged | N − S − B − R | 32 | 29 |

The overlap of successes between runs is unknown. If it equals `h`, the gain count is `8−h` and the loss count is `5−h`. Their difference is always three. The aggregate data do not support a paired significance claim.

### Historical comparison only

The historical `mcp-redteam-bench v2.1.0` blind split has 130 records. These intervals are transcribed. The underlying class totals and interval procedure are outside this package.

| Measure | Estimate | Reported interval |
| --- | ---: | ---: |
| Precision | 60.0% | — |
| Recall | 24.0% | [14.3%, 37.4%] |
| FPR | 10.0% | [5.2%, 18.5%] |

Use this split for context only. Comparing detector versions requires the same evaluation set. The historical split, the v2.4.0 core and the frozen paired holdout must remain separate.
