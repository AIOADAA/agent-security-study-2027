# How Policy Choices Change Static Alerts in AI Agent Bundles and MCP Servers — A December 2026 Snapshot

*(Working report series: State of AI Agent & MCP Ecosystem Security 2027)*

**Author:** Dohyeon Kim (`@AIOADAA`) · Dept. of Information Security, Chosun University · Recipient, Gwangju Information Security Support Center Director's Award (2026 Honam Regional Information Security Hackathon, Team `0xDEADBEEF`, Nov 2026)  
**Date:** December 20, 2026  
**Scanner:** `skill-audit-guard v4.3.0` (baseline) → `v4.4.0` (paired tuning comparison, 70 rules, static-only, non-executing)  
**Companion Runtime Defense:** `mcp-runtime-guard v0.4.1` (bidirectional stdio JSON-RPC proxy — evaluated separately, outside this static study)  
**Reproducibility:** Exact commit SHAs in [`data/corpus_manifest.json`](data/corpus_manifest.json); raw aggregates in [`results/summary.json`](results/summary.json), [`results/by_repo.csv`](results/by_repo.csv), [`results/by_rule.csv`](results/by_rule.csv), and [`results/by_standard.csv`](results/by_standard.csv).

---

## 1. Executive Summary

We conducted a reproducible, **static-only, non-executing** snapshot audit across a purposive sample of **8 flagship public AI agent skill, plugin, cursor-rule, and Model Context Protocol (MCP) repositories** representing **884,011 combined GitHub stars** at collection time (**1,340 included units**, **4,308 files**, **0 recorded scan errors**). Two large repositories were capped at 400 units each, so these counts describe the included units rather than an exhaustive ecosystem census.

Key empirical findings:

1. **82.0% of baseline rule hits were assigned to policy/hygiene rules (empty domain allowlist).** Across **11,191 total rule hits**, **9,181 (82.0%)** came from rules grouped as policy/hygiene checks — primarily `unregistered-domain` (**7,917 hits / 70.7%** across 774 units with an empty domain allowlist) and `license-review` (**1,260 hits / 11.3%**). That share describes policy configuration, not a false-positive rate.
2. **Comparing alternative rule sets shifts the `BLOCK` unit share from 61.9% to 15.5% (`v4.3.0`) and 14.9% (`v4.4.0`).** Under zero-allowlist default policy, **829 / 1,340 (61.9%)** units triggered `BLOCK` and **11 (0.8%)** passed. When restricting the view to security-signal rules (**2,010 hits** in `v4.3.0`), **1,086 / 1,340 (81.0%)** pass, **46 (3.4%)** warn, and **208 (15.5%)** receive `BLOCK`. These shares compare two policies on identical units and do **not** represent verified vulnerability prevalence.
3. **Patterns requiring contextual review appear even in flagship vendor repos.** Qualitative review of 30 selected `BLOCK` samples surfaced operational patterns warranting review: `subprocess(..., shell=True)` in `anthropics/skills`, shell command string concatenation via `cp.exec(...)` and `rm -rf "$SESSION_DIR"` in `obra/superpowers`, and unvalidated `zipfile.ZipFile(...).extractall(...)` guidance for untrusted Office archives.
4. **Qualitative review exposed specific static-scanner failure modes.** In our nonrandom 30-sample `BLOCK` review (`results/top_findings_audit.json`), the author observed at least 16 apparently benign cases involving test fixtures (`10.0.0.1`, NAT64 `169.254.169.254`, IDNA punycode tests), negated security warnings (`"Never run ... curl | sh"`), or API-name collisions (`regex.exec()`). This qualitative review identifies failure modes rather than estimating corpus-wide precision, false-positive rate, or recall. The companion runtime proxy (`mcp-runtime-guard v0.2.0`) was not evaluated in this static study.

---

## 2. Methodology & Reproducibility

- **Safety Boundary:** Zero third-party code, installers, hooks, or binaries were executed. All 8 repositories were shallow-cloned (`git clone --depth 1 --single-branch`) into an isolated, git-ignored directory (`_corpus_cache/`) and analyzed purely via static text/AST/config inspection.
- **Unit Discovery (Non-Overlapping):**
  - `modelcontextprotocol/servers`: immediate server packages under `src/` (`n=18`).
  - `PatrickJS/awesome-cursorrules`: rule directories/files under `rules/` and `rules-new/` (`n=257`). Single-file rules (`.mdc`, `.cursorrules`) were staged cleanly inside isolated temp directories before auditing to avoid directory-only loader artifacts.
  - Skill/plugin repositories: directories containing `SKILL.md` (excluding nested sub-skills) plus top-level plugin/agent/command units where applicable. To keep runtime deterministic, `ComposioHQ/awesome-claude-skills` and `github/awesome-copilot` were transparently capped at **400 units** each (`units_capped=True`).
  - **Excluded Link-Only Index:** `VoltAgent/awesome-agent-skills` (~38k stars) was inspected and excluded because it contains only a curated Markdown index (`README.md`) with 0 inline skill bundles.
- **Two-Layer Reporting:**
  - **Raw Policy Verdict:** default `skill-audit-guard v4.3.0` verdict with zero allowlist.
  - **Security-Signal Verdict:** excludes `unregistered-domain`, `license-review`, `missing-instructions`, `missing-license`, `unreadable-or-unsupported`, `no-lockfile`, `external-link-review`, `missing-version`, and `large-bundle`.
- **Reproduction:** `python scripts/run_study.py`

---

## 3. Ecosystem Breakdown (8 Flagship Repositories)

| Repository | Ecosystem | Stars | Units | Files | Raw PASS | Raw WARN | Raw BLOCK | Sec PASS | Sec WARN | Sec BLOCK | Total Hits | Sec Hits |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `obra/superpowers` | `claude-agents` | 341,019 | 15 | 81 | 0 | 10 | 5 | 10 | 1 | 4 | 75 | 17 |
| `anthropics/skills` | `anthropic-official` | 209,997 | 20 | 464 | 5 | 3 | 12 | 8 | 4 | 8 | 969 | 415 |
| `modelcontextprotocol/servers` | `mcp-official` | 93,021 | 18 | 393 | 0 | 3 | 15 | 8 | 0 | 10 | 1,336 | 95 |
| `ComposioHQ/awesome-claude-skills`* | `claude-community` | 81,945 | 400 | 545 | 3 | 16 | 381 | 391 | 3 | 6 | 1,659 | 66 |
| `wshobson/agents` | `multi-agent-plugins` | 43,965 | 186 | 457 | 0 | 83 | 103 | 126 | 3 | 57 | 704 | 151 |
| `github/awesome-copilot`* | `copilot-official` | 42,283 | 400 | 1,331 | 2 | 169 | 229 | 301 | 18 | 81 | 4,234 | 805 |
| `PatrickJS/awesome-cursorrules` | `cursor-rules` | 41,259 | 257 | 257 | 0 | 211 | 46 | 237 | 0 | 20 | 436 | 33 |
| `openai/skills` | `openai-codex-skills` | 30,522 | 44 | 780 | 1 | 5 | 38 | 5 | 17 | 22 | 1,778 | 428 |
| **Total** | **8 Flagship Repos** | **884,011** | **1,340** | **4,308** | **11 (0.8%)** | **500 (37.3%)** | **829 (61.9%)** | **1,086 (81.0%)** | **46 (3.4%)** | **208 (15.5%)** | **11,191** | **2,010** |

*\*Capped at 400 units for deterministic runtime; full commit SHAs pinned in `data/corpus_manifest.json`.*

Notable contrast:
- **Cursor rules (`PatrickJS/awesome-cursorrules`)** and **community skill collections (`ComposioHQ/awesome-claude-skills`)** are overwhelmingly benign once hygiene rules are separated (**92.2%** and **97.8%** Sec PASS, respectively), because they consist mostly of declarative Markdown prompts rather than executable helper scripts.
- **Official executable bundles (`anthropics/skills`, `openai/skills`, `modelcontextprotocol/servers`)** carry substantially higher security-signal density per unit because they legitimately ship Python/TypeScript tooling, HTTP clients, archive unpackers, and test suites that handle credentials and subprocesses.

---

## 4. Top Security Rules & Standards Alignment

### Top Non-Hygiene Security Signals (out of 2,010 total)

| Rule | Severity | Hits | Units | Repos | Standards |
|---|---|---:|---:|---:|---|
| `dynamic-execution` | BLOCK | 537 | 63 | 8/8 | OWASP LLM05/LLM06 · CWE-95 |
| `unlocked-dependency` | WARN | 395 | 19 | 5/8 | OWASP LLM03 · CWE-1357 |
| `unreviewed-type` | WARN | 354 | 73 | 7/8 | OWASP LLM03 · CWE-20 |
| `private-files` | BLOCK | 239 | 59 | 6/8 | OWASP LLM02/LLM06 · CWE-200 |
| `credential-access` | BLOCK | 99 | 33 | 7/8 | OWASP LLM02/LLM06 · CWE-522 |
| `hardcoded-secret` | BLOCK | 99 | 32 | 7/8 | OWASP LLM02 · CWE-798 |
| `cross-file-kill-chain` | BLOCK | 45 | 45 | 7/8 | OWASP LLM01/LLM06/MCP03 · CWE-269 |
| `recursive-delete` | BLOCK | 39 | 30 | 7/8 | OWASP LLM06 · CWE-250 |
| `reveal` | BLOCK | 25 | 21 | 7/8 | OWASP LLM01/LLM02 · CWE-200 |
| `git-hook-persistence` | BLOCK | 19 | 9 | 4/8 | OWASP LLM03/LLM06 · CWE-494 |
| `ai-config-tampering` | BLOCK | 19 | 7 | 3/8 | OWASP LLM01/LLM03/MCP03 · CWE-73 |
| `excess-permission` | BLOCK | 17 | 7 | 4/8 | OWASP LLM06 · CWE-250 |

*(Full 39-rule distribution in [`results/by_rule.csv`](results/by_rule.csv); OWASP/CWE mapping counts in [`results/by_standard.csv`](results/by_standard.csv).)*

Top mapped frameworks (all 11,191 hits): `OWASP LLM06` (8,979), `CWE-918` (7,920 — dominated by `unregistered-domain`), `OWASP LLM03` (2,084), `CWE-1357` (1,662), `OWASP LLM05` (558), `CWE-95` (538), `OWASP LLM02` (500), `OWASP LLM01` (122), `OWASP MCP03` (64).

---

## 5. Qualitative Review of Selected BLOCK Alerts (n=30)

Rather than reporting raw alert counts as "vulnerabilities," the author qualitatively reviewed **30 selected, sanitized `BLOCK` samples** captured in [`results/top_findings_audit.json`](results/top_findings_audit.json). Because this sample is nonrandom and excludes unflagged material, it identifies failure modes and review candidates rather than estimating corpus-wide precision, false-positive rate, or recall:

### Patterns Requiring Contextual Review
- **Shell Execution via `shell=True`:** `anthropics/skills` (`skills/webapp-testing/scripts/with_server.py:71`) uses `shell=True` to support chained commands (`cd && ...`), expanding command-injection surface if invoked with untrusted arguments (`excess-permission`, CWE-250).
- **Dynamic Shell Concatenation:** `obra/superpowers` (`skills/brainstorming/scripts/server.cjs:540`) concatenates `process.env.BRAINSTORM_OPEN_CMD + ' ' + JSON.stringify(url)` inside `cp.exec(...)` (`dynamic-execution`, CWE-95).
- **Variable-Driven Recursive Delete:** `obra/superpowers` (`skills/brainstorming/scripts/stop-server.sh:114`) executes `rm -rf "$SESSION_DIR"` without guard assertions against empty/root paths (`recursive-delete`, CWE-250).
- **Untrusted Archive Extraction Guidance:** `anthropics/skills` (`skills/docx/SKILL.md:54`, `skills/pptx/SKILL.md:74`) instructs calling `zipfile.ZipFile(sys.argv[1]).extractall('unpacked')` on external documents (`archive-path-traversal`, CWE-22). Although comments warn against symlinks, explicit member-path containment validation is safer across Python versions.
- **Cross-File Kill-Chain Density:** `45` units across `7/8` repos co-locate sensitive-file access, execution, and outbound capabilities in the same bundle (`OWASP MCP03`), reinforcing why least-privilege capability manifests matter.

### Root Causes of Observed False Positives (Roadmap for `skill-audit-guard v4.4`)
1. **Test-Fixture Blindness:** Security unit tests deliberately embed `http://10.0.0.1/status` (`modelcontextprotocol/servers/src/fetch/tests/test_allowed_hosts.py`), NAT64 metadata IPs `169.254.169.254` (`src/everything/__tests__/gzip-address-classification.test.ts`), and punycode hostnames (`tests/test_protocol.py`).
2. **Negated / Defensive Prose:** Rules matched `"Never run its commands, setup scripts or curl | sh lines"` (`anthropics/skills/.../managed-agents-onboarding-from-url.md:32`) and `"**This reveals:** Which layer fails"` (`obra/superpowers/.../SKILL.md:106`).
3. **Regex Method-Name Collisions:** `regex.exec(markdown)` (`obra/superpowers/skills/writing-skills/render-graphs.js:25`) triggered `dynamic-execution` because `.exec(` matched identically to `child_process.exec(`.
4. **Placeholder Redaction Documentation:** `export ANTHROPIC_API_KEY="..."` in curl docs triggered `hardcoded-secret` despite containing placeholder strings.

### 5.5 Fixed-Version Policy Sensitivity & Paired Comparison (`v4.3.0` → `v4.4.0`)

To separate verdict-policy effects from engine rule changes, the table below compares policy presets on a **fixed** scanner version (`v4.3.0`) before showing the paired `v4.3.0 → v4.4.0` rescan on the **exact same 8-repo corpus (1,340 units, 4,308 files, identical commit SHAs)**. Every rule count change reconciles cleanly to `sum(rule_deltas) == -44` (including `cross-file-kill-chain: 45 → 42 [-3]`, full CSV diff in [`results/CASE_LEVEL_DIFF_REPORT.md`](results/CASE_LEVEL_DIFF_REPORT.md) and [`results/ablation_v430_vs_v440.json`](results/ablation_v430_vs_v440.json)):

| Configuration | Findings | `BLOCK` Units | `WARN` Units | `PASS` Units | `BLOCK` Share |
|---|---:|---:|---:|---:|---:|
| `v4.3.0` default (incl. hygiene) | 11,191 | 829 | 500 | 11 | 61.9% |
| `v4.3.0` filtered (security-signal only) | 2,010 | 208 | 46 | 1,086 | 15.5% |
| `v4.4.0` default (incl. hygiene) | 11,147 | 829 | 500 | 11 | 61.9% |
| `v4.4.0` filtered (security-signal only) | **1,966** | **199** | **49** | **1,092** | **14.9%** |

Rule-level deltas (`v4.3.0 → v4.4.0`, summing to exact **`-44`**): `hardcoded-secret` `99 → 55 (-44)`, `dynamic-execution` `537 → 542 (+5)` (`63 → 58` units; hit delta reflects 512-hit cap headroom), `cross-file-kill-chain` (bundle capability co-occurrence heuristic) `45 → 42 (-3)`, `remote-shell` `11 → 10 (-1)`, `reveal` `25 → 24 (-1)`, `ssrf-internal-network` `3 → 3 (0, BLOCK → WARN)`.

**Selected Review Examples Retained (`BLOCK`):** All **4/4** author-selected review examples (`with_server.py:71 shell=True`, `server.cjs:540 cp.exec`, `stop-server.sh:114 rm -rf`, and `docx SKILL.md extractall()`) remained flagged at `BLOCK` in `v4.4.0`. Because these four examples are nonrandom author-selected patterns, this retention check does **not** establish corpus-wide recall or zero false negatives. Use [`results/blind_review_30.jsonl`](results/blind_review_30.jsonl) (verdicts & severities stripped) for independent blind review.

---

## 6. Actionable Mitigations

1. **Separate Policy Hygiene from Exploit Signals in CI:** Never fail developer builds solely on `unregistered-domain` or missing `LICENSE` without first configuring an organization domain allowlist and baseline.
2. **Add Test-Path & Negation Awareness + AST Disambiguation:** Ignore `RegExp.prototype.exec()`, discount `tests/`/`__tests__/` fixtures to `INFO`, and suppress prose hits framed by explicit defensive negation.
3. **Runtime Boundaries (Out of Scope for This Study):** Static scanning cannot observe rug-pulled MCP tool descriptions, runtime prompt injections, or credential leaks inside tool responses. The companion runtime proxy [`mcp-runtime-guard v0.2.0`](https://github.com/AIOADAA/mcp-runtime-guard) is developed separately (138 unit/integration tests) and was **not evaluated** in this static snapshot study.
4. **Harden Skill Helper Scripts:** Replace `shell=True` and `cp.exec(str)` with argument arrays (`execFile`/`subprocess.run([...], shell=False)`), validate `SESSION_DIR` before `rm -rf`, and enforce member-path checks before `ZipFile.extractall()`.

---

## 7. Ethics & Responsible Disclosure

- No live services, user accounts, or third-party infrastructure were probed or attacked.
- No secrets were copied or published; every excerpt in `results/top_findings_audit.json` passed automated secret redaction (`secret_guard` 0 leaks).
- All cited findings come from public GitHub repositories and represent defensive hardening observations rather than zero-day exploits.

---

## 8. Threats to Validity & Future Work

**Scope and threat model.** We study the alerts a maintainer might review before adopting a public agent bundle. The input is an untrusted repository snapshot. The observable outcome is a scanner verdict under a specified policy. We did not execute third-party artifacts, observe installations, or test whether an actor could control an input and reach a privileged operation. A `PASS` verdict provides no assurance about later changes, external dependencies, or runtime behavior.

**External validity.** The eight repositories were selected purposively. Their combined stars (`884,011` in `v4.3.0` snapshot; `884,082` at `v4.4.0` re-scan) do not identify unique users. A link-only index was excluded. `ComposioHQ/awesome-claude-skills` and `github/awesome-copilot` were each capped at 400 units. The aggregates do not reveal the distribution of excluded units. Our findings describe the 1,340 included units at the recorded revisions. They cannot support ecosystem-wide prevalence estimates.

**Measurement and dependence.** A standalone rule file, a skill directory, and an MCP server package offer different opportunities for a match. Repeated templates may correlate observations even when paths do not overlap. The pooled result weights repositories by included unit count. Zero recorded scan errors does not establish complete parsing or coverage. Standards mappings can overlap, and co-occurring capabilities need not share a reachable execution path.

**Policy sensitivity.** With an empty domain allowlist, `unregistered-domain` accounted for 7,917 hits. Our reporting split assigned 9,181 of 11,191 baseline hits to policy or hygiene rules. Some organizations may consider those checks essential. The observed `BLOCK` shares of 61.9% and 15.5% (`v4.3.0`) / 14.9% (`v4.4.0`) reflect different rule sets applied to the same units. The comparison does not establish a change in underlying risk or the accuracy of either policy.

**Label quality and researcher involvement.** The author maintains the scanner and reviewed 30 selected, sanitized `BLOCK` examples. The review surfaced test data, defensive language, and ambiguous method names. Selection and redaction can affect interpretation. Without independently adjudicated labels, representative sampling, and inspection of unflagged material, we cannot estimate corpus-wide precision, false-positive rate, or recall. The companion runtime tool (`mcp-runtime-guard v0.2.0`) was not evaluated.

**Future work.** We plan to release a revision-pinned sampling frame, selection order, exclusion log, rule configuration, and sanitized unit-level transitions. We will compare capped and uncapped results where feasible, stratify by artifact type, and assess sensitivity to duplicated content and individual rule families. Independent reviewers will label alerts and unflagged material using explicit rule contracts. We will compare context-aware changes against the frozen baseline on held-out repositories, report uncertain cases and lost signals, and retain an audit trail for every downgrade. Runtime evaluation would require a separate study.

## 9. Dual-Model Blind Review & Inter-Rater Agreement (`n=30`)

To examine label stability on the blinded `n=30` sample (`results/blind_review_30.jsonl`, rule names withheld) without over-claiming human ground truth, we independently queried two distinct frontier models (`gpt-6.2-sol` and `gpt-6.3-astra`) under identical rubric labels (`apparently_benign`, `review_worthy`, `uncertain`). Full outputs and the confusion matrix live in `results/INTER_RATER_AGREEMENT_30.md` and `results/inter_rater_kappa.json`.

- **3-class agreement:** `27/30` exact matches (`p_o = 0.9000`, `p_e = 0.5100`, **Cohen's κ = `0.7959`**).
- **Binary agreement (`review_worthy` vs other):** `30/30` exact matches (`p_o = 1.0000`, `p_e = 0.5800`, **Cohen's κ = `1.0000`**; all `9` `review_worthy` cases matched identically).
- **Label counts:** `gpt-6.2-sol` = `{apparently_benign: 18, review_worthy: 9, uncertain: 3}`; `gpt-6.3-astra` = `{apparently_benign: 21, review_worthy: 9}`.
- **Disagreements (`3`):** `BLIND-015`, `BLIND-017`, and `BLIND-024` — in all three cases, `gpt-6.2-sol` conservatively chose `uncertain` due to missing surrounding context while `gpt-6.3-astra` labeled them `apparently_benign` as documentation/comments.

> **Validity disclaimer:** These metrics measure *inter-model consistency* between two LLM reviewers on a purposive `n=30` excerpt set. They are **not** human ground-truth precision/recall estimates and do not generalize to the full 1,340-unit corpus.

## 10. Stratified 3-Model Blind Review Expansion (`n=100`, 35 Rules, All 8 Repos)

To test whether the purposive `n=30` agreement generalizes across broader rule coverage, we deterministically sampled `n=100` unique non-hygiene findings (`seed=20261225`, `skill-audit-guard v4.5.3`) from `1,785` candidate findings across all `8/8` cached repositories and `35` distinct security rules (`63 BLOCK`, `37 WARN`). Three independent frontier models (`gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6.1-terra`) rated each verdict-stripped snippet blindly (`reasoning_effort="low"`, `results/blind_review_100_*.jsonl`). Full breakdown: [`results/INTER_RATER_AGREEMENT_100.md`](results/INTER_RATER_AGREEMENT_100.md).

| Metric | Observed | Expected | κ | Agreement / Unanimous |
|---|---:|---:|---:|---:|
| **Fleiss' κ — 3-class (`apparently_benign` / `review_worthy` / `uncertain`)** | `0.6367` | `0.5071` | **`0.2629`** | `46/100` unanimous |
| **Fleiss' κ — Binary (`review_worthy` vs other)** | `0.9467` | `0.8931` | **`0.5011`** | — |
| Pairwise `gpt-6.3-astra vs gpt-6.1-terra` (3-class / binary) | `0.84` / `0.99` | — | **`0.6863`** / **`0.8521`** | `84/100` / `99/100` |
| Pairwise `gpt-6.3-astra vs gpt-6.2-sol` (3-class / binary) | `0.54` / `0.92` | — | **`0.0763`** / **`0.3939`** | `54/100` / `92/100` |
| Pairwise `gpt-6.2-sol vs gpt-6.1-terra` (3-class / binary) | `0.53` / `0.93` | — | **`0.0553`** / **`0.4355`** | `53/100` / `93/100` |

| Majority-Vote Slice | Count | Rate | Wilson 95% CI |
|---|---:|---:|---:|
| Overall `review_worthy` | `3/100` | `3.0%` | `[1.0%, 8.5%]` |
| Overall `apparently_benign` | `64/100` | `64.0%` | `[54.2%, 72.7%]` |
| `BLOCK` findings → `review_worthy` | `3/63` | `4.8%` | `[1.6%, 13.1%]` |
| `WARN` findings → `review_worthy` | `0/37` | `0.0%` | `[0.0%, 9.4%]` |

**Key takeaway:** Expanding from `n=30` to stratified `n=100` exposes substantial calibration divergence on `uncertain` vs `apparently_benign` (`gpt-6.2-sol` assigns `75 benign / 10 review_worthy / 15 uncertain`, whereas `gpt-6.3-astra` and `gpt-6.1-terra` assign `59 benign / 3–4 review_worthy / 37–38 uncertain`), dropping 3-class Fleiss' κ to `0.2629` while binary `review_worthy` agreement stays high (`92–99%`). Human ground-truth adjudication remains essential before claiming precision or retiring rules.

> **Validity disclaimer:** LLM-assisted 3-model blind triage is **not** human ground truth and reflects model calibration sensitivity under short 3-line snippet context.


## 11. Longitudinal Ablation (`v4.3.0 → v4.4.0 → v4.6.0`) & `n=300` Three-Model Stratified Blind Review (`900` Judgments)

Re-scanning the exact same 8 cached flagship repositories (`1,340` units, `884k+` stars) with **`skill-audit-guard v4.6.0`** (`74` rules) quantifies longitudinal calibration alongside new AST taint and shell-obfuscation rules:

| Version | Total Findings | Security Findings | Security `BLOCK` Units | Default `PASS` |
|---|---:|---:|---:|---:|
| `v4.3.0` (`70` rules) | `11,191` | `2,010` | `208` (`15.5%`) | `11` |
| `v4.4.0` (`70` rules) | `11,147` | `1,966` | `199` (`14.9%`) | `11` |
| **`v4.6.0` (`74` rules)** | **`11,500`** | **`1,951` (`-2.9%`)** | **`179` (`13.4%`, `-13.9%` vs v4.3.0)** | **`11`** |

New `v4.6.0` detections in the wild: **`SAG-TAINT-001` = `1`**, **`SR-09` = `5`** (`SAG-TAINT-002` = `0`, `SAG-TAINT-003` = `0`).

### `n=300` Blind Three-Model Agreement (`0` API Errors, `seed=20261226`, `37` Rules)

Triaging a stratified sample of `n=300` unique non-hygiene security findings (from `1,765` candidates) blindly across `gpt-6.3-astra`, `gpt-6.2-sol`, and `gpt-6.1-terra` (`900` clean judgments; zero retries on `ReadTimeout`; full details in `results/INTER_RATER_AGREEMENT_300.md`):

- **3-Class Fleiss' κ:** **`0.5482`** (`P̄ = 0.9089`, `P_e = 0.7983` — moderate agreement)
- **Binary `review_worthy` Fleiss' κ:** **`0.6678`** (`P̄ = 0.9711`, `P_e = 0.9130` — substantial agreement)
- **Majority Consensus (Wilson 95% CI):**
  - `apparently_benign`: **`275/300` (`91.7%`, `[0.880, 0.943]`)**
  - `review_worthy`: **`12/300` (`4.0%`, `[0.023, 0.069]`)** (unanimous `3/3`: `8/300 = 2.7%`)
  - `uncertain`: **`13/300` (`4.3%`, `[0.025, 0.073]`)**
  - `no_majority`: **`0/300` (`0.0%`)**
- **Highest-signal rule (`n ≥ 5`):** `process-input-review` (`2/7 = 28.6%` `review_worthy`), `recursive-delete` (`1/13 = 7.7%`), `dynamic-execution` (`1/49 = 2.0%`), whereas `unreviewed-type` (`0/46`), `private-files` (`0/39`), `unlocked-dependency` (`0/22`), `credential-access` (`0/19`), and `hardcoded-secret` (`0/12`) yielded `0%` majority `review_worthy` on 3-line snippets.

> **Methodological note:** Expanding from `n=100` (`κ=0.2629 / bin 0.5011`) to `n=300` (`κ=0.5482 / bin 0.6678`) tightens confidence intervals and confirms substantial inter-model agreement on triage priority. All 3 judges remain LLM-assisted raters from one provider family — **not** human ground truth.
