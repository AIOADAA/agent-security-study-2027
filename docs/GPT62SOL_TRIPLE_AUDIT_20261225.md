# Triple Hostile Security & Academic Audit (`gpt-6.2-sol`, `2026-12-25`)

Executed via authorized Chonnam National University gateway slots (`CHONNAM_API_KEY` & `CHONNAM_API_KEY_2`, model `gpt-6.2-sol`). Zero secret values were transmitted or recorded.

## Audit_A_mcp_runtime_guard (`CHONNAM_API_KEY` · `HTTP 200`)

1. **HIGH — A missing explicit policy file silently disables its restrictions.**  
   **Location:** `Policy.load`, `if path is not None and Path(path).exists():`  
   **Repro:** Call `Policy.load("/tmp/nonexistent-guard-policy.json")` with an absent file. It returns a default policy with no tool allowlist, blocklist, or rate limit instead of rejecting the configuration.  
   **Minimal fix:** Use defaults only when `path is None`. If a path was supplied, attempt to open it and reject missing or unreadable files.

2. **MEDIUM — Response redaction can produce a frame larger than `LIMIT`.**  
   **Location:** `process`, `data = encode(msg) + b"\n"` after `guard.route(...)`.  
   **Repro:** With request ID `1` pending for `tools/call` under the balanced profile, process a server result of `{"jsonrpc":"2.0","id":1,"result": "\u00ad" * 600_000}` (Python notation). The input is about 1.2 MB in UTF-8. Replacing each soft hyphen with `[HIDDEN]` makes the emitted frame exceed 4 MiB.  
   **Minimal fix:** Enforce `LIMIT` on the final serialized frame after all rewrites; reject oversized output through the normal deny path.

3. **MEDIUM — Rejected calls consume the call quota.**  
   **Location:** `Guard.route`, `self.call_times.append(now)` before the `arguments` type check and `sanitize(...)`.  
   **Repro:** Set `max_calls_per_minute=1` and register `echo` through discovery. Send `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":[]}}`. It is denied with `arguments`. Immediately retry with ID `2` and `"arguments":{}`; the otherwise valid call is denied with `rate_limit`.  
   **Minimal fix:** Append the timestamp only after argument validation and sanitization succeed.

4. **LOW — Literal percent sequences in ordinary text are rejected as malformed.**  
   **Location:** `canonical`, `unquote(s, errors="strict")`, called unconditionally by `sanitize`.  
   **Repro:** `sanitize({"text":"The byte is written as %FF."})` raises `UnicodeDecodeError`; `process` reports `malformed` even though the JSON string is valid.  
   **Minimal fix:** For free-text fields, retain percent escapes that do not decode as UTF-8 while continuing to inspect decodable text. Keep strict decoding for fields whose syntax requires it.

5. **LOW — Masked resource requests are reported as unmodified.**  
   **Location:** `Guard.route`, the `RESOURCE_READ` branch at `msg["params"] = clean`.  
   **Repro:** In `secret_mode="mask"`, route `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"demo:sk-example123"}}` from the client. The URI becomes `[REDACTED]`, but `route` returns `allow`.  
   **Minimal fix:** Set `action = "mask"` when replacing resource parameters, as the `tools/call` branch does.

---

## Audit_B_skill_audit_guard (`CHONNAM_API_KEY_2` · `HTTP 200`)

Six concrete false positives, ranked by impact. The examples are benign regression fixtures, not scanner-evasion or denial-of-service payloads.

| Severity | Function / rule | Synthetic input and observed defect | Minimal fix |
|---|---|---|---|
| MEDIUM | `inspect_js_ts` / `js-secret-egress` | `const token = process.env.API_TOKEN; fetch("https://example.invalid/health");` → `BLOCK` even though the request never uses `token`. The rule treats file-level co-occurrence as data flow. | Require a secret-derived value to reach a network-call argument before blocking. Treat co-occurrence alone as a warning. |
| MEDIUM | `inspect_js_ts` / `js-obfuscated-eval` | `const label = atob("T0s="); const result = eval("1 + 1");` → `BLOCK` for obfuscated evaluation even though the decoded value never reaches `eval`. | Require the decoded value to flow into the dynamic execution call. Report standalone `eval` separately if policy calls for it. |
| MEDIUM | `inspect_config` → `volume_root` / `mcp-root-mount` | `{"mcpServers":{"demo":{"command":"printf","args":["/"]}}}` → `BLOCK` even though `/` is a format string, not a mount source. | Check structured mount sources and values of recognized mount flags, not arbitrary arguments. |
| MEDIUM | `inspect_source` (JS branch) / `mcp-shell-input` | ``const help = "Syntax: new Function(";`` → `BLOCK` even though the match is inside a string literal. This regex alternative does not require a call or shell input. | Match executable syntax via a JS/TS parser. If function construction is independently prohibited, report it under a separate rule. |
| MEDIUM | `inspect_source` (JS branch) / `mcp-tool-poisoning` | `const server = new FastMCP("demo"); // description: "<IMPORTANT>"` → `BLOCK` even though the matched description is only a source comment. | Extract descriptions from parsed tool-registration arguments instead of searching raw source. |
| LOW | `inspect_shell` / `persistence-cron-service` (`PERSISTENCE_CRON_RE`) | `crontab -l` → `BLOCK` even though `-l` only lists the current crontab. | Remove `l` from the persistence alternatives. If listing is relevant to policy, report it separately as read-only enumeration. |

---

## Audit_C_reviewer2_paper (`CHONNAM_API_KEY` · `HTTP 200`)

## Reviewer #2 — Recommendation: Weak reject as submitted

The paper has a credible empirical result: **on the same 1,340 units, changing which rules count toward the verdict moves the `BLOCK` share from 61.9% to 15.5%.** That is a useful result for teams deciding whether to use static scanner output as a CI gate. It is not evidence that either policy is more accurate. The limitations section understands this distinction better than the executive summary and the version-comparison table do.

### 1. Claims to soften or remove

| Current claim | Reviewer assessment |
|---|---|
| **“Confirmed true positives retained,” “100%,” and “Zero recall loss”** | The four examples are selected, author-reviewed patterns, not an independently labeled set of vulnerabilities. The study does not establish input control, reachability, or impact. Replace with **“All four selected review examples remained flagged at `BLOCK`.”** Verify that the *same finding* retained its severity, not merely that the unit still blocked for another reason. |
| **“FP-calibrated ablation”** | This is a bundled version comparison, not a component-level ablation. It mixes match suppression, severity reassignment, and apparent hit-cap effects. Call it a **“paired comparison after scanner tuning”** unless you isolate the changes. Fewer alerts do not establish fewer false positives. |
| **“Overwhelmingly benign … because [the units] consist mostly of declarative Markdown”** | A high `PASS` share is not a benignity label, and artifact type is confounded with repository, bundle size, and scanner coverage. Say these collections had higher security-signal `PASS` shares under the tested configuration. Treat the explanation as a hypothesis. Likewise, replace “flagship” with explicit selection criteria and keep stars as descriptive metadata, not evidence of representativeness. |
| **“Cross-file kill-chain” and standards-alignment counts** | The reported measurement is bundle-level co-occurrence, not a reachable chain. Report **“45 units matched a capability co-occurrence heuristic.”** OWASP/CWE totals are counts of rule-to-taxonomy mappings, not verified weaknesses; the dominance of `unregistered-domain` in the CWE-918 total makes this distinction especially important. |

The qualitative examples are useful as cases for review, but tighten their factual language. `169.254.169.254` is an IPv4 link-local address; distinguish it from a NAT64-encoded test case if that is what the fixture represents. For `ZipFile.extractall()`, distinguish missing explicit validation in the guidance from demonstrated traversal under a pinned Python version. Rename “Root Causes of Observed False Positives” to “Contexts associated with apparently benign alerts” unless the cases are adjudicated against written rule contracts.

### 2. Methodology and reproducibility gaps

- **Corpus construction:** Commit SHAs identify repository snapshots, not the 1,340 included units. Publish the candidate inventory, discovery and precedence rules, deterministic ordering *before* each cap, exclusion reasons, and the final unit-to-file manifest. Explain how overlaps and repeated templates were handled, and state the collection date and source for each star count. A one-line reproduction command is not enough to reconstruct selection.
- **Measurement contract:** Pin both scanner commits, dependencies, and effective configs. Define a *hit*, deduplication and cap scope, severity aggregation, and exactly how filtered verdicts are recomputed. Justify the hygiene/security split rule by rule, especially why `no-lockfile` is excluded while `unlocked-dependency` is retained. Report skipped, unsupported, truncated, and parse-failed inputs separately; zero recorded scan errors is not a coverage measure.
- **Paired results:** The JSON gives marginals, not transitions. A net loss of nine `BLOCK` units does not establish that exactly nine units ceased blocking; some could have entered `BLOCK` while others left. Publish a unit-level transition matrix and matched finding additions, removals, and severity changes. The listed rule deltas sum to **−41**, but the aggregate is **−44**; account for the residual three hits or mark the list as partial and provide the full diff. For the **512-hit cap**, specify its scope and identify which matches were newly emitted rather than newly detected.
- **Qualitative labels:** Explain how the 30 examples were selected, what was sampled (findings or units), what context reviewers saw, and how “apparently benign,” “review-worthy,” and “uncertain” were distinguished. The scanner maintainer’s review is useful for discovering failure modes, but re-scanning the same corpus used to motivate the fixes is an in-sample tuning check. Test, lint, and benchmark pass counts are engineering checks, not independent validation of alert accuracy.

### 3. Strongest genuine contribution

Lead with the **within-corpus sensitivity of blocking decisions to the verdict policy**. At fixed scanner version (`v4.3.0`) and on fixed inputs, the zero-allowlist default blocked **829 units**, while the authors’ rule-filtered view blocked **208**. That contrast is much larger than the subsequent move from **208 to 199** under `v4.4.0`. The paper’s practical contribution is to show how much a scanner’s apparent review burden can depend on policy choices that disappear behind a single `BLOCK` count. The qualitative examples help explain why a reviewer needs context; they do not need to support a scanner-accuracy claim to be valuable.

### 4. Top four fixes before submission

1. **Rebuild the abstract and first results table around the fixed-version policy comparison.** Make scanner version and verdict policy separate columns. Add a declared nonempty allowlist scenario and show the effect of removing the domain rule alone versus removing all nine hygiene rules. This tests how much of the headline depends on the empty-allowlist default.
2. **Ship a pinned reproduction artifact now, not as future work.** Include the ordered sampling frame, exclusion log, unit/file manifest, scanner commits, effective configs, environment lockfile, and one command that regenerates the reported tables.
3. **Make the version comparison auditable.** Publish paired unit verdicts and finding diffs, reconcile the three-hit residual, and separate match suppression, severity downgrades, and cap effects. If feasible, toggle each change against the frozen baseline; otherwise, drop the word “ablation.”
4. **Match the validation to the claim.** For a descriptive paper, remove the precision and recall language and publish the selection protocol and a sanitized case ledger with uncertainty labels. If claiming improved accuracy, freeze the rules and obtain independent adjudication on a held-out, stratified sample that includes retained and suppressed alerts; include unflagged material under an explicit reference protocol if making a recall claim.

I would reconsider a revision that makes the paired policy result reproducible and keeps the conclusions at the level the study actually measures: **static alerts and verdicts, not vulnerabilities or scanner accuracy.**

---
