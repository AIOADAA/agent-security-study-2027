# Blind Review 30 — LLM-Assisted Second-Pass Summary (`gpt-6.2-sol`)

> **Validity Disclosure:** This adjudication was performed by an LLM (`gpt-6.2-sol`, via Chonnam National University gateway) reading verdict-stripped snippets from [`blind_review_30.jsonl`](blind_review_30.jsonl) **without** scanner rule names or severities. It is **NOT** independent human ground truth and must NOT be cited as corpus-wide precision or false-positive rate.

## Distribution (`n = 30` cases, [`blind_review_30_gpt62sol.jsonl`](blind_review_30_gpt62sol.jsonl))

| Label | Count | Share |
|---|---:|---:|
| `apparently_benign` | 18 | 60.0% |
| `review_worthy` | 9 | 30.0% |
| `uncertain` | 3 | 10.0% |
| **Total** | **30** | **100.0%** |

## Key Observations
- **High-confidence `review_worthy` cases:** `BLIND-003` (env command + JSON-encoded URL passed to shell), `BLIND-004` (unvalidated recursive delete), `BLIND-019` (untrusted archive `extractall`), `BLIND-023` (shell interpretation enabled), `BLIND-029` (redirection overwriting existing settings), `BLIND-030` (host IPC namespace + unlocked memory).
- **Recurring `apparently_benign` modes:** redacted auth examples, YAML frontmatter delimiters (`---`), documentation warnings against infinite loops, pricing/routing prose, and test fixtures with escaped bidi controls.
- **Next step for academic submission:** Have at least one human security reviewer independently label the same verdict-stripped `blind_review_30.jsonl` file and report Cohen's κ agreement against this LLM-assisted pass.
