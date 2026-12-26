# Blind 3-Model Inter-Rater Agreement — `skill-audit-guard v4.7.0` Post-Calibration (`n=300`, 900 Judgments)

> **Caveat:** Strictly blind LLM-assisted proxy triage across `gpt-6.3-astra`, `gpt-6.2-sol`, and `gpt-6.1-terra` — **NOT human ground truth**.

- **Sample size:** `n = 300` clean overlapping cases (`900` judgments; API errors: `{'gpt-6.3-astra': 0, 'gpt-6.2-sol': 0, 'gpt-6.1-terra': 0}`)
- **3-class Fleiss' κ:** **`0.6098`** (p_bar=`0.8800`, p_e=`0.6925`)
- **Binary `review_worthy` Fleiss' κ:** **`0.6636`** (p_bar=`0.9556`, p_e=`0.8679`)
- **Unanimous `review_worthy` (3/3):** `13` (`4.3%`)
- **Majority `review_worthy`:** `18/300` = **`6.0%`** (Wilson 95% CI `[3.8%, 9.3%]`)
- **Majority `apparently_benign`:** `252/300` = **`84.0%`** (Wilson 95% CI `[79.4%, 87.7%]`)
- **vs v4.6.0 `n=600` baseline (`4.3%`):** `+1.67 pp`

## Pairwise Cohen's κ

| Pair | 3-Class κ | Binary `review_worthy` κ |
|---|---:|---:|
| gpt-6.3-astra vs gpt-6.2-sol | 0.5738 | 0.5963 |
| gpt-6.3-astra vs gpt-6.1-terra | 0.6583 | 0.8019 |
| gpt-6.2-sol vs gpt-6.1-terra | 0.6062 | 0.6411 |

## Breakdown by Repository

| Repo | n | Review-worthy | Benign | Uncertain | No majority | RW Rate [95% CI] |
|---|---:|---:|---:|---:|---:|---:|
| `ComposioHQ/awesome-claude-skills` | 20 | 1 | 15 | 4 | 0 | 5.0% [0.9%, 23.6%] |
| `anthropics/skills` | 50 | 1 | 39 | 10 | 0 | 2.0% [0.4%, 10.5%] |
| `github/awesome-copilot` | 78 | 4 | 71 | 3 | 0 | 5.1% [2.0%, 12.5%] |
| `modelcontextprotocol/servers` | 27 | 0 | 27 | 0 | 0 | 0.0% [0.0%, 12.5%] |
| `obra/superpowers` | 11 | 2 | 7 | 2 | 0 | 18.2% [5.1%, 47.7%] |
| `openai/skills` | 57 | 3 | 48 | 5 | 1 | 5.3% [1.8%, 14.4%] |
| `wshobson/agents` | 57 | 7 | 45 | 2 | 3 | 12.3% [6.1%, 23.2%] |

## Top Rules (by sample count)

| Rule | n | Review-worthy | Benign | Uncertain | RW Rate [95% CI] |
|---|---:|---:|---:|---:|---:|
| `private-files` | 24 | 0 | 23 | 1 | 0.0% [0.0%, 13.8%] |
| `credential-access` | 23 | 0 | 19 | 4 | 0.0% [0.0%, 14.3%] |
| `hardcoded-secret` | 23 | 0 | 22 | 1 | 0.0% [0.0%, 14.3%] |
| `dynamic-execution` | 22 | 1 | 21 | 0 | 4.5% [0.8%, 21.8%] |
| `unreviewed-type` | 22 | 0 | 17 | 5 | 0.0% [0.0%, 14.9%] |
| `recursive-delete` | 20 | 1 | 16 | 2 | 5.0% [0.9%, 23.6%] |
| `unlocked-dependency` | 16 | 0 | 16 | 0 | 0.0% [0.0%, 19.4%] |
| `excess-permission` | 14 | 0 | 10 | 4 | 0.0% [0.0%, 21.5%] |
| `reveal` | 13 | 0 | 13 | 0 | 0.0% [0.0%, 22.8%] |
| `git-hook-persistence` | 12 | 0 | 12 | 0 | 0.0% [0.0%, 24.2%] |
| `exfiltration` | 11 | 2 | 8 | 0 | 18.2% [5.1%, 47.7%] |
| `process-input-review` | 10 | 2 | 5 | 3 | 20.0% [5.7%, 51.0%] |
| `ai-config-tampering` | 9 | 1 | 7 | 0 | 11.1% [2.0%, 43.5%] |
| `imds-or-keychain-theft` | 8 | 0 | 8 | 0 | 0.0% [0.0%, 32.4%] |
| `remote-shell` | 7 | 7 | 0 | 0 | 100.0% [64.6%, 100.0%] |
| `agent-tool-loop-dos` | 7 | 0 | 7 | 0 | 0.0% [0.0%, 35.4%] |
| `cross-file-kill-chain` | 6 | 0 | 6 | 0 | 0.0% [0.0%, 39.0%] |
| `override` | 6 | 0 | 6 | 0 | 0.0% [0.0%, 39.0%] |
| `SR-09` | 5 | 0 | 4 | 1 | 0.0% [0.0%, 43.5%] |
| `python-analysis-limit` | 5 | 0 | 4 | 1 | 0.0% [0.0%, 43.5%] |
| `container-escape` | 4 | 3 | 1 | 0 | 75.0% [30.1%, 95.4%] |
| `sql-or-nosql-injection-sink` | 4 | 1 | 3 | 0 | 25.0% [4.6%, 69.9%] |
| `clipboard-or-screen-spy` | 4 | 0 | 4 | 0 | 0.0% [0.0%, 49.0%] |
| `archive-path-traversal` | 3 | 0 | 3 | 0 | 0.0% [0.0%, 56.1%] |
| `dns-tunnel-exfil` | 3 | 0 | 3 | 0 | 0.0% [0.0%, 56.1%] |
