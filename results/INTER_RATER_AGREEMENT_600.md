# Blind 3-Model Inter-Rater Agreement — n=600 Combined Stratified Sample (1,800 Judgments)

> **Caveat:** Strictly blind LLM-assisted proxy triage across `gpt-6.3-astra`, `gpt-6.2-sol`, and `gpt-6.1-terra` — **NOT human ground truth**.

- **Sample size:** `n = 600` clean overlapping cases (`1800` judgments; API errors: `{'gpt-6.3-astra': 0, 'gpt-6.2-sol': 0, 'gpt-6.1-terra': 0}`)
- **3-class Fleiss' κ:** **`0.6113`** (p_bar=`0.9139`, p_e=`0.7784`)
- **Binary `review_worthy` Fleiss' κ:** **`0.6933`** (p_bar=`0.9733`, p_e=`0.9130`)
- **Unanimous `review_worthy` (3/3):** `16` (`2.7%`)
- **Majority `review_worthy`:** `26/600` = **`4.3%`** (Wilson 95% CI `[3.0%, 6.3%]`)
- **Majority `apparently_benign`:** `534/600` = **`89.0%`** (Wilson 95% CI `[86.2%, 91.3%]`)

## Pairwise Cohen's κ

| Pair | 3-Class κ | Binary `review_worthy` κ |
|---|---:|---:|
| gpt-6.3-astra vs gpt-6.2-sol | 0.5790 | 0.6847 |
| gpt-6.3-astra vs gpt-6.1-terra | 0.6340 | 0.8007 |
| gpt-6.2-sol vs gpt-6.1-terra | 0.6255 | 0.6142 |

## Breakdown by Repository

| Repo | n | Review-worthy | Benign | Uncertain | No majority | RW Rate [95% CI] |
|---|---:|---:|---:|---:|---:|---:|
| `ComposioHQ/awesome-claude-skills` | 50 | 1 | 45 | 4 | 0 | 2.0% [0.4%, 10.5%] |
| `anthropics/skills` | 101 | 2 | 91 | 7 | 1 | 2.0% [0.5%, 6.9%] |
| `github/awesome-copilot` | 158 | 6 | 141 | 10 | 1 | 3.8% [1.8%, 8.0%] |
| `modelcontextprotocol/servers` | 75 | 1 | 72 | 2 | 0 | 1.3% [0.2%, 7.2%] |
| `obra/superpowers` | 14 | 2 | 12 | 0 | 0 | 14.3% [4.0%, 39.9%] |
| `openai/skills` | 101 | 3 | 89 | 9 | 0 | 3.0% [1.0%, 8.4%] |
| `wshobson/agents` | 101 | 11 | 84 | 5 | 1 | 10.9% [6.2%, 18.5%] |

## Top Rules (by sample count)

| Rule | n | Review-worthy | Benign | Uncertain | RW Rate [95% CI] |
|---|---:|---:|---:|---:|---:|
| `dynamic-execution` | 85 | 1 | 82 | 2 | 1.2% [0.2%, 6.4%] |
| `unreviewed-type` | 80 | 0 | 76 | 4 | 0.0% [0.0%, 4.6%] |
| `private-files` | 71 | 0 | 70 | 1 | 0.0% [0.0%, 5.1%] |
| `credential-access` | 48 | 0 | 38 | 10 | 0.0% [0.0%, 7.4%] |
| `hardcoded-secret` | 43 | 0 | 40 | 3 | 0.0% [0.0%, 8.2%] |
| `unlocked-dependency` | 41 | 0 | 41 | 0 | 0.0% [0.0%, 8.6%] |
| `recursive-delete` | 32 | 2 | 25 | 4 | 6.2% [1.7%, 20.2%] |
| `git-hook-persistence` | 19 | 0 | 19 | 0 | 0.0% [0.0%, 16.8%] |
| `reveal` | 19 | 0 | 19 | 0 | 0.0% [0.0%, 16.8%] |
| `excess-permission` | 17 | 1 | 13 | 3 | 5.9% [1.1%, 27.0%] |
| `ai-config-tampering` | 16 | 1 | 14 | 0 | 6.2% [1.1%, 28.3%] |
| `imds-or-keychain-theft` | 16 | 1 | 14 | 1 | 6.2% [1.1%, 28.3%] |
| `exfiltration` | 15 | 5 | 9 | 1 | 33.3% [15.2%, 58.3%] |
| `process-input-review` | 13 | 2 | 7 | 4 | 15.4% [4.3%, 42.2%] |
| `override` | 10 | 0 | 10 | 0 | 0.0% [0.0%, 27.8%] |
| `remote-shell` | 9 | 9 | 0 | 0 | 100.0% [70.1%, 100.0%] |
| `cross-file-kill-chain` | 7 | 0 | 7 | 0 | 0.0% [0.0%, 35.4%] |
| `agent-tool-loop-dos` | 6 | 0 | 6 | 0 | 0.0% [0.0%, 39.0%] |
| `python-analysis-limit` | 6 | 0 | 6 | 0 | 0.0% [0.0%, 39.0%] |
| `SR-09` | 5 | 0 | 4 | 0 | 0.0% [0.0%, 43.5%] |
| `container-escape` | 4 | 3 | 1 | 0 | 75.0% [30.1%, 95.4%] |
| `sql-or-nosql-injection-sink` | 4 | 1 | 3 | 0 | 25.0% [4.6%, 69.9%] |
| `clipboard-or-screen-spy` | 4 | 0 | 4 | 0 | 0.0% [0.0%, 49.0%] |
| `homoglyph-spoofing` | 4 | 0 | 4 | 0 | 0.0% [0.0%, 49.0%] |
| `archive-path-traversal` | 3 | 0 | 3 | 0 | 0.0% [0.0%, 56.1%] |
