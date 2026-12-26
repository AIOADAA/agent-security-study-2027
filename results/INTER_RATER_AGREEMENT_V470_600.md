# Blind 3-Model Inter-Rater Agreement — `skill-audit-guard v4.7.0` Expanded (`n=600`, 1,800 Judgments)

> **Caveat:** Strictly blind LLM-assisted proxy triage across `gpt-6.3-astra`, `gpt-6.2-sol`, and `gpt-6.1-terra` — **NOT human ground truth**.

- **Sample size:** `n = 600` clean disjoint cases (`1,800` judgments; API errors: `{'gpt-6.3-astra': 0, 'gpt-6.2-sol': 0, 'gpt-6.1-terra': 0}`)
- **Cumulative study judgments (`v4.6 n=600` + `v4.7 n=600`):** **`3,600`**
- **3-class Fleiss' κ:** **`0.5905`** (p_bar=`0.8789`, p_e=`0.7042`)
- **Binary `review_worthy` Fleiss' κ:** **`0.6643`** (p_bar=`0.9644`, p_e=`0.8941`)
- **Unanimous `review_worthy` (3/3):** `20` (`3.3%`)
- **Majority `review_worthy`:** `29/600` = **`4.8%`** (Wilson 95% CI `[3.4%, 6.9%]`)
- **Majority `apparently_benign`:** `504/600` = **`84.0%`** (Wilson 95% CI `[80.8%, 86.7%]`)
- **vs `v4.6.0 n=600` (`4.3%`):** `+0.50 pp`

## Pairwise Cohen's κ

| Pair | 3-Class κ | Binary `review_worthy` κ |
|---|---:|---:|
| gpt-6.3-astra vs gpt-6.2-sol | 0.5178 | 0.5704 |
| gpt-6.3-astra vs gpt-6.1-terra | 0.6114 | 0.8618 |
| gpt-6.2-sol vs gpt-6.1-terra | 0.6408 | 0.6180 |

## Top Rules (by sample count)

| Rule | n | Review-worthy | Benign | Uncertain | RW Rate [95% CI] |
|---|---:|---:|---:|---:|---:|
| `dynamic-execution` | 81 | 4 | 71 | 6 | 4.9% [1.9%, 12.0%] |
| `credential-access` | 76 | 0 | 58 | 18 | 0.0% [0.0%, 4.8%] |
| `private-files` | 74 | 0 | 70 | 4 | 0.0% [0.0%, 4.9%] |
| `hardcoded-secret` | 55 | 0 | 52 | 3 | 0.0% [0.0%, 6.5%] |
| `unreviewed-type` | 44 | 0 | 33 | 11 | 0.0% [0.0%, 8.0%] |
| `recursive-delete` | 38 | 3 | 26 | 8 | 7.9% [2.7%, 20.8%] |
| `unlocked-dependency` | 38 | 0 | 38 | 0 | 0.0% [0.0%, 9.2%] |
| `reveal` | 22 | 0 | 22 | 0 | 0.0% [0.0%, 14.9%] |
| `ai-config-tampering` | 20 | 1 | 18 | 0 | 5.0% [0.9%, 23.6%] |
| `git-hook-persistence` | 20 | 0 | 20 | 0 | 0.0% [0.0%, 16.1%] |
| `excess-permission` | 17 | 0 | 13 | 4 | 0.0% [0.0%, 18.4%] |
| `exfiltration` | 15 | 5 | 9 | 0 | 33.3% [15.2%, 58.3%] |
| `imds-or-keychain-theft` | 11 | 0 | 11 | 0 | 0.0% [0.0%, 25.9%] |
| `process-input-review` | 10 | 2 | 5 | 3 | 20.0% [5.7%, 51.0%] |
| `override` | 10 | 1 | 9 | 0 | 10.0% [1.8%, 40.4%] |
| `remote-shell` | 9 | 9 | 0 | 0 | 100.0% [70.1%, 100.0%] |
| `agent-tool-loop-dos` | 7 | 0 | 7 | 0 | 0.0% [0.0%, 35.4%] |
| `cross-file-kill-chain` | 6 | 0 | 6 | 0 | 0.0% [0.0%, 39.0%] |
| `SR-09` | 5 | 0 | 4 | 1 | 0.0% [0.0%, 43.5%] |
| `python-analysis-limit` | 5 | 0 | 4 | 1 | 0.0% [0.0%, 43.5%] |
