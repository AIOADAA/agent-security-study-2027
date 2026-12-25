# 3-Model Stratified Blind Review Inter-Rater Agreement (`n=100`)

> **Validity Note:** LLM-assisted 3-model blind review (gpt-6.3-astra, gpt-6.2-sol, gpt-6.1-terra) over stratified static findings. NOT human ground truth.
> **Scanner:** `skill-audit-guard v4.5.3` · **Seed:** `20261225` · **Repos:** `8/8` · **Distinct Rules:** `35`

## Fleiss' κ (All 3 Independent Models)

| Metric | Observed (`p̄`) | Expected (`p_e`) | Fleiss' κ | Unanimous |
|---|---:|---:|---:|---:|
| **3-class (`apparently_benign` / `review_worthy` / `uncertain`)** | `0.6367` | `0.5071` | **`0.2629`** | `46/100` |
| **Binary (`review_worthy` vs other)** | `0.9467` | `0.8931` | **`0.5011`** | — |

## Pairwise Cohen's κ

| Pair | 3-Class κ | 3-Class Agree | Binary κ | Binary Agree |
|---|---:|---:|---:|---:|
| `gpt-6.3-astra vs gpt-6.2-sol` | **`0.0763`** | `54/100` | **`0.3939`** | `92/100` |
| `gpt-6.3-astra vs gpt-6.1-terra` | **`0.6863`** | `84/100` | **`0.8521`** | `99/100` |
| `gpt-6.2-sol vs gpt-6.1-terra` | **`0.0553`** | `53/100` | **`0.4355`** | `93/100` |

## Majority Consensus & Wilson 95% Confidence Intervals

| Slice | Count | Rate | Wilson 95% CI |
|---|---:|---:|---:|
| Overall `review_worthy` | `3/100` | `3.0%` | `[1.0%, 8.5%]` |
| Overall `apparently_benign` | `64/100` | `64.0%` | `[54.2%, 72.7%]` |
| `BLOCK` findings → `review_worthy` | `3/63` | `4.8%` | `[1.6%, 13.1%]` |
| `WARN` findings → `review_worthy` | `0/37` | `0.0%` | `[0.0%, 9.4%]` |

## By Repository (Majority Vote)

| Repository | `review_worthy` | `apparently_benign` | `uncertain` | `no_majority` |
|---|---:|---:|---:|---:|
| `ComposioHQ/awesome-claude-skills` | 0 | 6 | 4 | 0 |
| `PatrickJS/awesome-cursorrules` | 1 | 4 | 3 | 0 |
| `anthropics/skills` | 0 | 7 | 3 | 1 |
| `github/awesome-copilot` | 1 | 16 | 6 | 0 |
| `modelcontextprotocol/servers` | 0 | 9 | 4 | 0 |
| `obra/superpowers` | 0 | 6 | 2 | 0 |
| `openai/skills` | 0 | 7 | 6 | 0 |
| `wshobson/agents` | 1 | 9 | 4 | 0 |

## Per-Rater Label Distributions

- **`gpt-6.3-astra`:** `{'apparently_benign': 59, 'review_worthy': 4, 'uncertain': 37}`
- **`gpt-6.2-sol`:** `{'apparently_benign': 75, 'review_worthy': 10, 'uncertain': 15}`
- **`gpt-6.1-terra`:** `{'apparently_benign': 59, 'uncertain': 38, 'review_worthy': 3}`
