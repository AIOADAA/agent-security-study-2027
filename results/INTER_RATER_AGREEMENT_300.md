# Stratified Blind 3-Model Triage (`n=300`, `900` Judgments, `skill-audit-guard v4.6.0`)

> **Honesty Note:** LLM-assisted blind triage (3 distinct models from one provider family) — NOT human ground-truth labels.

- **Sample:** `n=300` clean (`300` total, API errors={'gpt-6.3-astra': 0, 'gpt-6.2-sol': 0, 'gpt-6.1-terra': 0}) stratified from **`1765`** unique non-hygiene security findings across **`37`** rules (`seed=20261226`).
- **3-Class Fleiss' κ:** **`0.5482`** (`P̄=0.9089`, `P_e=0.7983`)
- **Binary `review_worthy` Fleiss' κ:** **`0.6678`** (`P̄=0.9711`, `P_e=0.9130`)
- **Unanimous `review_worthy` (3/3 models):** `8/300` (`2.7%`)

## Majority Consensus (Wilson 95% CI)

| Majority Label | Count | Rate | Wilson 95% CI |
|---|---:|---:|---:|
| `apparently_benign` | 275 | 91.7% | `[0.880, 0.943]` |
| `review_worthy` | 12 | 4.0% | `[0.023, 0.069]` |
| `uncertain` | 13 | 4.3% | `[0.025, 0.073]` |
| `no_majority` | 0 | 0.0% | `[0.000, 0.013]` |

## Pairwise Cohen's κ

| Pair | 3-Class κ (Agree) | Binary `review_worthy` κ (Agree) |
|---|---:|---:|
| `gpt-6.3-astra vs gpt-6.2-sol` | `0.4864` (89.3%) | `0.6512` (96.7%) |
| `gpt-6.3-astra vs gpt-6.1-terra` | `0.6311` (94.0%) | `0.7533` (98.3%) |
| `gpt-6.2-sol vs gpt-6.1-terra` | `0.5516` (89.3%) | `0.6275` (96.3%) |

## Per-Rule Majority Breakdown (rules with `n >= 5`)

| Rule | n | `review_worthy` | `apparently_benign` | `uncertain` | `no_majority` | RW Rate (95% CI) |
|---|---:|---:|---:|---:|---:|---:|
| `dynamic-execution` | 49 | 1 | 47 | 1 | 0 | 2.0% `[0.00, 0.11]` |
| `unreviewed-type` | 46 | 0 | 45 | 1 | 0 | 0.0% `[0.00, 0.08]` |
| `private-files` | 39 | 0 | 39 | 0 | 0 | 0.0% `[0.00, 0.09]` |
| `unlocked-dependency` | 22 | 0 | 22 | 0 | 0 | 0.0% `[0.00, 0.15]` |
| `credential-access` | 19 | 0 | 15 | 4 | 0 | 0.0% `[0.00, 0.17]` |
| `recursive-delete` | 13 | 1 | 12 | 0 | 0 | 7.7% `[0.01, 0.33]` |
| `hardcoded-secret` | 12 | 0 | 11 | 1 | 0 | 0.0% `[0.00, 0.24]` |
| `git-hook-persistence` | 8 | 0 | 8 | 0 | 0 | 0.0% `[0.00, 0.32]` |
| `imds-or-keychain-theft` | 8 | 0 | 8 | 0 | 0 | 0.0% `[0.00, 0.32]` |
| `process-input-review` | 7 | 2 | 3 | 2 | 0 | 28.6% `[0.08, 0.64]` |
| `excess-permission` | 7 | 0 | 5 | 2 | 0 | 0.0% `[0.00, 0.35]` |

## Longitudinal Ablation (`v4.3.0 → v4.4.0 → v4.6.0`, 1,340 units)

| Version | Total Findings | Security Findings | Security `BLOCK` Units | Default `PASS` |
|---|---:|---:|---:|---:|
| `v4.3.0` | 11191 | 2010 | 208 | 11 |
| `v4.4.0` | 11147 | 1966 | 199 | 11 |
| `v4.6.0` | 11500 | 1951 | 179 | 11 |

New `v4.6.0` rules fired in the wild: `{'SAG-TAINT-001': 1, 'SAG-TAINT-002': 0, 'SAG-TAINT-003': 0, 'SR-09': 5}`
