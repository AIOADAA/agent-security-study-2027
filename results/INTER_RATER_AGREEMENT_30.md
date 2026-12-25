# Dual-Model Blind Review Inter-Rater Agreement (`n=30`)

> **Validity Note:** LLM-assisted dual-model blind review (gpt-6.2-sol vs gpt-6.3-astra). NOT human ground truth.

| Metric | Observed (`p_o`) | Expected (`p_e`) | Cohen's κ | Agreements |
|---|---:|---:|---:|---:|
| **3-class (`apparently_benign` / `review_worthy` / `uncertain`)** | `0.9000` | `0.5100` | **`0.7959`** | `27/30` |
| **Binary (`review_worthy` vs other)** | `1.0000` | `0.5800` | **`1.0000`** | `30/30` |

## Label Distributions
- **`gpt-6.2-sol`:** `{'apparently_benign': 18, 'review_worthy': 9, 'uncertain': 3}`
- **`gpt-6.3-astra`:** `{'apparently_benign': 21, 'review_worthy': 9}`

## 3×3 Confusion Matrix (Rows: `gpt-6.2-sol`, Cols: `gpt-6.3-astra`)

| `gpt-6.2-sol` \ `gpt-6.3-astra` | `apparently_benign` | `review_worthy` | `uncertain` |
|---|---:|---:|---:|
| `apparently_benign` | 18 | 0 | 0 |
| `review_worthy` | 0 | 9 | 0 |
| `uncertain` | 3 | 0 | 0 |

## Disagreements (3)

- **`BLIND-015`:** `sol=uncertain` vs `astra=apparently_benign` — Describes token-bearing dotenv output, but the excerpt does not show how that output is stored or protected. // The comment documents environment variable names without exposing credentials or executing any operation.
- **`BLIND-017`:** `sol=uncertain` vs `astra=apparently_benign` — Warns about Git configuration invoking programs, but the allowed commands are not visible in the excerpt. // The visible text warns about Git configuration executing programs and restricts command usage as a precaution.
- **`BLIND-024`:** `sol=uncertain` vs `astra=apparently_benign` — A partial comment mentions a possible retry loop, but shows neither the retry logic nor its safeguards. // The line is a documentation comment describing a potential infinite loop, not executable code.
