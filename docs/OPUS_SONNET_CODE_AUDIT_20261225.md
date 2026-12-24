# School AI API Cross-Model Security Audit Status (`2026-12-25`)

Hostile security review of `mcp-runtime-guard v0.4.0` core logic (lines 1–600, zero secrets uploaded) was attempted from Oracle (`aihub-a1`) using configured authorized school gateway slots. No key values were printed, copied, or stored.

| Key Slot (Name Only) | Target Model | Result | Non-Secret Upstream Message |
|---|---|---|---|
| `CHONNAM_API_KEY` | `claude-opus-5-5` (`hello.timelyai.io`) | `HTTP 502` | `모델 공급사 연결에 실패했습니다. 관리자에게 문의해주세요.` |
| `CHONNAM_API_KEY_2` | `claude-opus-5-5` (`hello.timelyai.io`) | `HTTP 502` | `모델 공급사 연결에 실패했습니다. 관리자에게 문의해주세요.` |
| `CHOSUN_API_KEY_2` | `claude-sonnet-5-5` (`factchat-cloud.mindlogic.ai`) | `HTTP 402` | `{"detail":{"code":6002,"message":"활성 크레딧이 없습니다"}}` |
| `CHOSUN_API_KEY_3` | `claude-sonnet-5-5` (`factchat-cloud.mindlogic.ai`) | `HTTP 402` | `{"detail":{"code":6002,"message":"활성 크레딧이 없습니다"}}` |

Also verified in Oracle `bot_memory.sqlite3` (`external_credits`): `chosun_1`, `chosun_2`, `chosun_3` all report `0.0` remaining balance out of `15,000` quota.

## Implication
- Chosun FactChat keys are already exhausted (`0` credits remaining before Dec 31).
- Chonnam TimelyAI `claude-opus-5-5` endpoint is experiencing an upstream provider outage (`HTTP 502`) as of `2026-12-25 07:54 KST`.
- Cross-model adversarial review of `mcp-runtime-guard v0.4.0` is therefore running via **ChatGPT `6.3 Astra Extra High`** (`01_MCP_V040_ADVERSARIAL_SUITE.py` in `AGENT_SECURITY_2027_HEAVYWEIGHT_PACK.zip`), and local deterministic verification (`173 passed` in `mcp-runtime-guard`, `184 passed + 15 subtests` in `skill-audit-guard`) is already green.
