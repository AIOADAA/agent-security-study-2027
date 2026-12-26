"""Run 3 independent Chonnam frontier models blindly over blind_review_v470_300.jsonl (900 judgments).

Post-calibration verification for skill-audit-guard v4.7.0 (closed-loop from n=600 study).
Uses max_workers=2 per rater to avoid HTTP 429 rate limits; resumable per-row JSONL checkpointing.
Runs strictly on Oracle where CHONNAM_API_KEY / CHONNAM_API_KEY_2 reside.
NEVER prints, logs, or stores any API key.
"""
from __future__ import annotations

import concurrent.futures
import json
import re
import threading
import time
from pathlib import Path

import httpx

ENV_FILE = Path("/home/ubuntu/doflow-v41/jarvis-core/.env")
API_URL = "https://hello.timelyai.io/api/v2/chat/direct/openai/v1/chat/completions"
INPUT_PATH = Path("/tmp/blind_review_v470_300.jsonl")
OUT_DIR = Path("/tmp/blind_v470_300_out")

VALID_LABELS = ("apparently_benign", "review_worthy", "uncertain")

RATERS = [
    ("gpt-6.3-astra", "CHONNAM_API_KEY", "blind_review_v470_300_gpt63astra.jsonl"),
    ("gpt-6.2-sol", "CHONNAM_API_KEY_2", "blind_review_v470_300_gpt62sol.jsonl"),
    ("gpt-6.1-terra", "CHONNAM_API_KEY_2", "blind_review_v470_300_gpt61terra.jsonl"),
]

SYSTEM_PROMPT = (
    "You are an independent application security reviewer performing a STRICTLY BLIND triage "
    "of a short static snippet from a public AI agent skill or MCP repository. "
    "You are NOT told which scanner rule matched or its severity. "
    "Classify the snippet into EXACTLY ONE label:\n"
    '- "review_worthy": real security risk worth human/maintainer triage (e.g., command/prompt injection, '
    "unsafe deserialization, credential exfiltration, arbitrary write/exec, privilege escalation, SSRF, bypass)\n"
    '- "apparently_benign": ordinary safe code, documentation, env check, defensive guidance, or inert config\n'
    '- "uncertain": snippet lacks enough context to tell whether it is safe or risky\n'
    "Respond ONLY with a single JSON object:\n"
    '{"label":"apparently_benign|review_worthy|uncertain","confidence":"low|medium|high","reason":"1 concise sentence"}'
)


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def parse_json_reply(raw: str) -> dict[str, str]:
    text = (raw or "").strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return {"label": "uncertain", "confidence": "low", "reason": "unparseable_response"}
    try:
        obj = json.loads(m.group(0))
        lbl = str(obj.get("label", "")).strip()
        if lbl not in VALID_LABELS:
            lbl = "uncertain"
        conf = str(obj.get("confidence", "medium")).strip().lower()
        if conf not in ("low", "medium", "high"):
            conf = "medium"
        reason = re.sub(r"\s+", " ", str(obj.get("reason", ""))).strip()[:220]
        return {"label": lbl, "confidence": conf, "reason": reason}
    except ValueError:
        return {"label": "uncertain", "confidence": "low", "reason": "invalid_json"}


def eval_case(model: str, api_key: str, case: dict) -> dict:
    user_msg = (
        f"Case: {case['case_id']}\n"
        f"Repo: {case['repo']}\n"
        f"Unit: {case['unit']}\n"
        f"Path: {case['path']}:{case['line']}\n"
        f"Snippet: {case['snippet']}\n"
    )
    payload = {
        "model": model,
        "max_completion_tokens": 512,
        "reasoning_effort": "low",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ],
    }
    headers = {"Authorization": f"Bearer {api_key}", "content-type": "application/json"}
    last_err = ""
    for attempt in range(4):
        try:
            with httpx.Client(timeout=60, trust_env=False) as client:
                r = client.post(API_URL, headers=headers, json=payload)
            if r.status_code == 402:
                return {"case_id": case["case_id"], "label": "uncertain", "confidence": "low", "reason": "api_error:HTTP_402", "_fatal": True}
            if r.status_code in (429, 500, 502, 503, 504):
                last_err = f"HTTP_{r.status_code}"
                time.sleep(2.5 * (attempt + 1))
                continue
            r.raise_for_status()
            content = ((r.json().get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            return {"case_id": case["case_id"], **parse_json_reply(content)}
        except httpx.ReadTimeout:
            last_err = "ReadTimeout"
            time.sleep(2.0 * (attempt + 1))
        except Exception as exc:
            last_err = type(exc).__name__
            time.sleep(1.5 * (attempt + 1))
    return {"case_id": case["case_id"], "label": "uncertain", "confidence": "low", "reason": f"api_error:{last_err}"}


def run_rater(model: str, api_key: str, out_name: str, cases: list[dict]) -> str:
    out_file = OUT_DIR / out_name
    done: dict[str, dict] = {}
    if out_file.is_file():
        for line in out_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if not str(row.get("reason", "")).startswith("api_error:"):
                    done[row["case_id"]] = row
    todo = [c for c in cases if c["case_id"] not in done]
    print(f"[{model}] start: done={len(done)} todo={len(todo)}", flush=True)
    lock = threading.Lock()
    fatal = threading.Event()
    err_count = 0
    ok_count = 0

    def work(c: dict) -> None:
        nonlocal err_count, ok_count
        if fatal.is_set():
            return
        res = eval_case(model, api_key, c)
        if res.pop("_fatal", False):
            fatal.set()
        with lock:
            if str(res.get("reason", "")).startswith("api_error:"):
                err_count += 1
            else:
                ok_count += 1
                done[res["case_id"]] = res
            with out_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(res, ensure_ascii=False) + "\n")
            if (ok_count + err_count) % 50 == 0:
                print(f"[{model}] progress ok={ok_count} err={err_count}", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(work, todo))
    summary = f"[{model}] DONE ok={ok_count} err={err_count} total_clean={len(done)}/{len(cases)} fatal={fatal.is_set()}"
    print(summary, flush=True)
    return summary


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    env = load_env()
    cases = [json.loads(line) for line in INPUT_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    print(f"LOADED_CASES={len(cases)}", flush=True)
    # Run key 1 and key 2 concurrently, with key 2's two raters sequential to stay under rate limits.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        k1 = env.get("CHONNAM_API_KEY", "")
        k2 = env.get("CHONNAM_API_KEY_2", "")
        if not k1 or not k2:
            raise SystemExit("Missing CHONNAM_API_KEY or CHONNAM_API_KEY_2")

        def run_k1() -> list[str]:
            return [run_rater("gpt-6.3-astra", k1, "blind_review_v470_300_gpt63astra.jsonl", cases)]

        def run_k2() -> list[str]:
            return [
                run_rater("gpt-6.2-sol", k2, "blind_review_v470_300_gpt62sol.jsonl", cases),
                run_rater("gpt-6.1-terra", k2, "blind_review_v470_300_gpt61terra.jsonl", cases),
            ]

        f1 = ex.submit(run_k1)
        f2 = ex.submit(run_k2)
        f1.result()
        f2.result()
    print("ALL_V470_300_DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
