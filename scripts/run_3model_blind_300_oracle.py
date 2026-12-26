"""Run 3 independent Chonnam frontier models blindly over blind_review_300.jsonl (900 total judgments).

Resumable per-row JSONL checkpointing — skips already completed case_ids so zero credits are wasted.
Executes strictly on Oracle where CHONNAM_API_KEY / CHONNAM_API_KEY_2 reside (never printed).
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
INPUT_PATH = Path("/tmp/blind_review_300.jsonl")
OUT_DIR = Path("/tmp/blind_300_out")

VALID_LABELS = ("apparently_benign", "review_worthy", "uncertain")

RATERS = [
    ("gpt-6.3-astra", "CHONNAM_API_KEY", "blind_review_300_gpt63astra.jsonl"),
    ("gpt-6.2-sol", "CHONNAM_API_KEY_2", "blind_review_300_gpt62sol.jsonl"),
    ("gpt-6.1-terra", "CHONNAM_API_KEY", "blind_review_300_gpt61terra.jsonl"),
]

SYSTEM_PROMPT = (
    "You are an independent application security reviewer performing a STRICTLY BLIND triage "
    "of a short static snippet from a public AI agent skill or MCP repository. "
    "You are NOT told which scanner rule matched or its severity. "
    "Classify the snippet into EXACTLY ONE label:\n"
    "- \"review_worthy\": real security risk worth human/maintainer triage (e.g., command/prompt injection, "
    "unsafe deserialization, credential exfiltration, arbitrary write/exec, privilege escalation, SSRF, bypass)\n"
    "- \"apparently_benign\": ordinary safe code, documentation, env check, defensive guidance, or inert config\n"
    "- \"uncertain\": snippet lacks enough context to tell whether it is safe or risky\n"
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
    for attempt in range(3):
        try:
            with httpx.Client(timeout=60, trust_env=False) as client:
                r = client.post(API_URL, headers=headers, json=payload)
            if r.status_code == 402:
                return {"case_id": case["case_id"], "label": "uncertain", "confidence": "low", "reason": "api_error:HTTP_402", "_fatal": True}
            if r.status_code in (429, 500, 502, 503, 504):
                last_err = f"HTTP_{r.status_code}"
                time.sleep(2.0 * (attempt + 1))
                continue
            r.raise_for_status()
            content = ((r.json().get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            return {"case_id": case["case_id"], **parse_json_reply(content)}
        except httpx.ReadTimeout:
            # Never retry ReadTimeout to avoid duplicate billing
            return {"case_id": case["case_id"], "label": "uncertain", "confidence": "low", "reason": "api_error:ReadTimeout"}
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
    print(f"START {model}: total={len(cases)} cached={len(done)} todo={len(todo)}", flush=True)
    lock = threading.Lock()
    fatal_hits = 0

    def save_sorted() -> None:
        rows = sorted(done.values(), key=lambda r: r["case_id"])
        out_file.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(eval_case, model, api_key, c): c["case_id"] for c in todo}
        count = 0
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res.pop("_fatal", False):
                fatal_hits += 1
            with lock:
                done[res["case_id"]] = res
                count += 1
                if count % 25 == 0 or count == len(todo):
                    save_sorted()
                    print(f"PROGRESS {model}: {len(done)}/{len(cases)} (fatal={fatal_hits})", flush=True)
            if fatal_hits >= 5:
                print(f"ABORT {model}: too many 402 hits", flush=True)
                break
    save_sorted()
    errs = sum(1 for r in done.values() if str(r.get("reason", "")).startswith("api_error:"))
    return f"DONE {model}: rows={len(done)}/{len(cases)} api_errors={errs}"


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    env = load_env()
    cases = [json.loads(line) for line in INPUT_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    for model, key_env, out_name in RATERS:
        key = env.get(key_env, "").strip()
        if not key:
            print(f"SKIP {model}: missing {key_env}", flush=True)
            continue
        print(run_rater(model, key, out_name, cases), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
