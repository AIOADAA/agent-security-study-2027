"""Run 3 independent Chonnam frontier models blindly over results/blind_review_100.jsonl.

Designed to execute on Oracle where CHONNAM_API_KEY / CHONNAM_API_KEY_2 live in jarvis-core/.env
(never printed, logged, or transferred off Oracle).
"""
from __future__ import annotations

import concurrent.futures
import json
import re
import time
from pathlib import Path

import httpx

ENV_FILE = Path("/home/ubuntu/doflow-v41/jarvis-core/.env")
API_URL = "https://hello.timelyai.io/api/v2/chat/direct/openai/v1/chat/completions"
INPUT_PATH = Path("/tmp/blind_review_100.jsonl")
OUT_DIR = Path("/tmp/blind_100_out")

VALID_LABELS = ("apparently_benign", "review_worthy", "uncertain")

RATERS = [
    ("gpt-6.3-astra", "CHONNAM_API_KEY", "blind_review_100_gpt63astra.jsonl"),
    ("gpt-6.2-sol", "CHONNAM_API_KEY_2", "blind_review_100_gpt62sol.jsonl"),
    ("gpt-6.1-terra", "CHONNAM_API_KEY", "blind_review_100_gpt61terra.jsonl"),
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
            with httpx.Client(timeout=45, trust_env=False) as client:
                r = client.post(API_URL, headers=headers, json=payload)
            if r.status_code in (429, 500, 502, 503, 504):
                last_err = f"HTTP {r.status_code}"
                time.sleep(1.5 * (attempt + 1))
                continue
            r.raise_for_status()
            content = ((r.json().get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            parsed = parse_json_reply(content)
            return {"case_id": case["case_id"], **parsed}
        except Exception as exc:
            last_err = f"{type(exc).__name__}"
            time.sleep(1.2 * (attempt + 1))
    return {"case_id": case["case_id"], "label": "uncertain", "confidence": "low", "reason": f"api_error:{last_err}"}


def run_rater(model: str, key_env: str, out_name: str, api_key: str, cases: list[dict]) -> str:
    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(eval_case, model, api_key, c): c["case_id"] for c in cases}
        for i, fut in enumerate(concurrent.futures.as_completed(futs), start=1):
            results.append(fut.result())
            if i % 25 == 0 or i == len(cases):
                print(f"PROGRESS {model}: {i}/{len(cases)}", flush=True)
    results.sort(key=lambda r: r["case_id"])
    out_file = OUT_DIR / out_name
    out_file.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in results) + "\n", encoding="utf-8")
    return f"{model}: wrote {len(results)} rows -> {out_file}"


def main() -> int:
    env = load_env()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cases = [json.loads(ln) for ln in INPUT_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    print(f"LOADED {len(cases)} blind cases across {len(RATERS)} models", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(run_rater, m, k, fn, env[k], cases) for m, k, fn in RATERS]
        for fut in concurrent.futures.as_completed(futs):
            print("DONE", fut.result(), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
