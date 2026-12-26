"""Render controlled quantitative prose from the published tables."""
from __future__ import annotations

import re
from decimal import Decimal, ROUND_HALF_EVEN
from fractions import Fraction


def pct(x: Fraction | str) -> str:
    if isinstance(x, Fraction):
        x = Decimal(x.numerator) / Decimal(x.denominator)
    y = (Decimal(x) * 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
    return f"{y:.2f}%"


def measured(report: dict) -> str:
    lines = [
        f"The raw suite has **{report['case_count']} cases in {report['pair_count']} matched pairs**. "
        "The table reports correctness against synthetic expectations.",
        "",
        "| Comparator | TP | FP | TN | FN | Correct cases (Wilson 95% CI) | Strict pairs (Wilson 95% CI) |",
        "|---|---:|---:|---:|---:|---|---|",
    ]
    for side in ("left", "right"):
        m = report[side + "_metrics"]
        vals = [report[side]] + [str(m[k]) for k in ("tp", "fp", "tn", "fn")]
        for key in ("accuracy", "pair_success"):
            stat = m[key]
            lo, hi = stat["wilson95"]
            k, n = stat["k"], stat["n"]
            vals.append(f"{k}/{n} · {pct(Fraction(k, n))} [{pct(lo)}, {pct(hi)}]")
        lines.append("| " + " | ".join(vals) + " |")
    lines += ["", "| McNemar unit | Both correct | Left only | Right only | Both wrong | Exact two-sided p |",
              "|---|---:|---:|---:|---:|---:|"]
    for label, key in (("Strict pairs", "mcnemar_pairs"), ("Cases", "mcnemar_cases")):
        d = report[key]
        lines.append(f"| {label} | {d['both_correct']} | {d['left_only']} | "
                     f"{d['right_only']} | {d['both_wrong']} | {d['p_exact']} |")
    return "\n".join(lines)


def context(data: dict) -> str:
    b, study = data["bench"], data["study"]
    counts = [b[k] for k in ("core", "hard_benign", "holdout", "policy_facts")]
    if (data["source"] != "author-supplied; unverified here"
            or any(type(n) is not int or n <= 0 for n in [*counts, b["total"]])
            or sum(counts) != b["total"] or study["target_n"] <= study["initial_n"]):
        raise ValueError("context fails consistency checks")
    lines = ["The following figures come from the authors. This release does not verify them.",
             "", "| Related project | Version | Reported tests | Scope |", "|---|---|---:|---|"]
    scopes = {"skill-audit-guard": "AST taint and SR-09",
              "mcp-runtime-guard": "stdio, HTTP/SSE and wrappers",
              "agent-audit-kit": "ASI01–ASI10, HTTP/SSE and fix previews"}
    for name, scope in scopes.items():
        item = data["tools"][name]
        if name == "skill-audit-guard":
            scope += f", {item['rules']} rules"
        lines.append(f"| {name} | {item['version']} | {item['tests']} | {scope} |")
    versions = " → ".join("v" + s for s in study["ablation"])
    waves = ", ".join(str(n) for n in study["audit_waves"])
    lines.extend([
        "",
        f"`{b['name']}` v{b['version']} has {b['total']} reported cases "
        f"({counts[0]} core, {counts[1]} hard benign, {counts[2]} holdout and "
        f"{counts[3]} `policy-facts/v1` adversarial/control cases). "
        "None enter the raw denominators above.",
        "",
        f"`{study['name']}` describes {study['repos']} repositories with about "
        f"{study['approx_stars_k']}k aggregate stars, an ablation across {versions}, "
        f"dual-key audit waves {waves} and blind {study['models']}-model proxy triage "
        f"expanding from n={study['initial_n']} toward a target of n={study['target_n']}. "
        "The target is a plan, not a completed sample."
    ])
    return "\n".join(lines)


def block(key: str, body: str) -> str:
    return f"<!-- BEGIN {key} -->\n{body}\n<!-- END {key} -->"


def check_markdown(text: str, sections: dict[str, str]) -> None:
    """Require exact rendered result blocks. Reject stray prose numerals."""
    for key, body in sections.items():
        expected = block(key, body)
        if text.count(expected) != 1:
            raise ValueError(f"missing, duplicated or inconsistent {key} block")
        text = text.replace(expected, "")
    if "<!-- BEGIN" in text or "<!-- END" in text:
        raise ValueError("unrecognized claim block")
    # Code spans, fenced examples and Markdown link targets carry versions, paths
    # and commands. All narrative result numbers must be in a controlled block.
    inside = False
    for line in text.splitlines():
        if line.startswith("```"):
            inside = not inside
            continue
        if inside:
            continue
        prose = re.sub(r"`[^`]*`|\]\(https?://[^)]*\)", "", line)
        if re.search(r"\d", prose):
            raise ValueError("untracked numeric prose")
    if inside:
        raise ValueError("unterminated example")
