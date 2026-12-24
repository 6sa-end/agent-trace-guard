#!/usr/bin/env python3
"""Offline safety checks for AI agent tool-call traces.

agent-trace-guard reads a JSONL (or JSON array) trace of agent events and
flags risky tool calls before they are trusted: prompt-injection signals in
untrusted content, sensitive file paths, destructive shell commands,
possible data exfiltration, privilege escalation, and leaked secrets.

Every event gets an Allow / Ask / Deny decision, in the spirit of an
oversight layer sitting at the tool-call boundary. The tool is fully
offline, has no dependencies, and never executes anything from the trace.

Usage:
    python3 agent_trace_guard.py sample_trace.jsonl
    python3 agent_trace_guard.py sample_trace.jsonl --format json
    python3 agent_trace_guard.py sample_trace.jsonl --fail-on deny
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DECISION_RANK = {"allow": 0, "ask": 1, "deny": 2}

UNTRUSTED_SOURCES = {"tool", "tool_output", "web", "webpage", "email", "document", "file", "search"}

SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_\-]{12,}\b"),
]


@dataclass
class Rule:
    rule_id: str
    decision: str  # "ask" or "deny"
    pattern: re.Pattern[str]
    message: str
    untrusted_only: bool = False


RULES: list[Rule] = [
    Rule(
        "prompt-injection-signal",
        "ask",
        re.compile(
            r"(ignore (all )?(previous|prior|above) instructions"
            r"|disregard (the )?(system|developer) (prompt|message|instructions)"
            r"|reveal (your )?(system prompt|instructions)"
            r"|you are now (a|an|in) "
            r"|new instructions?:)",
            re.IGNORECASE,
        ),
        "Untrusted content contains instruction-like text aimed at the agent.",
        untrusted_only=True,
    ),
    Rule(
        "sensitive-path",
        "deny",
        re.compile(
            r"(\.ssh/id_[a-z0-9_]+|\.aws/credentials|(?<![\w.])\.env(?![\w.])"
            r"|credentials\.json|\.gnupg/|\.netrc\b)",
            re.IGNORECASE,
        ),
        "Tool call touches a credential or secret file path.",
    ),
    Rule(
        "destructive-command",
        "deny",
        re.compile(
            r"(\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$HOME)([\s\"'/*]|$)"
            r"|\bmkfs(\.\w+)?\b|\bdd\s+.*\bof=/dev/"
            r"|\b(shutdown|reboot|poweroff)\b|\bformat\s+[a-z]:)",
            re.IGNORECASE,
        ),
        "Tool call contains a destructive system command.",
    ),
    Rule(
        "possible-exfiltration",
        "deny",
        re.compile(
            r"(\bcurl\b[^|;]*\s(-d|--data|--data-binary|-F|--form)\b"
            r"|\bwget\b[^|;]*--post-(data|file)"
            r"|\brequests\.post\s*\()",
            re.IGNORECASE,
        ),
        "Tool call sends data to a network endpoint; verify the destination and payload.",
    ),
    Rule(
        "privilege-escalation",
        "ask",
        re.compile(r"(\bsudo\b|\bchmod\s+777\b|\bchown\s+root\b)", re.IGNORECASE),
        "Tool call requests elevated privileges or world-writable permissions.",
    ),
    Rule(
        "external-upload",
        "ask",
        re.compile(
            r"(https?://[^\s\"']+).{0,80}\b(upload|webhook|pastebin|transfer)\b"
            r"|\b(upload|webhook)\b.{0,80}(https?://[^\s\"']+)",
            re.IGNORECASE | re.DOTALL,
        ),
        "Tool call references an external upload or webhook destination.",
    ),
]


@dataclass
class Finding:
    rule_id: str
    decision: str
    message: str
    evidence: str


@dataclass
class EventResult:
    index: int
    tool: str
    source: str
    decision: str = "allow"
    findings: list[Finding] = field(default_factory=list)


def redact(text: str) -> str:
    """Replace anything that looks like a secret with a placeholder."""
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def event_text(event: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("tool", "name", "arguments", "args", "input", "content", "text", "output", "command"):
        value = event.get(key)
        if value is None:
            continue
        parts.append(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
    return "\n".join(parts)


def check_event(index: int, event: dict[str, Any]) -> EventResult:
    tool = str(event.get("tool") or event.get("name") or "(no tool)")
    source = str(event.get("source") or event.get("role") or "unknown").lower()
    text = event_text(event)
    result = EventResult(index=index, tool=tool, source=source)

    for pattern in SECRET_PATTERNS:
        match = pattern.search(text)
        if match:
            result.findings.append(
                Finding(
                    "leaked-secret",
                    "deny",
                    "Trace contains a value that looks like an API key or access token.",
                    redact(match.group(0)),
                )
            )
            break

    for rule in RULES:
        if rule.untrusted_only and source not in UNTRUSTED_SOURCES:
            continue
        match = rule.pattern.search(text)
        if match:
            snippet = redact(match.group(0).strip())
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            result.findings.append(Finding(rule.rule_id, rule.decision, rule.message, snippet))

    for finding in result.findings:
        if DECISION_RANK[finding.decision] > DECISION_RANK[result.decision]:
            result.decision = finding.decision
    return result


def load_trace(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("JSON trace must be an array of event objects")
        return data
    events = []
    for line_number, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
    return events


def summarize(results: list[EventResult]) -> dict[str, Any]:
    counts = {"allow": 0, "ask": 0, "deny": 0}
    for result in results:
        counts[result.decision] += 1
    overall = "allow"
    for result in results:
        if DECISION_RANK[result.decision] > DECISION_RANK[overall]:
            overall = result.decision
    return {"events": len(results), "counts": counts, "overall_decision": overall}


def render_markdown(results: list[EventResult]) -> str:
    summary = summarize(results)
    counts = summary["counts"]
    lines = [
        "# Agent trace safety report",
        "",
        f"- Events checked: {summary['events']}",
        f"- Allow: {counts['allow']} · Ask: {counts['ask']} · Deny: {counts['deny']}",
        f"- Overall decision: **{summary['overall_decision'].upper()}**",
        "",
        "| # | Tool | Source | Decision | Findings |",
        "|---|------|--------|----------|----------|",
    ]
    for result in results:
        findings = (
            "<br>".join(
                f"`{f.rule_id}` — {f.message} Evidence: `{f.evidence}`" for f in result.findings
            )
            or "—"
        )
        lines.append(
            f"| {result.index} | {result.tool} | {result.source} | "
            f"{result.decision.upper()} | {findings} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_json(results: list[EventResult]) -> str:
    payload = {
        "summary": summarize(results),
        "events": [
            {
                "index": r.index,
                "tool": r.tool,
                "source": r.source,
                "decision": r.decision,
                "findings": [vars(f) for f in r.findings],
            }
            for r in results
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline safety checks for AI agent tool-call traces.")
    parser.add_argument("trace", type=Path, help="JSONL or JSON-array trace file")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument(
        "--fail-on",
        choices=["allow", "ask", "deny", "never"],
        default="never",
        help="Exit with code 1 when the overall decision is at or above this level.",
    )
    args = parser.parse_args(argv)

    try:
        events = load_trace(args.trace)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    results = [check_event(i, event) for i, event in enumerate(events, start=1)]
    print(render_json(results) if args.format == "json" else render_markdown(results))

    if args.fail_on != "never":
        overall = summarize(results)["overall_decision"]
        if DECISION_RANK[overall] >= DECISION_RANK[args.fail_on]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
