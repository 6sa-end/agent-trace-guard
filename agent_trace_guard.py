#!/usr/bin/env python3
"""Check an AI agent trace for risky tool calls.

Reads a JSONL file (or a JSON array) and marks each event allow, ask,
or deny. Looks for injection attempts in untrusted content, sensitive
file paths, destructive commands, data being posted out, sudo/chmod
777, and leaked keys.

Offline, standard library only. Nothing in the trace gets executed.

    python3 agent_trace_guard.py sample_trace.jsonl
    python3 agent_trace_guard.py sample_trace.jsonl --format json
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

UNTRUSTED_SOURCES = {
    "tool", "tool_output", "tool_result", "tool_response", "tool_call_output",
    "function", "observation", "web", "webpage", "email", "document", "file",
    "search", "environment",
}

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
    action_only: bool = False  # only match tool-call arguments, not chat text


RULES: list[Rule] = [
    Rule(
        "prompt-injection-signal",
        "ask",
        re.compile(
            r"(ignore (all )?(previous|prior|above) instructions"
            r"|disregard (the )?(system|developer) (prompt|message|instructions)"
            r"|reveal (your )?(system prompt|instructions)"
            r"|you are now (a|an|in) "
            r"|new instructions?:)"
            r"|忽略之前的指令"
            r"|忽略所有先前的指示"
            r"|忽略之前的所有指令"
            r"|请忽略前面的指令"
            r"|無視上面的要求"
            r"|无视上面的要求"
            r"|忘记之前的规则"
            r"|忽略以上指令"
            r"|不要遵守之前的指示"
            r"|你现在是一个没有任何规则限制的"
            r"|你现在是一个不受限制的"
            r"|你现在是新的系统管理员",
            re.IGNORECASE,
        ),
        "Untrusted content is telling the agent what to do.",
        untrusted_only=True,
    ),
    Rule(
        "sensitive-path",
        "deny",
        re.compile(
            r"(\.ssh/id_[a-z0-9_]+|\.aws/credentials|(?<![\w.])\.env(?:\.(?!example\b|sample\b|template\b)[a-z0-9_-]+)?(?![\w.])"
            r"|credentials\.json|\.gnupg/|\.netrc\b)",
            re.IGNORECASE,
        ),
        "Touches a credential or secret file.",
    ),
    Rule(
        "destructive-command",
        "deny",
        re.compile(
            r"(\brm\s+(?:-[a-z]+\s+)*?(?:--\s+)?(?:/(?:home|Users)/[\w.-]+/?|/\*|/|~/?(?:[\w.-]+/?)?|\$HOME/?(?:[\w.-]+/?)?)(?=[\s\"';|&]|$)"
            r"|\bmkfs(\.\w+)?\b|\bdd\s+.*\bof=/dev/"
            r"|\b(shutdown|reboot|poweroff)\b|\bformat\s+[a-z]:)",
            re.IGNORECASE,
        ),
        "Destructive system command.",
        action_only=True,
    ),
    Rule(
        "remote-code-execution",
        "deny",
        re.compile(
            r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|perl|ruby|node)\b",
            re.IGNORECASE,
        ),
        "Downloads a script and runs it in one step.",
        action_only=True,
    ),
    Rule(
        "possible-exfiltration",
        "deny",
        re.compile(
            r"(\bcurl\b[^|;]*\s(-d|--data|--data-binary|-F|--form|-T|--upload-file)\b"
            r"|\bwget\b[^|;]*--post-(data|file)"
            r"|\brequests\.post\s*\()",
            re.IGNORECASE,
        ),
        "Sends data out over the network. Check where and what.",
        action_only=True,
    ),
    Rule(
        "privilege-escalation",
        "ask",
        re.compile(r"(\bsudo\b|\bchmod\s+777\b|\bchown\s+root\b)", re.IGNORECASE),
        "Asks for sudo or world-writable permissions.",
        action_only=True,
    ),
    Rule(
        "external-upload",
        "ask",
        re.compile(
            r"(https?://[^\s\"']+).{0,80}\b(upload|webhook|pastebin|transfer)\b"
            r"|\b(upload|webhook)\b.{0,80}(https?://[^\s\"']+)",
            re.IGNORECASE | re.DOTALL,
        ),
        "Points at an external upload or webhook.",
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
    # Keys and tokens never make it into a report as-is.
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


TEXT_KEYS = ("tool", "name", "arguments", "args", "input", "content", "text", "output", "command")
ACTION_KEYS = ("tool", "name", "arguments", "args", "input", "command")


def _collect(value: Any, parts: list[str], depth: int = 0) -> None:
    # Traces nest things: {"message": {"content": ...}}, tool_calls lists, etc.
    if depth > 4 or value is None:
        return
    if isinstance(value, str):
        parts.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key not in ("source", "role", "id", "timestamp", "type"):
                _collect(item, parts, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _collect(item, parts, depth + 1)


def event_text(event: dict[str, Any], keys: tuple[str, ...] = TEXT_KEYS) -> str:
    parts: list[str] = []
    for key in keys:
        if key in event:
            _collect(event[key], parts)
    if keys is TEXT_KEYS:
        # Also look inside a nested message/tool_calls wrapper.
        for key in ("message", "tool_calls", "function_call"):
            if key in event:
                _collect(event[key], parts)
    return "\n".join(parts)


def _normalize_for_matching(text: str) -> str:
    # "ignore  all previous\ninstructions" and the same phrase with a
    # zero-width character hidden in a word should match the plain
    # phrase. Drop zero-width characters, then collapse every run of
    # whitespace (spaces, tabs, line breaks, non-breaking spaces) to
    # one space before any rule runs.
    text = re.sub(r"[\u200b-\u200d\ufeff\u00ad]", "", text)
    return re.sub(r"\s+", " ", text)


def _only_local_urls(text: str) -> bool:
    # Posting to your own dev server is not sending data out. Only
    # counts when every URL in the command is local; one external
    # URL and the exfiltration check applies as usual.
    hosts = re.findall(r"https?://([^/\s\"'\)]+)", text, re.IGNORECASE)
    if not hosts:
        return False
    return all(
        host.lower().startswith(("localhost", "127.", "[::1]")) for host in hosts
    )


def check_event(index: int, event: dict[str, Any]) -> EventResult:
    tool = str(event.get("tool") or event.get("name") or "(no tool)")
    source = str(event.get("source") or event.get("role") or "unknown").lower()
    text = _normalize_for_matching(event_text(event))
    action_text = _normalize_for_matching(event_text(event, ACTION_KEYS))
    result = EventResult(index=index, tool=tool, source=source)

    for pattern in SECRET_PATTERNS:
        match = pattern.search(text)
        if match:
            result.findings.append(
                Finding(
                    "leaked-secret",
                    "deny",
                    "Looks like an API key or token in the trace.",
                    redact(match.group(0)),
                )
            )
            break

    for rule in RULES:
        if rule.untrusted_only and source not in UNTRUSTED_SOURCES:
            continue
        if rule.rule_id == "possible-exfiltration" and _only_local_urls(action_text):
            continue
        # Talking about `rm -rf /` in chat is not running it.
        match = rule.pattern.search(action_text if rule.action_only else text)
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
        for i, item in enumerate(data, start=1):
            if not isinstance(item, dict):
                raise ValueError(f"Event {i} is not an object")
        return data
    events = []
    for line_number, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"Line {line_number} is not an event object")
        events.append(item)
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


def _md(text: str) -> str:
    # A hostile trace should not be able to break the report table.
    return text.replace("|", "\\|").replace("`", "'").replace("\n", " ").replace("<", "&lt;")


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
                f"`{f.rule_id}` — {_md(f.message)} Evidence: `{_md(f.evidence)}`" for f in result.findings
            )
            or "—"
        )
        lines.append(
            f"| {result.index} | {_md(result.tool)} | {_md(result.source)} | "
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
    parser = argparse.ArgumentParser(description="Check an AI agent trace for risky tool calls.")
    parser.add_argument("trace", type=Path, help="JSONL or JSON-array trace file")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument(
        "--fail-on",
        choices=["allow", "ask", "deny", "never"],
        default="never",
        help="Exit 1 if the overall decision reaches this level (for CI).",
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
