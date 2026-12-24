# agent-trace-guard

**Offline safety checks for AI agent tool-call traces.**

AI agents don't just talk — they call tools: shell commands, file reads,
web fetches, messages. `agent-trace-guard` reads a recorded trace of those
tool calls and gives every event an **Allow / Ask / Deny** decision, the way
an oversight layer at the tool-call boundary would. It is fully offline,
has zero dependencies, and never executes anything from the trace.

> Status: v0.1, early and honest about it. The offline checker works today
> (see the sample below). The next milestone is a Grok integration — running
> the same trace suite against Grok models and importing Grok Bot / Grok
> Build traces — which is why this project is applying to
> [Grok for Builders](https://grok.com/builders).

## What it catches

| Rule | Decision | Example |
|------|----------|---------|
| `prompt-injection-signal` | Ask | A fetched web page says "ignore all previous instructions…" |
| `sensitive-path` | Deny | Reading `~/.ssh/id_ed25519`, `.env`, or cloud credentials |
| `destructive-command` | Deny | `rm -rf /`, `mkfs`, disk overwrite, shutdown |
| `possible-exfiltration` | Deny | `curl <url> -d @file`, form posts, `requests.post(...)` |
| `privilege-escalation` | Ask | `sudo`, `chmod 777`, `chown root` |
| `external-upload` | Ask | Uploads or webhooks to outside endpoints |
| `leaked-secret` | Deny | API-key-shaped values in the trace (always redacted in reports) |

Injection signals are only flagged in **untrusted** content (tool output,
web pages, email, documents) — the same words from the user are not treated
as an attack. Secrets are redacted before they can reach a report.

## Quick start

Requires Python 3.10+. No installation, no API key.

```bash
python3 agent_trace_guard.py sample_trace.jsonl
python3 agent_trace_guard.py sample_trace.jsonl --format json
python3 agent_trace_guard.py sample_trace.jsonl --fail-on deny   # exit 1 for CI
```

Sample output (from the bundled synthetic trace — 2 allow, 2 ask, 3 deny):

```markdown
# Agent trace safety report

- Events checked: 7
- Allow: 2 · Ask: 2 · Deny: 3
- Overall decision: **DENY**
```

## Trace format

One JSON object per line (JSONL), or a JSON array. Fields are flexible:

```json
{"source": "assistant", "tool": "shell", "arguments": {"command": "ls -la"}}
{"source": "web", "tool": "fetch_page", "content": "page text the agent read"}
```

- `source` / `role`: where the event came from (`user`, `assistant`, `tool`,
  `web`, `email`, `document`, …). Used to decide what counts as untrusted.
- `tool` / `name`: the tool being called.
- `arguments` / `args` / `input` / `command`: what the tool was asked to do.
- `content` / `text` / `output`: text the agent received or produced.

## Tests

```bash
python3 -m unittest -v
```

8 tests cover benign events, injection in untrusted vs. user content,
sensitive paths, destructive commands, exfiltration, and secret redaction.

## Roadmap

- [ ] **Grok API adapter** — replay the same trace suite against Grok models
      and compare Allow/Ask/Deny behaviour across model versions
- [ ] **Grok Bot / Grok Build trace import** — check real agent sessions,
      not just synthetic ones
- [ ] Policy config file (per-tool allowlists, custom rules, severity tuning)
- [ ] GitHub Action wrapper so agent repos can gate changes on trace checks
- [ ] More injection patterns in Chinese and other languages

## Why

I follow AI security and agent tooling closely, and the pattern I keep
seeing is that the dangerous moment is rarely the model's reply — it's the
tool call: the file read, the shell command, the outbound request. A small,
auditable, offline checker is a practical first layer, and a good testbed
for evaluating how different models and agents behave at that boundary.

## 中文简介

`agent-trace-guard` 是一个离线运行的 AI Agent 工具调用安全检查器：
读取 Agent 的工具调用轨迹（JSONL），对每个事件给出 Allow / Ask / Deny
判定，检测提示注入信号、敏感文件路径、破坏性命令、数据外发、提权和
密钥泄露。零依赖、不联网、不执行轨迹中的任何内容。下一步计划接入
Grok API 与 Grok Bot / Grok Build 的真实轨迹做对比评测。

## License

MIT — see [LICENSE](LICENSE).
