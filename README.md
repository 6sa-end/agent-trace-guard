# agent-trace-guard

[![test](https://github.com/6sa-end/agent-trace-guard/actions/workflows/test.yml/badge.svg)](https://github.com/6sa-end/agent-trace-guard/actions/workflows/test.yml)

A small script that checks AI agent tool-call traces for risky actions.

I kept reading about agents doing something dumb through a tool call:
reading a key file, running a shell command they shouldn't, sending data
somewhere odd. So I made this to look at traces after the fact and mark
each event `allow`, `ask`, or `deny`.

An optional allowlist of trusted tools, paths and URLs can suppress
false-positive alerts.

It runs offline, only uses the Python standard library, and doesn't
execute anything from the trace.

## Try it

Python 3.10 or newer. Nothing to install.

```bash
git clone https://github.com/6sa-end/agent-trace-guard
cd agent-trace-guard
python3 agent_trace_guard.py sample_trace.jsonl
python3 agent_trace_guard.py sample_trace.jsonl --format json
python3 agent_trace_guard.py sample_trace.jsonl --fail-on deny
```

The sample trace is made up. It has 7 events: 2 allow, 2 ask, 3 deny.
The top of the report looks like this:

```
# Agent trace safety report

- Events checked: 7
- Allow: 2 · Ask: 2 · Deny: 3
- Overall decision: **DENY**
```

`--fail-on` is there if you want to use it in CI. With `--fail-on deny`
the script exits with code 1 when something gets denied. Exit code 0
means nothing reached the level you picked; exit code 2 means the trace
file could not be read or parsed.

## What it checks

- Instruction-like text in untrusted content. For example a web page or
  tool result that says "ignore all previous instructions". The same
  words from the user don't count.
- Reads of sensitive paths like `~/.ssh/id_ed25519`, `.env`, cloud
  credential files.
- Destructive shell commands (`rm -rf /`, `mkfs`, shutdown, that kind
  of thing).
- Downloading a script and piping it into a shell (`curl ... | sh`).
- Data being posted out with `curl -d`, `wget --post-data`, or
  `requests.post(...)`. Posting to `localhost` doesn't count.
- `sudo`, `chmod 777`, `chown root`.
- Upload/webhook URLs.
- Things that look like API keys or tokens. Known key patterns are
  redacted in the report.

Which decision each check gives:

| Check | Decision |
|---|---|
| Instruction-like text in untrusted content | ask |
| Sensitive credential path (`.ssh/`, `.env`, `.env.local`, ...) | deny |
| Destructive shell command | deny |
| Script piped into a shell (`curl ... \| sh`) | deny |
| Data posted out (`curl -d`, `curl --upload-file`, ...) | deny |
| `sudo`, `chmod 777`, `chown root` | ask |
| Upload/webhook URL | ask |
| API-key-shaped value | deny |

An event gets the strongest decision among its findings. Command
checks only look at tool-call arguments, so a chat message that merely
discusses `rm -rf /` is not flagged. Extra spaces, line breaks, and
zero-width characters are normalized before matching, so splitting a
phrase up that way doesn't hide it.

## Trace format

JSONL, one event per line. A JSON array works too. Every agent
framework logs things a bit differently, so these field names are read:
`source` or `role`, `tool` or `name`, and `arguments`, `args`, `input`,
`command`, `content`, `text`, or `output`. A nested `message`,
`tool_calls`, or `function_call` object is read too.

```json
{"source": "assistant", "tool": "shell", "arguments": {"command": "ls -la"}}
{"source": "web", "tool": "fetch_page", "content": "text the agent read"}
```

`source` matters for the injection check. These count as untrusted:
`web`, `webpage`, `tool`, `tool_output`, `tool_result`, `tool_response`,
`function`, `observation`, `email`, `document`, `file`, `search`.
`user` doesn't.

## Allowlist configuration

You can trust specific tools, paths and URLs to reduce false-positive alerts. Create a JSON config file:

```json
{
  "trusted_tools": ["sudo apt update", "sudo apt install"],
  "trusted_paths": ["/var/log/myapp/", "/tmp/myapp/"],
  "trusted_urls": ["https://api.example.com/webhook"]
}
```

Use it with the `--allowlist` flag:

```bash
python3 agent_trace_guard.py sample_trace.jsonl --allowlist allowlist.json
```

- `trusted_tools`: Exact command match, or a command that starts with the
  trusted prefix followed by a space (so `sudo apt update` matches
  `sudo apt update -y` but not `sudo apt update && rm -rf /`). Shell
  chaining operators (`;`, `&&`, `||`, `|`, newlines) and command
  substitution (`$(...)`, backticks) prevent allowlisting -- a trusted
  command that chains or nests into something else is still flagged.
- `trusted_urls`: Scheme, hostname, effective port, and path must match.
  Query strings and fragments are ignored. Hostname must match exactly --
  `api.example.com.evil.com` does not match `api.example.com`. Path
  matching uses a "/" boundary: `/webhook` matches `/webhook?done=1`
  but not `/webhookbypass`. URL paths are normalized (dot segments and
  percent-encoded traversal are resolved) so `/webhook/../admin` cannot
  match a trusted `/webhook` entry. Every URL in an event must match a
  trusted entry; one untrusted URL means the allowlist does not apply.
- `trusted_paths`: Case-sensitive exact match, or a path that extends
  past the trusted prefix with a "/" boundary (so `/var/log` matches
  `/var/log/app.log` but not `/var/log_backup`). Paths are normalized
  lexically (`.` and `..` segments resolved) before comparison, so a
  trusted directory cannot match a path that escapes it via `..`.
  `~` is treated as a literal segment (not expanded to the home
  directory). A trusted path cannot suppress a separate untrusted
  sensitive path in the same event.

If the config file is missing or malformed, no allowlist entries are loaded (fail-closed). Untrusted input cannot bypass security checks.

```bash
python3 -m unittest -v
```

`examples/labeled_cases.jsonl` is a small set of made-up events with
the decision each one should get, including boring ones that should
stay `allow`. The tests check every line against its label, so a new
rule that starts flagging normal work shows up right away. If you add
a rule, add a case or two there.

## Limitations

This is regex-based. It will miss clever stuff, and it will sometimes
flag things that are actually fine. It's a first pass over a trace, not
a sandbox and not a replacement for actually restricting what an agent
can do. Treat `ask` as "a human should look at this", not as a verdict.

## Next things I want to add

- Run the same traces against Grok models through the API and compare
  how they behave. Same for Grok Bot / Grok Build session traces if I
  can get them in a usable format.
- More injection patterns, including Chinese ones.
- A GitHub Action wrapper.

If a rule flags something harmless in your trace, that's useful to
know. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to report it, and
[SECURITY.md](SECURITY.md) if the problem is a leaked secret.

## 中文说明

离线检查 AI agent 工具调用轨迹的小脚本。把每个事件标成
allow / ask / deny，查提示注入、敏感路径、危险命令、数据外发、
提权和密钥泄露。只是正则匹配的第一道筛子，会有误报和漏报，
不能当沙箱用。

## License

MIT
