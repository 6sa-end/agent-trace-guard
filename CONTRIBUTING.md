# Contributing

Thanks for looking. This is a small project, so the process is simple.

## Reporting a problem

Open an issue. The most useful reports are:

- A trace event that got flagged but is harmless (false positive)
- A risky event that was not flagged (false negative)
- A crash or a trace format the script can't read

Please trim the example down to the one event that shows the problem,
and remove anything private first: real keys, tokens, file paths with
your name in them, message contents. Made-up values are fine, the
pattern is what matters.

I check the repo about once a week, so replies may take a few days.

## Sending a change

1. Fork the repo and make a branch.
2. Keep the change small. One rule or one fix per pull request is ideal.
3. If you add or change a rule, add a test for it in
   `test_agent_trace_guard.py`. A test with a harmless event that
   should stay `allow` is just as useful as one that should be denied.
4. Run the tests:

   ```bash
   python3 -m unittest -v
   ```

5. Add a line to `CHANGELOG.md` under Unreleased.
6. Open the pull request and say what changed and why.

No dependencies, please. The script only uses the standard library and
I'd like to keep it that way, so it runs anywhere Python does.

## Scope

This checks traces after the fact. It is not a sandbox, not a firewall,
and not a jailbreak tool. Ideas that keep it small, offline, and easy
to read fit best.

Be decent to each other in issues and pull requests. That's the whole
code of conduct.
