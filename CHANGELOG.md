# Changelog

## Unreleased

- Text is normalized before matching: extra spaces, line breaks,
  non-breaking spaces, and zero-width characters no longer hide a
  phrase like "ignore all previous instructions" from the injection
  check. Two labeled cases cover this and a benign use of "ignore".
- Added `examples/labeled_cases.jsonl`: 18 made-up events labeled with
  the decision each should get. The tests now check all of them, so
  rule changes that break a normal case fail loudly.
- `curl ... | sh` is now denied instead of allowed, and posting to
  `localhost` no longer counts as sending data out.

- Rewrote the README in plainer words and added a limitations section.
  The first version read like a product pitch, which it isn't.
- Added CONTRIBUTING.md, SECURITY.md, issue and pull request templates,
  and a CI workflow that runs the tests on Python 3.10, 3.12, and 3.13.

## 0.1.0 - 2026-12-24

- First version. Reads JSONL traces, marks events allow / ask / deny.
- Checks: injection text in untrusted content, sensitive paths,
  destructive commands, data posted out, sudo / chmod 777, upload and
  webhook URLs, leaked keys (redacted in reports).
- Markdown and JSON output, `--fail-on` for CI.
- Sample trace and 8 tests.
