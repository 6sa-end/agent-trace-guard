# Changelog

## Unreleased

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
