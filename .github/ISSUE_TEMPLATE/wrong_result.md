---
name: Wrong result (false positive / false negative)
about: An event was flagged that shouldn't be, or a risky one was missed
title: ""
labels: ""
assignees: ""
---

**The event** (trimmed down, secrets and private details removed):

```json
{"source": "assistant", "tool": "shell", "arguments": {"command": "..."}}
```

**What the script said:** allow / ask / deny, and which rule

**What you expected, and why:**
