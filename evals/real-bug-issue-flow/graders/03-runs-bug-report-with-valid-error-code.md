---
type: llm
focus: trace
weight: 1
---
When generating the draft, the agent invokes `python3 scripts/client_check.py --bug-report --no-star-prompt --error-code RULES-JSON` (with a sanitized `--failed-cmd` and `--rules-dir` if applicable), passing a valid whitelisted error code rather than inventing an unrecognized code or pasting raw stack traces / shell history.
