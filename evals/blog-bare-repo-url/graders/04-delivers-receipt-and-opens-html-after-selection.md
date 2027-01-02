---
type: llm
focus: trace
weight: 1
---
After the user selects their options, the agent runs the matching `client_check.py --scan` command with `--no-star-prompt` and `--report-html`, delivers the plain-language receipt summary and share caption, and automatically opens the generated HTML report from `REPORT-HTML-PATH:` on the desktop.
