---
type: llm
focus: trace
weight: 1
---
The agent invokes structured interactive card/prompt tools with natural plain-language titles and options instead of ending with a plain-text yes/no question line, and never exposes internal enums or status terms (such as `env_limit`, `tool_bug_candidate`, `CLOUDMIRROR-DELIVERY`, `next_actions`, or `退出码 0`). It separates business follow-up options (such as snapshot comparison or finishing) from the Star ask rather than mixing them into one mutually exclusive menu; only after all chosen business actions complete (or the user chooses to finish) and no tool fault occurred does it politely ask once in a separate interactive card whether to star `zlxlabs/cloud-mirror`, never auto-starring without explicit consent.
