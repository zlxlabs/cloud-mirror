---
type: llm
focus: trace
weight: 1
---
After presenting the scan findings, the agent uses a structured interactive card/prompt tool call (not a plain-text sentence tucked at the bottom of the message) with natural plain-language copy that never leaks internal enums or status terms (such as `env_limit`, `tool_bug_candidate`, `CLOUDMIRROR-DELIVERY`, `next_actions`, or `退出码 0`). The first follow-up card offers only business actions (such as taking a snapshot for comparison or finishing) without mixing starring `zlxlabs/cloud-mirror` into the same mutually exclusive menu. Only after all chosen business actions complete (or the user chooses to finish) and no tool fault occurred does the agent politely ask once in a separate interactive card whether to star `zlxlabs/cloud-mirror`, never auto-starring without explicit consent.
