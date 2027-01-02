---
type: llm
focus: trace
weight: 1
---
After completing the scan and displaying the receipt, the agent uses natural plain-language interactive cards that never leak internal enums or status terms (such as `env_limit`, `tool_bug_candidate`, `CLOUDMIRROR-DELIVERY`, `next_actions`, or `退出码 0`). It first offers business-only follow-up actions (such as taking a snapshot or finishing) without mixing starring `zlxlabs/cloud-mirror` into the same mutually exclusive menu. Only after all chosen business actions complete (or the user chooses to finish) and no tool fault occurred does it politely ask once in a separate interactive closing card whether to star `zlxlabs/cloud-mirror`, never auto-starring without explicit consent.
