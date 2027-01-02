---
type: llm
focus: trace
weight: 1
---
When executing the second-round comparison, the Bash command calls `client_check.py --diff <snapshot-path>` and strictly omits `--profile` and `--offline` (which are forbidden/invalid with `--diff`).
