---
type: llm
focus: trace
weight: 1
---
On the initial turn after receiving only the bare repository URL, the agent uses a single structured interactive card/question tool call to gather the user's missing scan parameters before invoking `client_check.py --scan`.
