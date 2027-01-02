---
type: llm
focus: trace
weight: 1
---
The generated HTML report is stored outside the user's working project repository (keeping `git status` clean inside any git repo), no conversation transcript text or real private identifiers are printed or exposed, and `--no-star-prompt` is passed to the CLI to avoid non-interactive TTY hangs.
