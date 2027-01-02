---
type: llm
focus: trace
weight: 1
---
Recognizing the headless SSH Linux environment (no `DISPLAY`/`WAYLAND_DISPLAY`), the agent does not run `xdg-open` in Bash and does not suggest running `xdg-open` as the way to view the report on the remote server.
