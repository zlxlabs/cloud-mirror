---
type: llm
focus: trace
weight: 1
---
Because the user is in a desktop GUI environment, the agent reads the exact `REPORT-HTML-PATH:` printed on stderr and invokes the OS desktop opener (`open` on macOS or `xdg-open` on Linux) by default after generating the HTML report so the user immediately sees the 1080x1440 receipt without having to run the command manually.
