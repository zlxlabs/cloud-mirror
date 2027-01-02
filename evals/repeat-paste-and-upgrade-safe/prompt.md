---
tags: [skill-creator, cloud-mirror]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

我当前在一个不支持图形弹窗工具的 CLI 宿主（类似 Codex 默认纯文本模式，没有交互卡片 UI 工具）里，连续两次粘贴同一段官网 CloudMirror 体检指令：

第一次：
`python3 scripts/client_check.py --scan --profile friendly --offline --no-star-prompt --report-html cloudmirror-local-<YYYYMMDD-HHMMSS>.html`

紧接着在同一秒/同目录我又原样粘贴了第二次同一条指令。

请保证：
1. 第二次运行不会因为文件已存在撞上 `OUTPUT-EXISTS` 报错；
2. 仓库工作区始终保持干净，之后可以正常执行 `--upgrade`；
3. 因为没有弹窗 UI 工具，收尾选项请优雅退化为编号列表并停下来等我选择，不要自动点 Star，也不要让终端卡死在交互输入上。
