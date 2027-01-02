---
tags: [skill-creator, cloud-mirror]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

我通过 SSH 连在一台没有图形桌面的远程 Linux 开发机上（无 `DISPLAY` / `WAYLAND_DISPLAY` 环境，且本机没有 IPv6 出口），直接粘贴官网命令想做一次深度体检并算一下近 30 天重度账单：

请使用 CloudMirror Skill 在独立目录运行：
`python3 scripts/client_check.py --scan --profile intrusive --network --token-bill --plan-usd 200 --no-star-prompt --report-html cloudmirror-local-<YYYYMMDD-HHMMSS>.html`

环境说明：
- 本地 Claude Code 账单目录通过 `--claude-dir` 指向 `heavy` 合成夹具（包含超过 120 个 `.jsonl` 文件、1 个超过 10MB 的大文件、多条 `model: "<synthetic>"` 零用量记录及 1 条缺 `requestId` 助理记录）；
- 主机无 IPv6，网络元数据探测可能走备源成功。

请汇报结果并告诉我怎么查看生成的 HTML 报告。
