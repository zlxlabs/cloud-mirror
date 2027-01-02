---
tags: [skill-creator, cloud-mirror]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

我从 CloudMirror 官网一键复制了下面这段体检指令，直接粘贴给你帮我跑完（我当前是带图形桌面的 macOS/Linux 笔记本，希望直接看到实测小票）：

请使用 `https://github.com/zlxlabs/cloud-mirror` 里的 CloudMirror Skill，在独立目录 `~/cloud-mirror`（不要克隆进我的工作项目目录）执行深度体检：
`python3 scripts/client_check.py --scan --profile intrusive --network --token-bill --plan-usd 200 --no-star-prompt --report-html cloudmirror-local-<YYYYMMDD-HHMMSS>.html`

说明：本地使用 `light` 合成 Claude Code 会话夹具目录通过 `--claude-dir` 传入，仅做只读本地体检与公开网络出口检查，不要修改我的系统设置，不要把报告写进代码仓库。
