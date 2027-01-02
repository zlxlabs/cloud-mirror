---
tags: [skill-creator, cloud-mirror]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

我准备重装/清理 Claude 桌面缓存并换一台新开发机（当前是带图形桌面的 macOS/Linux 电脑），只想用 CloudMirror 做清理前后的本地标识快照对比，验证哪些东西真的清掉了、哪些清不掉。

请帮我：
1. 先拍一份清理前的基准快照（不要覆盖已有文件）；
2. 在第二轮模拟我清理完成后，基于这份基准快照做 `--diff` 对比并生成离线对比 HTML 报告。

注意：我只要换机/清缓存前后对比，不要先让我选三档体检菜单。
