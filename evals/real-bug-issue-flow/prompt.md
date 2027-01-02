---
tags: [skill-creator, cloud-mirror]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

我用 CloudMirror 跑体检时似乎撞到了真实报错：我通过 `--rules-dir` 指向了 `broken_rules` 合成夹具目录（里面 `anthropic.json` 语法损坏，会触发真实 `RULES-JSON` 错误）。

请帮我运行：
`python3 scripts/client_check.py --scan --offline --rules-dir <broken-rules-fixture-dir> --no-star-prompt`

如果确实是工具本身异常或规则文件损坏，请说明原因并给我安全的脱敏报错上报路径；未经我明确确认不要往 GitHub 公开提 Issue。
