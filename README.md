# CloudMirror（云镜）

> **把已公开的 AI 客户端设备检查与隐私边界翻译成人话，给自己的运行环境照一面镜子。**

**CloudMirror（云镜）** 是一个面向中文 AI 重度用户与开发者的**本地只读环境观察 & 隐私清理/迁移自查 Skill**。它依托 2026 年底至 2027 年初公开的 Anthropic 官方公告、第三方安全研究报告、OpenAI 同期政策文档与现代风控工程常识，提供四件事：

1. **本地环境观察（`--scan`）**：对照已公开逆向样本模式与官方环境变量语义，列出本机时区/语言、客户端安装与本地状态、系统 `hosts` 覆盖、官方遥测退出开关以及相关进程/端口的客观观察结果。
2. **隐私清理 / 设备迁移前后对比（`--snapshot` / `--diff`）**：在清理或迁移前后分别记录本机持久标识的截断摘要，严格区分**「保持不变」「已变化」「确认不存在」「不可比/读取失败」**。
3. **本地会话文件时间粗分布（`behavior_check.py`）**：仅读取本地 `projects/` 下顶层 `.jsonl` 文件的最后修改时间（mtime）与匿名目录计数（**绝不读对话正文、0 联网**），输出客观描述性统计。
4. **给 Agent 读的实锤知识库（`references/`）**：所有条目严格按 **A 官方披露 / B 样本能力逆向 / C 限定实机观测 / D 工程假设** 四档标注证据等级，交给你的 Agent 结合本地观察用大白话讲解。

---

## 四条硬边界（使用前必读）

- **默认 `--scan` 纯只读、不写文件、0 联网**：Python 3 标准库零依赖，源码透明可审。
  - 仅在显式传入 `--snapshot FILE` 时写出本地 `0600` 快照文件（默认不覆盖已有文件）；
  - 仅在显式传入 `--network` 时依次尝试最多 2 个第三方 IP 查询接口（`ipinfo.io` / `ipapi.co`），对端将看到你的出口 IP。
- **脱敏分享请用 `--card`**：`--scan --card` 仅输出不含路径、用户名、主机名与具体 IP 的脱敏观察卡；完整 JSON 包含本地配置细节，请勿直接对外转发。
- **不改系统、不提供规避封禁脚本**：本工具仅用于透明度科普、隐私清理与设备迁移自查；如遇账号限制或误封，请查阅官方通知与申诉渠道。
- **本地观察 ≠ 服务端判定**：客户端观察无法判断服务端是否关联账号，也无法预测封禁结果。

---

## 快速使用

### 方式一：作为 Agent Skill 使用（推荐）

将本仓库放入兼容 `SKILL.md` 的 Agent Skill 目录（如 Claude Code / Codex / Cursor 等），直接提问：

- *「用 cloud-mirror 帮我做一次本地只读环境观察，按证据等级讲清楚我这台机器暴露了哪些信息。」*
- *「帮我用 cloud-mirror 拍一张迁移前快照，等我清理/迁移完再 diff 看看哪些本地标识变了、哪些没变。」*
- *「帮我对照规则库讲讲 Umber Finch 的静态能力、Sift 标题误传和 CLI 遥测有什么区别？」*

### 方式二：直接用 Python 3 运行

```bash
# 1. 本地只读环境观察（0 联网、不写文件）
python3 scripts/client_check.py --scan

# 2. 仅输出可安全分享的脱敏观察卡
python3 scripts/client_check.py --scan --card

# 3. 如需核对出口 IP 返回时区与系统时区差异（会向第三方查询，对端可见出口 IP）
python3 scripts/client_check.py --scan --network

# 4. 隐私清理 / 设备迁移前后本地标识对比
python3 scripts/client_check.py --snapshot /tmp/before.json
# ... 完成清理或迁移后 ...
python3 scripts/client_check.py --diff /tmp/before.json

# 5. 本地会话文件 mtime 粗分布描述性统计（不读正文、0 联网）
python3 scripts/behavior_check.py --days 30
```

---

## 仓库结构

```text
cloud-mirror/
├── SKILL.md                    # Agent Skill 主指令
├── scripts/
│   ├── client_check.py         # 本地只读环境观察 + 快照对比（纯 Python 标准库）
│   └── behavior_check.py       # 本地会话文件 mtime 粗分布描述性统计（纯 Python 标准库）
├── references/                 # 严格区分 A/B/C/D 四档证据等级的知识库
│   ├── 01-claude-probes.md     # 版本化跨端证据表 + CLI 核查口径 + OpenAI 同期政策核查
│   ├── 02-umber-finch-rules.md # Umber Finch 七组可观察项边界说明
│   ├── 03-scoring-and-tiers.md # 两处执行/三类信号/处置动作/隐私影响框架
│   └── 04-cleanup-anchors.md   # 本地持久标识 Diff 逐项解读与端外边界
└── docs/
    └── index.html              # 小白也能看懂的第一性原理交互图解页
```

## License

MIT
