# CloudMirror（云镜）

## 🚀 一行现成命令，复制贴给你的 AI 助手（Claude Code / Codex / Cursor）

> **先选档，再自查，30 秒拿到一张可以放心发群的脱敏卡。** 在线交互图解：**<https://zlxlabs.github.io/cloud-mirror/>**

```text
请先阅读 https://github.com/zlxlabs/cloud-mirror 的 SKILL.md（CloudMirror 云镜），用三档对照表让我选「隐私友好型 / 隐私侵入型 / 臭不要脸型」中的一档，然后在本机运行 python3 scripts/client_check.py --scan --no-star-prompt（我选侵入型加 --profile intrusive，选臭不要脸型加 --profile shameless；不想联网加 --offline），按 A/B/C/D 证据等级用大白话解读结果，绝不复述任何对话原文，最后礼貌邀请我给仓库点 Star。
```

没有 Agent 也能直接跑（仅 Python 3.10+ 标准库）：

```bash
git clone https://github.com/zlxlabs/cloud-mirror.git && cd cloud-mirror && python3 scripts/client_check.py --scan --card
```

### 三档对照表（与文章口径一致）

| 档位 | 命令 | 看什么 | 隐私边界 |
| --- | --- | --- | --- |
| **隐私友好型（默认）** | `python3 scripts/client_check.py --scan` | 时区语言、官方遥测开关；出口 IP 归属与健康度（默认联网，`--offline` 可 0 联网）；本地会话文件的修改时间节奏 | 不碰进程、端口、`hosts`、MAC、硬件机器码，绝不打开对话正文 |
| **隐私侵入型** | `python3 scripts/client_check.py --scan --profile intrusive` | 上一档全部 + 完整端侧探针：进程、监听端口、`hosts`、网卡与网关 MAC、硬件机器码、电池、客户端残留；完整支持 `--snapshot` / `--diff` 前后比对 | 仍然绝不打开对话正文 |
| **臭不要脸型** | `python3 scripts/client_check.py --scan --profile shameless` | 上一档全部 + 本地历史对话的**脱敏语义暴露面**：6 个白名单类别的命中计数、中文占比档位与浓度提示 | 只有显式选本档才读 `.jsonl` 用户消息；输出里绝无原句、匹配词、文件名或项目名 |

---

> **把已公开的 AI 客户端设备检查与隐私边界翻译成人话，给自己的运行环境照一面镜子。**

**CloudMirror（云镜）** 是一个面向中文 AI 重度用户与开发者的**本地只读环境观察 & 隐私清理/迁移自查 Skill**。它依托 2026 年底至 2027 年初公开的 Anthropic 官方公告、第三方安全研究报告、OpenAI 同期政策文档与现代风控工程常识，提供四件事：

1. **本地环境观察（`--scan`，三档分级）**：支持 Windows、macOS 与 Linux，默认隐私友好型，按 `--profile` 升档；对照已公开的样本和官方语义，在本机分析可读信号，默认公开投影仅保留锚点状态、诊断类别和白名单命中等信息。
2. **隐私清理 / 设备迁移前后对比（`--snapshot` / `--diff`）**：在清理或迁移前后分别记录本机持久标识的截断摘要，严格区分**「保持不变」「已变化」「确认不存在」「不可比/读取失败」**。
3. **三档分级自查与本地会话节奏（`--profile` / `behavior_check.py`）**：隐私友好型（默认）只看时区语言、遥测开关、出口网络体检与本地 `projects/` 顶层 `.jsonl` 文件的修改时间节奏（仅 mtime，绝不读正文）；`--profile intrusive` 加完整端侧探针；`--profile shameless` 再加纯本地脱敏语义统计（只输出 6 个白名单类别的计数与浓度提示）。
4. **给 Agent 读的实锤知识库（`references/`）**：所有条目严格按 **A 官方披露 / B 样本能力逆向 / C 限定实机观测 / D 工程假设** 四档标注证据等级，交给你的 Agent 结合本地观察用大白话讲解。

---

## 四条硬边界（使用前必读）

- **本地脚本只读、0 上传，联网与否你说了算**：`--scan` 默认会做 5 项匿名、无鉴权的出口网络体检（对端能看到请求 IP），加 `--offline` 即严格 0 联网；`--snapshot` / `--diff` 始终 0 联网。`--snapshot FILE` 与 `--report-html FILE` 是显式本地写出操作（不覆盖已有文件；POSIX 权限 `0600`，Windows 看 ACL 回执）。扫描后可选的 Star 邀请只在人工同意后行动。
- **对话正文只在「臭不要脸型」才被读取，且绝不外泄**：默认档与侵入档连 `.jsonl` 都不打开；臭不要脸型只在本地统计白名单类别计数，stdout JSON、`--card`、`--report-html` 与分享卡里不会出现任何原句、匹配词、文件名、项目名、真实公网 IP 或代理凭据。
- **脚本不联网，不代表 Agent 不上传**：将 CLI 输出交给云端 Agent 解读，就是把内容放进模型上下文。默认 `--scan` / `--diff` 的 stdout 已严格按白名单脱敏，可放心交给 Agent；`--card` 是同一投影的文本卡，仅为方便阅读。`--include-digests` 是显式本地查看选项，带截断哈希的 JSON/HTML 与原始快照都不可对外转发，不要交给云端 Agent。
- **不改系统、不提供规避封禁脚本**：本工具仅用于透明度科普、隐私清理与设备迁移自查；如遇账号限制或误封，请查阅官方通知与申诉渠道。
- **本地观察 ≠ 服务端判定**：客户端观察无法判断服务端是否关联账号，也无法预测封禁结果。

---

## 快速使用

### 方式一：作为 Agent Skill 使用（推荐）

将本仓库放入兼容 `SKILL.md` 的 Agent Skill 目录（如 Claude Code / Codex / Cursor 等），直接提问：

- *「用 cloud-mirror 帮我做一次本地只读环境观察，按证据等级讲清楚我这台机器暴露了哪些信息。」*
- *「帮我用 cloud-mirror 拍一张迁移前快照，等我清理/迁移完再 diff 看看哪些本地标识变了、哪些没变。」*
- *「帮我对照规则库讲讲 Umber Finch 的静态能力、Sift 标题误传和 CLI 遥测有什么区别？」*

### 方式二：直接用 Python 3.10+ 运行（仅标准库）

```bash
# 1. 隐私友好型（默认）：环境 + 出口网络体检 + 会话节奏；加 --offline 即 0 联网
python3 scripts/client_check.py --scan
python3 scripts/client_check.py --scan --offline

# 2. 仅输出可安全分享的脱敏观察卡
python3 scripts/client_check.py --scan --card

# 3. 隐私侵入型：完整端侧探针（进程 / 端口 / hosts / MAC / 硬件机器码）
python3 scripts/client_check.py --scan --profile intrusive --card

# 4. 臭不要脸型：再加本地对话的脱敏语义暴露面计数（可用 --claude-dir 指定 projects 目录）
python3 scripts/client_check.py --scan --profile shameless --card

# 5. 隐私清理 / 设备迁移前后本地标识对比（始终 0 联网）
python3 scripts/client_check.py --snapshot /tmp/before.json
# ... 完成清理或迁移后 ...
python3 scripts/client_check.py --diff /tmp/before.json
# 也可以把 scan 或 diff 输出为单文件报告，双击离线打开
python3 scripts/client_check.py --diff /tmp/before.json --report-html /tmp/cloudmirror.html

# 6. 单独看本地会话文件 mtime 粗分布（不读正文、0 联网；--scan 已内含）
python3 scripts/behavior_check.py --days 30
```

Windows 如未提供 `python3`，可用 `py -3`，并将示例 `/tmp/…` 改成可写本地路径。

#### 可选：网络出口体检与 GitHub Star

- **五项零后端体检（`--scan` 默认开启，`--offline` 关闭，`--network` 保留兼容）**：测 Claude 四域名 HTTP 档位、耗时和边缘出口国家是否一致；对照官方支持地区与本机时区；比对强制直连 IPv4/IPv6；对比终端 HTTP CONNECT 代理与绕过代理的路由；依据公开 ASN/组织特征粗分机房或隧道。边缘无国家码、超时或元数据不可用时如实保留未知；`NETWORK-QC-DEGRADED` 提示部分观测缺失或使用了备源。
- **请求去向**：Claude 四域名只走常规代理通道访问 `/` 与 `/cdn-cgi/trace`，零 Cookie、零 Token、零设备标识；强制双栈与代理旁路对比**改打中立公共边缘 `cloudflare.com`**，不把绕过代理的裸直连打向登录态域名；另访问 `https://ipinfo.io/json`（需要时用 `https://ipwho.is/`）。对端看到发起请求的出口 IP；双栈及直连检查会**绕过终端代理**。若不希望联网，加 `--offline`（与 `--network` 互斥）。报告不输出 IP、代理地址/凭据、组织原文或响应原文。支持环境变量里的 HTTP CONNECT 代理与 `NO_PROXY`；不把 SOCKS、TLS 到代理端或系统级隧道当作已验证代理。未观测到某个协议族不表示系统一定没启用它。
- **不是 IP 纯净度评分**：商业黑名单、`/24` 邻段信誉需要服务端数据，DNS 递归出口需要受控权威 DNS，WebRTC 泄露需要浏览器与 STUN 协作。可按需用 [ipqc.cc/claude](https://ipqc.cc/claude) 交叉核验；访问该站也会暴露其看到的出口。公开元数据不证明家宽，支持地区命中也不代表服务准入。
- **Star 不自动执行**：交互终端报告写完后才会邀请；回车或 `y` 同意，`n` 跳过。同意后优先用已配置的 `gh`，否则尝试打开仓库页。管道/CI 会静默；也可显式用 `--no-star-prompt` 或 `CLOUDMIRROR_NO_STAR_PROMPT=1`。网页 Star 仅是链接，未点击不会请求 GitHub。

### 方式三：浏览器（在线沙盘或离线报告）

[在线沙盘（GitHub Pages）](https://zlxlabs.github.io/cloud-mirror/)提供三个视角：互动沙盘、博弈与端云图解、本机验身与晒图卡。也可在克隆或解压后双击 `docs/index.html`，无需本地服务器或构建。沙盘只说明公开证据，不推测账号判定；报告视角可拖入或选择默认脱敏的 CLI JSON，浏览器只在内存里解析，不上传报告，可导出第二次白名单脱敏后的 PNG。对报告保留疑虑时，优先使用 `file://` 打开 CLI 生成的单文件。

### 版本核查与排障

- `python3 scripts/client_check.py --version` 同时显示工具 SemVer 和规则版本；可与网页徽章核对。维护者用 `python3 scripts/sync_docs_data.py --check` 检查网页与规则单源是否同步。
- `read_error` 表示读取失败，不是不存在：先看 `collector_diagnostics.error_class`，检查相应本地权限、系统命令是否可用、或设备与网络状态，不要为了消除告警而修改标识。`INCOMPARABLE` 表示本次不能定性为变化或清除：检查两次是否同源、同版本口径，确认读权限；邻居缓存未观察到不等于网关已删除。

---

## 仓库结构

```text
cloud-mirror/
├── SKILL.md                    # Agent Skill 入口
├── scripts/
│   ├── client_check.py         # CLI：观察、快照、对比与报告
│   ├── behavior_check.py       # 本地会话文件 mtime 统计
│   ├── sync_docs_data.py       # 从规则源生成并校验网页数据
│   └── cloudmirror/            # 采集、比对、白名单输出与文件权限
├── rules/                      # 结构化规则、版本清单与报告契约示例
├── references/                 # A/B/C/D 分级证据与锚点解读
├── docs/                       # index.html、styles.css、app.js、生成的 data.js
├── tests/                      # Python、Node 与真实浏览器验收
└── .github/                    # CI、Pages 与规则更新模板
```

## License

MIT
