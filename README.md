# CloudMirror（云镜）

> **把已公开的 AI 客户端设备检查与隐私边界翻译成人话，给自己的运行环境照一面镜子。**

**CloudMirror（云镜）** 是一个面向中文 AI 重度用户与开发者的**本地只读环境观察 & 隐私清理/迁移自查 Skill**。它依托 2026 年底至 2027 年初公开的 Anthropic 官方公告、第三方安全研究报告、OpenAI 同期政策文档与现代风控工程常识，提供四件事：

1. **本地环境观察（`--scan`）**：支持 Windows、macOS 与 Linux，对照已公开的样本和官方语义，在本机分析可读信号；默认公开投影仅保留锚点状态、诊断类别和白名单命中等信息。
2. **隐私清理 / 设备迁移前后对比（`--snapshot` / `--diff`）**：在清理或迁移前后分别记录本机持久标识的截断摘要，严格区分**「保持不变」「已变化」「确认不存在」「不可比/读取失败」**。
3. **本地会话文件时间粗分布（`behavior_check.py`）**：仅读取本地 `projects/` 下顶层 `.jsonl` 文件的最后修改时间（mtime）与匿名目录计数（**绝不读对话正文、0 联网**），输出客观描述性统计。
4. **给 Agent 读的实锤知识库（`references/`）**：所有条目严格按 **A 官方披露 / B 样本能力逆向 / C 限定实机观测 / D 工程假设** 四档标注证据等级，交给你的 Agent 结合本地观察用大白话讲解。

---

## 四条硬边界（使用前必读）

- **本地脚本默认只读、0 联网、0 上传**：`--scan` / `--diff` 默认不写文件、不查网络。`--snapshot FILE` 与 `--report-html FILE` 是显式本地写出操作（不覆盖已有文件；POSIX 权限 `0600`，Windows 看 ACL 回执）。网络体检仅在显式加入 `--network` 时运行；扫描后可选的 Star 邀请只在人工同意后行动。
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
# 1. 本地只读环境观察（0 联网、不写文件）
python3 scripts/client_check.py --scan

# 2. 仅输出可安全分享的脱敏观察卡
python3 scripts/client_check.py --scan --card

# 3. 如需显式核对出口信息（会向第三方查询，对端可见出口 IP）
python3 scripts/client_check.py --scan --network

# 4. 隐私清理 / 设备迁移前后本地标识对比
python3 scripts/client_check.py --snapshot /tmp/before.json
# ... 完成清理或迁移后 ...
python3 scripts/client_check.py --diff /tmp/before.json
# 也可以把 scan 或 diff 输出为单文件报告，双击离线打开
python3 scripts/client_check.py --diff /tmp/before.json --report-html /tmp/cloudmirror.html

# 5. 本地会话文件 mtime 粗分布描述性统计（不读正文、0 联网）
python3 scripts/behavior_check.py --days 30
```

Windows 如未提供 `python3`，可用 `py -3`，并将示例 `/tmp/…` 改成可写本地路径。

#### 可选：网络出口体检与 GitHub Star

- **五项零后端体检**：测 Claude 四域名 HTTP 档位、耗时和边缘出口国家是否一致；对照官方支持地区与本机时区；比对强制直连 IPv4/IPv6；对比终端 HTTP CONNECT 代理与绕过代理的路由；依据公开 ASN/组织特征粗分机房或隧道。边缘无国家码、超时或元数据不可用时如实保留未知；`NETWORK-QC-DEGRADED` 提示部分观测缺失或使用了备源。
- **请求去向**：访问 `claude.ai`、`api.anthropic.com`、`platform.claude.com`、`console.anthropic.com` 的 `/` 与 `/cdn-cgi/trace`，以及 `https://ipinfo.io/json`（需要时用 `https://ipwho.is/`）。对端看到发起请求的出口 IP；双栈及直连检查会**绕过终端代理**，可能向 Claude 边缘暴露直连出口。若不希望如此，不要启用 `--network`。报告不输出 IP、代理地址/凭据、组织原文或响应原文。支持环境变量里的 HTTP CONNECT 代理与 `NO_PROXY`；不把 SOCKS、TLS 到代理端或系统级隧道当作已验证代理。未观测到某个协议族不表示系统一定没启用它。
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
