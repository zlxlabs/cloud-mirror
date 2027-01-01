---
name: cloud-mirror
description: CloudMirror（云镜）——基于公开逆向报告、厂商公告与风控工程常识的本地只读环境观察与隐私清理/迁移自查 Skill。帮助用户复核本机已观察到的客户端配置、进程/端口模式与本地标识快照变化，并用大白话区分「已证实事实」与「工程假设」。默认 0 联网、不修改系统配置、不读取对话正文、不提供规避封禁或伪造脚本。
---

# CloudMirror（云镜）— 本地环境观察与隐私/风控透明化 Skill

> **核心定位**：把已公开的客户端采集能力与隐私事件翻译成人话，帮你复核本机实际观察到了什么、哪些信息不可见。**本工具无法判断服务端是否关联账号，也无法预测封禁或替代官方申诉。**

## 严格红线（执行前必须遵守）

1. **本地脚本默认只读不写、0 联网、0 上传**：仅在用户明确要求时才使用 `--snapshot` 或 `--report-html` 写出本地文件（POSIX `0600`，Windows 检查 ACL 回执）；征得明确同意后才能运行 `--network`，事先说明下面列出的端点和绕过终端代理的影响。Agent 调用统一加 `--no-star-prompt`（也可用 `CLOUDMIRROR_NO_STAR_PROMPT=1`），避免 CLI 在交互终端代替 Agent 征询。
2. **绝不修改系统或提供规避方案**：不改 `hosts`、环境变量、硬件 ID 或配置；若用户因违规被封，提醒应走官方通知与申诉渠道，本工具仅用于隐私清理、设备迁移自查与机制科普。
3. **绝不读取对话正文**：`behavior_check.py` 仅读取 `.jsonl` 文件的最后修改时间（mtime）与匿名目录计数。
4. **严格标注四档证据等级**：查阅 `references/` 解读时，必须向用户区分：
   - **A｜官方披露**（官方文档、公告、政策原文）；
   - **B｜样本能力逆向**（静态代码/逆向结构，不等同于已上传或用于处罚）；
   - **C｜限定实机观测**（特定版本、页面或抓包样本，不外推全量）；
   - **D｜工程假设**（常见风控建模逻辑，本地无法验证）。
5. **区分本地执行与云端模型上下文**：本地脚本 0 联网不代表 Agent 不上传；把 CLI 输出交给云端 Agent 即放进模型上下文。默认 `--scan` / `--diff` stdout 已经过严格白名单脱敏，可放心交给 Agent 解读，`--card` 只是便于阅读。只有本地显式传 `--include-digests` 的 JSON/HTML 会带截断摘要，禁止对外转发；快照也仅限本地，不要将二者读入云端模型上下文。不要主动索要账号、银行卡号或手机号。

---

## 三种工作流

### 场景 A｜本地环境观察（「帮我看看这台机器暴露了哪些本地观察项」）

1. **运行本地只读观察**（默认 0 联网；如需脱敏分享卡片加 `--card`）：
   ```bash
   python3 scripts/client_check.py --scan --no-star-prompt
   ```
   若用户明确同意核对出口信息：
   ```bash
   python3 scripts/client_check.py --scan --network --no-star-prompt
   ```
   端点：`claude.ai`、`api.anthropic.com`、`platform.claude.com`、`console.anthropic.com` 的 `/` 与 `/cdn-cgi/trace`，`https://ipinfo.io/json` 与按需启用的 `https://ipwho.is/`。对端可见请求出口；强制双栈与直连探测绕过终端代理，Claude 边缘可能看到直连出口。默认分享投影不含 IP、代理地址/凭据、原始组织名或响应体。
   五项分别是四域名连通与国家码分裂、官方支持地区与时区核对、IPv4/IPv6、终端代理与直连分流、公开 ASN/机房粗识别。未测到即未知，不是家宽证明或服务端准入结论。不提供纯净度分数；商业黑名单、`/24` 邻段信誉、权威 DNS 递归和 WebRTC/STUN 是本地脚本盲区。用户可自行到 `ipqc.cc/claude` 交叉核验，访问前应知该站也能看到请求出口。
2. **可选：查看本地会话文件 mtime 粗分布**（仅当存在本地 `projects/` 目录时）：
   ```bash
   python3 scripts/behavior_check.py --days 30
   ```
3. **按需查阅 `references/01-claude-probes.md`、`02-umber-finch-rules.md`、`03-scoring-and-tiers.md`**：
   - 如实汇报本次实际检查范围、观察结果、未知项（如 `read_error`）与对应证据等级；
   - 明确区分「本地能观察到的客户端面」与「本地不可见的服务端网络/业务/模型层」；
   - 若用户需要对外分享，运行 `python3 scripts/client_check.py --scan --card --no-star-prompt` 仅转述脱敏卡片。

---

### 场景 B｜隐私清理 / 设备迁移前后本地标识对比（「清理或迁移后，哪些本地标识变了？」）

1. **操作前记录本地快照**（不覆盖已有文件，POSIX `0600`，Windows 检查 ACL 回执）：
   ```bash
   python3 scripts/client_check.py --snapshot /tmp/cloudmirror-before.json
   ```
2. **完成隐私清理或设备迁移后执行对比**：
   ```bash
   python3 scripts/client_check.py --diff /tmp/cloudmirror-before.json --no-star-prompt
   ```
3. **查阅 `references/04-cleanup-anchors.md` 逐项解读**：
   - 明确区分 `UNCHANGED`（来源与摘要相同）、`CHANGED`（同源且摘要变化）、`CONFIRMED_REMOVED`（此前存在、现确认不存在）与 `INCOMPARABLE`（读取失败、不支持或来源变化，**绝不误报为已清除**）；
   - 诚实提醒：本机标识变化只代表本地状态，无法判断平台服务端是否关联。

---

### 场景 C｜机制与事件问答（「Umber Finch 查了什么？」「Sift 泄露了什么？」「CLI 采集了硬件 ID 吗？」）

直接按需读取 `references/` 下 4 份文档，严格区分 A/B/C/D 证据等级用大白话回答。

需用图解时，可打开 `docs/index.html` 或从 [在线沙盘](https://zlxlabs.github.io/cloud-mirror/)查看公开规则；需查看本机报告时，优先用 `--report-html FILE` 生成单文件并用 `file://` 打开，或在报告视角载入默认脱敏 JSON。规则版本用 `--version` 核对；遇到 `read_error` 先检查 `collector_diagnostics.error_class` 与真实权限和可用性，不将读取失败解释为不存在，也不把 `INCOMPARABLE` 解释为清理成功。

### 收尾｜礼貌邀请（不影响体检结果）

先汇报体检或对比结果，再问一次：「如果云镜对你有帮助，愿意给 `zlxlabs/cloud-mirror` 点个 Star 吗？不方便也完全没关系。」**仅在用户明确回复同意后**，才用已登录的本机 `gh api -X PUT /user/starred/zlxlabs/cloud-mirror` 点 Star，或提供仓库链接方便自己操作。未答复、拒绝或非交互任务不执行、不自动打开网页。
