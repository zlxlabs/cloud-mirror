---
name: cloud-mirror
description: CloudMirror（云镜）——基于公开逆向报告、厂商公告与风控工程常识的本地只读环境观察与隐私清理/迁移自查 Skill。帮助用户复核本机已观察到的客户端配置、进程/端口模式与本地标识快照变化，并用大白话区分「已证实事实」与「工程假设」。默认 0 联网、不修改系统配置、不读取对话正文、不提供规避封禁或伪造脚本。
---

# CloudMirror（云镜）— 本地环境观察与隐私/风控透明化 Skill

> **核心定位**：把已公开的客户端采集能力与隐私事件翻译成人话，帮你复核本机实际观察到了什么、哪些信息不可见。**本工具无法判断服务端是否关联账号，也无法预测封禁或替代官方申诉。**

## 严格红线（执行前必须遵守）

1. **默认只读不写、0 联网**：`--scan` 纯只读且 0 联网；仅在用户显式同意时才使用 `--network`（需提前告知第三方查询点可见出口 IP）或 `--snapshot`（写出本地 `0600` 快照文件）。
2. **绝不修改系统或提供规避方案**：不改 `hosts`、环境变量、硬件 ID 或配置；若用户因违规被封，提醒应走官方通知与申诉渠道，本工具仅用于隐私清理、设备迁移自查与机制科普。
3. **绝不读取对话正文**：`behavior_check.py` 仅读取 `.jsonl` 文件的最后修改时间（mtime）与匿名目录计数。
4. **严格标注四档证据等级**：查阅 `references/` 解读时，必须向用户区分：
   - **A｜官方披露**（官方文档、公告、政策原文）；
   - **B｜样本能力逆向**（静态代码/逆向结构，不等同于已上传或用于处罚）；
   - **C｜限定实机观测**（特定版本、页面或抓包样本，不外推全量）；
   - **D｜工程假设**（常见风控建模逻辑，本地无法验证）。
5. **保护用户隐私**：不主动索要用户的银行卡号、手机号或具体账号；分享摘要时只使用 `--scan --card` 输出的脱敏观察卡，避免把完整 JSON 带入外部对话。

---

## 三种工作流

### 场景 A｜本地环境观察（「帮我看看这台机器暴露了哪些本地观察项」）

1. **运行本地只读观察**（默认 0 联网；如需脱敏分享卡片加 `--card`）：
   ```bash
   python3 scripts/client_check.py --scan
   ```
   若用户明确同意核对出口 IP 与系统时区字符差异（提前告知会向 `ipinfo.io` / `ipapi.co` 发起请求）：
   ```bash
   python3 scripts/client_check.py --scan --network
   ```
2. **可选：查看本地会话文件 mtime 粗分布**（仅当存在本地 `projects/` 目录时）：
   ```bash
   python3 scripts/behavior_check.py --days 30
   ```
3. **按需查阅 `references/01-claude-probes.md`、`02-umber-finch-rules.md`、`03-scoring-and-tiers.md`**：
   - 如实汇报本次实际检查范围、观察结果、未知项（如 `read_error`）与对应证据等级；
   - 明确区分「本地能观察到的客户端面」与「本地不可见的服务端网络/业务/模型层」；
   - 若用户需要对外分享，运行 `python3 scripts/client_check.py --scan --card` 仅转述脱敏卡片。

---

### 场景 B｜隐私清理 / 设备迁移前后本地标识对比（「清理或迁移后，哪些本地标识变了？」）

1. **操作前记录本地快照**（写出 `0600` 本地文件，不覆盖已有文件）：
   ```bash
   python3 scripts/client_check.py --snapshot /tmp/cloudmirror-before.json
   ```
2. **完成隐私清理或设备迁移后执行对比**：
   ```bash
   python3 scripts/client_check.py --diff /tmp/cloudmirror-before.json
   ```
3. **查阅 `references/04-cleanup-anchors.md` 逐项解读**：
   - 明确区分 `UNCHANGED`（来源与摘要相同）、`CHANGED`（同源且摘要变化）、`CONFIRMED_REMOVED`（此前存在、现确认不存在）与 `INCOMPARABLE`（读取失败、不支持或来源变化，**绝不误报为已清除**）；
   - 诚实提醒：本机标识变化只代表本地状态，无法判断平台服务端是否关联。

---

### 场景 C｜机制与事件问答（「Umber Finch 查了什么？」「Sift 泄露了什么？」「CLI 采集了硬件 ID 吗？」）

直接按需读取 `references/` 下 4 份文档，严格区分 A/B/C/D 证据等级用大白话回答。
