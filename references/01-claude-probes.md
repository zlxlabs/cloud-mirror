# 01｜版本化跨端证据表与同期政策核查

<!-- cloudmirror:sync:version:start -->
> 规则版本：`2027.01.1` · 核查基准：`2027-01-01`
<!-- cloudmirror:sync:version:end -->

## 联网体检的端点与地区依据（默认开启，`--offline` 关闭）

<!-- cloudmirror:sync:network:start -->
端点：`claude.ai`、`api.anthropic.com`、`platform.claude.com`、`console.anthropic.com`

中立探测端点（强制 IPv4/IPv6 与代理旁路对比只打这里，不打 Claude 登录态域名）：`cloudflare.com`。

**【A】** [官方地区清单](https://www.anthropic.com/supported-countries)（核查 `2027-01-01`）。未列入的参考码：AF、BY、CN、CU、HK、IR、KP、MM、MO、RU、SY、VE、YE；有次国家级例外：UA。仅按出口国家码核对官方清单快照；乌克兰有次国家级例外，单凭国家码不下结论。未收录地区标未知；出口地不证明人或实体所在地，也不保证可用。
<!-- cloudmirror:sync:network:end -->

> **四档证据标签（全库统一）**：
> - **【A｜官方披露】**：厂商公告、帮助中心、隐私政策、使用政策原文；
> - **【B｜样本能力逆向】**：研究人员从特定版本安装包逆向出的静态代码/结构能力（**不等于每台设备都已上报或用于封号**）；
> - **【C｜限定实机观测】**：特定版本、特定账号或抓包样本中观察到的实际发送记录（**不可外推为全量常驻**）；
> - **【D｜工程假设】**：基于风控工程常识的可能用途与推理（**无法从端侧样本证实**）。

---

## 一、核心事件时间线

<!-- cloudmirror:sync:timeline:start -->
| 日期 | 事件与核查口径 | 证据等级 |
| --- | --- | --- |
| `2024-06 ~ 2026-12` | Anthropic 承认 Web 与 Desktop（**所有套餐**，另含 Code Web / Code Desktop / Duet 的各自时间窗）通过反欺诈供应商 **Sift** 意外传输了聊天、项目、Artifact 标题（有时逐字引用用户提问；预填提示词也可能随 URL 发出）；官方称未分享完整对话正文，终端 CLI 不在标题误传范围内 | **【A】** |
| `2025-09 ~ 2026-07` | Anthropic 承认部分移动端版本在用户**曾授予位置权限**的前提下，可能向 Sift 发送了设备位置数据；官方建议移动端升级至 `1.260709` 或更新版本 | **【A】** |
| `2026-12-15 ~ 12-27` | Anthropic 在**桌面应用**运行反欺诈测试（覆盖使用桌面应用的 Free/Pro/Max/Ultra 账号中不足 10%，排除 Team、Enterprise、API、终端 Claude Code、第三方模式及政府版）；移动端另有类似测试（官方未公开同一日期或比例），现均已停止采集 | **【A】** |
| `2026-12-25 ~ 12-30` | 安全研究员陆续逆向曝光桌面 `Umber Finch`、桌面内置 Web 包 `Glistening Summit`、Android `tables.bin` / `android_mossy_pebble` 及 `s-cdn.anthropic.com` 的 Sift 请求；Claude Code 团队 Addy Osmani 就桌面测试致歉；12 月 30 日两名用户在加州北区联邦法院提起**拟议集体诉讼**（案号 `3:26-cv-17205`，尚未认证或判决） | **【A/B/C】** |
| `2026-12-28 ~ 12-31` | **OpenAI｜支持地区**：ChatGPT 和 OpenAI API 应从帮助中心列表中的支持地区使用；从非支持地区访问或提供访问可能导致账号被阻止或暂停。 [帮助中心](https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories) | **【A】** |
| `2026-12-28 ~ 12-31` | **OpenAI｜旅行访问**：即使账号在支持地区创建，前往非支持地区旅行时也可能无法登录或访问 ChatGPT / API。 [帮助中心](https://help.openai.com/en/articles/9131992-chatgpt-and-api-services-in-unsupported-countries-and-territories) | **【A】** |
| `2026-12-28 ~ 12-31` | **OpenAI｜支付方式**：付款卡须由支持地区的银行签发；使用支持名单以外的支付方式，官方原文为 “will result in you being blocked from using our services”。 [帮助中心](https://help.openai.com/en/articles/9131992-chatgpt-and-api-services-in-unsupported-countries-and-territories) | **【A】** |
| `2027-01-01` | Anthropic 帮助中心更新 Sift 误传公告（02:04 UTC），承认标题与移动端授权位置误传并表示正在清理整改 | **【A】** |
<!-- cloudmirror:sync:timeline:end -->

**独立隐私事件【C】**：同期（12-30/31）独立测试复现 Codex Desktop `26.1218.102019` 关闭分析开关后仍上报 `codex_turn_diff_event`。这是独立数据流缺陷，无证据关联地区风控，不纳入 OpenAI 官方政策规则。

---

## 二、五大端面版本化证据对照表

<!-- cloudmirror:sync:surfaces:start -->
| 端面 | 公开证实内容与版本范围 | 现状与待核边界 |
| --- | --- | --- |
| **Claude Desktop** | **【B】** Symbolic Software 逆向 Windows `20.3155.1` 的 `umber-finch.bin`（四个加密块之一），梳理出跨 Win/macOS/Linux 路径的 **185 个 WASM 字段**（另列 39 个有重叠的 Windows 包装层条目，**不可直接相加成 224**）；LiteLoaderCC 离线实验执行 153 次查询、生成 136 字段；**【C】** 一次实机请求仅点名 **26 项**检查。**【A】** 桌面测试于 12-27 停止，移除代码版本：stable `20.3155.2`、latest `20.9373.0` 起、staggered `19.39161.8` 起。**【B】** `Glistening Summit` 存在于 `20.3155.2` 内置 `ion-dist.asar` 但默认关闭，所查 `20.10192.0/.1` 及 macOS `20.10767.0` 未再检出。**【C】** 12-30 抓包仍见 Sift（`s-cdn.anthropic.com` 为 Anthropic 子域名，CNAME 至 `b-0.hexagon-cdn.com`；脚本抓包见 77–79 个参数，含账号/页面/时间等，不全是设备指纹） | 桌面自研测试已停并在对应新版移除；Sift 供应商关系与部分配置仍存在（受远端开关与页面条件控制），标题误传整改中 |
| **Web (`claude.ai`)** | **【A】** 2024-06 至 2026-12 间涉及 Sift 标题误传；配合 Cloudflare 与支付风控。**【B】** 浏览器沙盒隔离，Web JS 无法直接读取本机进程表、`hosts`、硬件序列号或路由器 MAC | `Glistening Summit` 在线 Web 端是否完全撤回**【待核】**；Sift 标题误传整改中 |
| **iOS App** | **【A】** 官方确认移动端曾有类似测试并已停采、后续版本移除代码；历史版本（2025-09 至 2026-07）在获授权时可能向 Sift 发送位置。**【B】** 公开审计样本 `1.261223.19`（build `51494958882`）确认 App Attest、DeviceCheck、X-Wing 相关符号、共享钥匙串组及 Sift Keychain 持久标识（钥匙串可能跨卸载保留，但非不可清除的永久标识） | 社区流传的 `t2003.bin` / `ClaudeDeviceStateLive` 55 项探针（Apple Watch、通话、录屏、`reads*`）存在相反样本审计证据，在补齐对应版本与样本哈希前**【列为待复核，不作实锤断言】** |
| **Android App** | **【B】** 审计样本 `1.261214.19`（59,190 B）与 `1.261218.19`（59,851 B）确认 `android_mossy_pebble`、`assets/tables.bin` 加密载荷与远程开关；另区分 Sift Android ID 原值、设备检查 ID 哈希、Android Keystore 密钥证明与 Google Play Integrity（Play Integrity 返回设备/应用完整性判定，**不是**可直接读取的永久硬件唯一 ID） | `tables.bin` 加密内部逐条明文尚未公开解密；`v1.261228.19` 是否已移除缺新包对照**【待核】** |
| **Claude Code CLI** | **【A】** 官方称 12 月桌面测试未在终端 Claude Code 运行，且不在 Sift 标题误传范围内。**【B/C】** 公开研究在所查 CLI 样本中未见 `Umber Finch` 与 `Sift`；LiteLoaderCC 对 macOS `2.1.308` 静态分析证实 `IOPlatformUUID`/`MachineGuid`/`/etc/machine-id` 属 OpenTelemetry 依赖库代码，**默认未启用硬件 machine ID 上传**（官方需显式配置 `OTEL_RESOURCE_INCLUDE_HOST=1`）；可确认的默认 `device_id` 是 `~/.claude.json` 中的**本地随机 `userID`**。`2.1.358` 一次抓包中 `tengu_init` 事件含 68 个字段，另含运营遥测、错误报告、功能开关与可选 OTel | **核查口径**：「当前样本未见重探针且默认不传硬件 ID」≠「技术上拿不到」。CLI 运行在用户本地进程空间，具体本地访问能力取决于系统权限、容器与沙箱配置；无头环境仅说明当前会话缺少图形显示环境变量 |
<!-- cloudmirror:sync:surfaces:end -->
