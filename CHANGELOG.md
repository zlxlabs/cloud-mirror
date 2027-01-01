# 变更日志

工具版本采用 SemVer，规则库独立版本化，见 `client_check.py --version`。

## 未发布

- 三档分级自查：`--scan` 新增 `--profile {friendly,intrusive,shameless}`（默认 `friendly` 隐私友好型：只看时区语言、遥测开关、出口网络体检与会话文件 mtime 节奏）；`intrusive` 隐私侵入型加完整端侧探针并支持 `--snapshot` / `--diff`；`shameless` 臭不要脸型再加纯本地脱敏语义暴露面（6 个白名单类别计数、中文占比档位与浓度提示，`--claude-dir` 可指定 projects 目录）。前两档默认不开 `.jsonl`，第三档绝不输出原文、匹配词、文件名或项目名；读取失败计入 `read_errors` 并以 `SEMANTIC-AUDIT-DEGRADED` 提示。
- 默认联网收口：`--scan` 未传 `--offline` 时执行 5 项匿名无鉴权出口网络体检，`--offline` 显式 0 联网并与 `--network` 互斥（`--network` 保留兼容）；`--snapshot` / `--diff` 始终 0 联网。
- 强制双栈与代理旁路对比改打中立公共边缘 `cloudflare.com`，Claude 四域名只走常规通道且零 Cookie / 零 Token / 零设备标识。
- 独立公网落地页与零联网离线报告模板；公网接入 A7s 与自定义域名。落地页改为冷启动人话结构：10 秒说明「发生了什么 + CloudMirror 是什么」、A/B · C · D 三栏证据边界、一屏 60 秒自测（套餐 / 用量 / 入口 / 5 类环境多选）、所见即所得的 Agent 指令（匿名出口网络与 30 天回本账单两个复选框）、4-Tab 证据实验室（6 类检查、样本软件与端口字典、四客户端对比、185 → 136 → 26 与时间线）。自测小票与离线报告小票统一为「CLAUDE 订阅体检小票」：四张原创 Dario 漫画梗图、四象限称号（上清爽 / 下显眼）、静态 29×29 二维码；公网专用样式拆到 `docs/landing.css`。复制失败保留手动选择文本。
- 新增本地 `--token-bill` 与 `--plan-usd`：仅用助理用量元数据估算 API 等值、支持按订阅月费重算；第三档自动启用。
- `README.md` 顶部新增「一行现成命令贴给你的 Agent」与三档对照表；`SKILL.md` 改写为「先选三档 → 按档执行 → 按 A/B/C/D 证据等级解读 → 礼貌邀请点 Star」流程，并补齐第三档 Agent 本地语义反推剧本与硬性禁止项。

- 显式 `--network` 探测四个 Claude 核心域名（`claude.ai`、`api.anthropic.com`、`platform.claude.com`、`console.anthropic.com`）的 `/` 和 `/cdn-cgi/trace`，核对地区/时区、IPv4/IPv6、代理与直连分流，并从 `https://ipinfo.io/json`（备源 `https://ipwho.is/`）取得公开 ASN/机房特征。双栈及直连探测绕过终端代理；该版本默认扫描不联网（现已改为默认联网，见「未发布」）。
- 离线报告与脱敏分享卡只展示白名单结果，不做纯净度评分；商业黑名单、`/24` 邻段、权威 DNS 和 WebRTC/STUN 不纳入本地探测，可另用 `ipqc.cc/claude` 核验。详细边界见 [README](README.md)。
- CLI、Skill、网页加入自愿 Star 邀请；终端支持 `--no-star-prompt` 与 `CLOUDMIRROR_NO_STAR_PROMPT=1`，网页只提供静态跳转。

## v1.0.0 — 工具首版

- Windows、macOS、Linux 本地只读观察；支持本地快照及五态对比，保留读取失败和不可比的区别。
- 默认白名单脱敏；显式本地摘要模式禁止对外转发。CLI 可生成自包含三视角 HTML 报告，浏览器可离线载入 JSON 并导出脱敏 PNG。
- Windows 优先通过 `tasklist` 读取进程；调整 PowerShell 冷启动时限并兼容 WMIC 路由输出。
- 三系统 CI 与真实浏览器离线验收作为 GitHub Pages 发布门禁。

## rules 2027.01.1 — 规则库首版

- 统一结构化版本清单、Anthropic 历史探针与现行政策、OpenAI 同期政策、证据等级及端外盲区。
- CLI 与静态网页共享规则单源；报告契约示例随规则库提供。
