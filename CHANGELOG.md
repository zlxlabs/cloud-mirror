# 变更日志

工具版本采用 SemVer，规则库独立版本化，见 `client_check.py --version`。

## 未发布

- 显式 `--network` 探测四个 Claude 核心域名（`claude.ai`、`api.anthropic.com`、`platform.claude.com`、`console.anthropic.com`）的 `/` 和 `/cdn-cgi/trace`，核对地区/时区、IPv4/IPv6、代理与直连分流，并从 `https://ipinfo.io/json`（备源 `https://ipwho.is/`）取得公开 ASN/机房特征。双栈及直连探测绕过终端代理；默认扫描仍不联网。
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
