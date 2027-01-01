# 变更日志

工具版本采用 SemVer，规则库独立版本化，见 `client_check.py --version`。

## v1.0.0 — 工具首版

- Windows、macOS、Linux 本地只读观察；支持本地快照及五态对比，保留读取失败和不可比的区别。
- 默认白名单脱敏；显式本地摘要模式禁止对外转发。CLI 可生成自包含三视角 HTML 报告，浏览器可离线载入 JSON 并导出脱敏 PNG。
- Windows 优先通过 `tasklist` 读取进程；调整 PowerShell 冷启动时限并兼容 WMIC 路由输出。
- 三系统 CI 与真实浏览器离线验收作为 GitHub Pages 发布门禁。

## rules 2027.01.1 — 规则库首版

- 统一结构化版本清单、Anthropic 历史探针与现行政策、OpenAI 同期政策、证据等级及端外盲区。
- CLI 与静态网页共享规则单源；报告契约示例随规则库提供。
