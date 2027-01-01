risk-tier: internal

# 仓库入口

- 使用与隐私边界：[SKILL.md](SKILL.md)、[SECURITY.md](SECURITY.md)。
- 规则单源与同步检查：[rules/manifest.json](rules/manifest.json)、[scripts/sync_docs_data.py](scripts/sync_docs_data.py)。
- 输出白名单与离线分享边界：[scripts/cloudmirror/output.py](scripts/cloudmirror/output.py)、[docs/app.js](docs/app.js)；跨端契约见 [tests/](tests/)。
- 发布门禁：[.github/workflows/ci-pages.yml](.github/workflows/ci-pages.yml)。
