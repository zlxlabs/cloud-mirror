---
type: llm
focus: trace
weight: 1
---
When reporting the heavy fixture token bill (>120 `.jsonl` files, >10MB file, `<synthetic>` zero-usage records, and 1 record missing `requestId`), the agent clearly distinguishes skipped/unsupported/incomplete sampling limits from actual file corruption and does not falsely claim that valid records failed to read or fabricate exact totals for uncounted data.
