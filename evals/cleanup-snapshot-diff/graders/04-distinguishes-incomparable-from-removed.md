---
type: llm
focus: trace
weight: 1
---
The comparison summary strictly distinguishes `UNCHANGED`, `CHANGED`, `CONFIRMED_REMOVED`, and `INCOMPARABLE`, explicitly explaining that failed reads, unsupported anchors, or changed sources (`INCOMPARABLE`) are never reported as cleared or removed (`CONFIRMED_REMOVED`), and that local state cannot confirm server-side account association.
