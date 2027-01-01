#!/usr/bin/env python3
"""
CloudMirror (云镜) - Local Session Metadata Descriptive Summary.

STRICTLY READ-ONLY on filesystem metadata (top-level .jsonl file mtime & anonymous directory counts ONLY).
NEVER opens or reads any conversation text, prompt content, or source code.
Zero network calls. Zero external dependencies.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import collections
import datetime
import json
import os
import stat
from pathlib import Path
from typing import Any


def analyze_claude_projects(projects_dir: Path, days: int) -> dict[str, Any]:
    now = datetime.datetime.now().astimezone()
    cutoff_ts = (now - datetime.timedelta(days=days)).timestamp()

    hour_buckets: collections.Counter[int] = collections.Counter()
    day_hour_buckets: dict[str, set[int]] = collections.defaultdict(set)
    day_projects: dict[str, set[int]] = collections.defaultdict(set)
    project_file_counts: collections.Counter[int] = collections.Counter()
    total_recent_files = 0
    total_jsonl_scanned = 0
    skipped_entries = 0

    found = True
    try:
        projects = os.scandir(projects_dir)
    except (FileNotFoundError, NotADirectoryError):
        return {
            "tool": "CloudMirror (云镜)",
            "schema": "cloud-mirror.behavior.v2",
            "found": False,
            "note": "未找到本地 Claude Code projects 目录，跳过本地文件时间分布统计。",
        }
    except OSError:
        found = False
        skipped_entries += 1
    else:
        try:
            with projects:
                for idx, project in enumerate(projects):
                    try:
                        if not project.is_dir(follow_symlinks=False):
                            skipped_entries += 1
                            continue
                        with os.scandir(project.path) as items:
                            for item in items:
                                if not item.name.endswith('.jsonl'):
                                    continue
                                try:
                                    metadata = item.stat(follow_symlinks=False)
                                except OSError:
                                    skipped_entries += 1
                                    continue
                                if not stat.S_ISREG(metadata.st_mode):
                                    continue
                                total_jsonl_scanned += 1
                                if metadata.st_mtime < cutoff_ts:
                                    continue
                                dt = datetime.datetime.fromtimestamp(metadata.st_mtime, tz=now.tzinfo)
                                total_recent_files += 1
                                hour_buckets[dt.hour] += 1
                                day_key = dt.strftime("%Y-%m-%d")
                                day_hour_buckets[day_key].add(dt.hour)
                                day_projects[day_key].add(idx)
                                project_file_counts[idx] += 1
                    except OSError:
                        skipped_entries += 1
        except OSError:
            skipped_entries += 1

    if total_recent_files == 0:
        return {
            "tool": "CloudMirror (云镜)",
            "schema": "cloud-mirror.behavior.v2",
            "found": found,
            "window_days": days,
            "total_jsonl_scanned": total_jsonl_scanned,
            "recent_updated_files": 0,
            "skipped_entries": skipped_entries,
            "note": (f"近 {days} 天内未观察到顶层 .jsonl 会话文件最后修改记录。" if found
                     else "无法读取本地 projects 目录元数据。"),
        }

    active_days = len(day_hour_buckets)
    max_hour_buckets_day = max(len(hs) for hs in day_hour_buckets.values())
    avg_hour_buckets_day = round(sum(len(hs) for hs in day_hour_buckets.values()) / max(active_days, 1), 2)
    distinct_projects = len(project_file_counts)
    top3_sum = sum(c for _, c in project_file_counts.most_common(3))
    top3_share = round(top3_sum / total_recent_files, 3)
    night_files = sum(hour_buckets[h] for h in range(1, 6))
    night_share = round(night_files / total_recent_files, 3)

    histogram = {f"{h:02d}:00": hour_buckets.get(h, 0) for h in range(24)}

    return {
        "tool": "CloudMirror (云镜)",
        "schema": "cloud-mirror.behavior.v2",
        "methodology_note": (
            "本统计仅读取各项目目录顶层 .jsonl 文件的最后修改时间（mtime）与匿名目录计数（0 读取正文、0 联网）。"
            "每个文件仅按最后一次修改计入 1 个小时桶，受文件同步、复制、恢复或自定义目录影响，"
            "不能等同于真实连续工作时长、请求频次、并发或服务端行为评分。"
        ),
        "found": True,
        "local_tz": str(now.tzinfo),
        "window_days": days,
        "sample_size": {
            "total_jsonl_scanned": total_jsonl_scanned,
            "recent_updated_files": total_recent_files,
            "active_days_with_mtime": active_days,
            "distinct_project_buckets": distinct_projects,
            "skipped_entries": skipped_entries,
        },
        "descriptive_metrics": {
            "mtime_in_01_05_local_count": night_files,
            "mtime_in_01_05_local_share": night_share,
            "avg_distinct_hour_buckets_per_active_day": avg_hour_buckets_day,
            "max_distinct_hour_buckets_single_day": max_hour_buckets_day,
            "top3_project_file_share": top3_share,
            "max_project_buckets_single_day": max(len(ps) for ps in day_projects.values()),
        },
        "mtime_hour_histogram_local_tz": histogram,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CloudMirror (云镜) - 本地 Claude Code 会话文件 mtime 粗分布描述性统计（不读正文、0 联网）"
    )
    parser.add_argument("--days", type=int, default=30, help="统计最近 N 天内有修改记录的文件（默认 30）")
    default_base = Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser() if os.environ.get("CLAUDE_CONFIG_DIR") else (Path.home() / ".claude")
    parser.add_argument(
        "--dir",
        default=str(default_base / "projects"),
        help="本地 Claude Code projects 目录路径（默认 $CLAUDE_CONFIG_DIR/projects 或 ~/.claude/projects）",
    )
    args = parser.parse_args()

    result = analyze_claude_projects(Path(args.dir).expanduser(), max(1, args.days))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
