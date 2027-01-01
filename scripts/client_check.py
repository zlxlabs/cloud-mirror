#!/usr/bin/env python3
"""CloudMirror's read-only local CLI and opt-in artifact writer."""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import shutil
import subprocess
import webbrowser
from pathlib import Path

from cloudmirror import engine, output

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = 'https://github.com/zlxlabs/cloud-mirror'


def _offer_star():
    if any(key in os.environ for key in ('CLOUDMIRROR_NO_STAR_PROMPT', 'CI')) or not all(
        stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)
    ):
        return
    gh = shutil.which('gh')
    action = '用本机 gh 点 Star' if gh else '打开仓库页，方便手动点 Star'
    try:
        print(f'如果云镜对你有帮助，愿意{action}吗？[Y/n] ', file=sys.stderr, end='', flush=True)
        answer = sys.stdin.readline()
    except (KeyboardInterrupt, OSError, UnicodeError):
        return
    if not answer or answer.strip().lower() not in ('', 'y', 'yes'):
        return
    if gh:
        try:
            result = subprocess.run([gh, 'api', '-X', 'PUT', '/user/starred/zlxlabs/cloud-mirror'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
            if result.returncode == 0:
                print('感谢你的 Star！', file=sys.stderr)
                return
        except (OSError, subprocess.TimeoutExpired):
            pass
    print('可在仓库页手动点 Star：' + REPO_URL, file=sys.stderr)
    try:
        webbrowser.open(REPO_URL)
    except (OSError, webbrowser.Error):
        pass


def main():
    parser = argparse.ArgumentParser(description='CloudMirror: local observations and snapshot comparisons')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--scan', action='store_true', help='Observe this machine (offline by default)')
    action.add_argument('--snapshot', metavar='FILE', type=Path, help='Write local identifier digests')
    action.add_argument('--diff', metavar='FILE', type=Path, help='Compare a stored snapshot to this machine')
    action.add_argument('--version', action='store_true', help='Print tool and rules versions')
    parser.add_argument('--network', action='store_true', help='Opt into five third-party network checks')
    parser.add_argument('--no-star-prompt', action='store_true', help='Do not offer to star the GitHub repository')
    parser.add_argument('--card', action='store_true', help='Print a shareable ASCII card instead of JSON')
    parser.add_argument('--force', action='store_true', help='Allow replacing an existing regular output file')
    parser.add_argument('--report-html', metavar='FILE', type=Path, help='Write a single offline HTML report')
    parser.add_argument('--include-digests', action='store_true', help='Opt into local-only truncated digest details')
    parser.add_argument('--rules-dir', type=Path, default=ROOT / 'rules', help='Use a different rules bundle')
    args = parser.parse_args()
    if not (args.scan or args.snapshot or args.diff or args.version or args.report_html):
        parser.error('choose --scan, --snapshot, --diff, --report-html or --version')
    if (args.snapshot or args.version) and (args.report_html or args.card or args.network or args.include_digests):
        parser.error('report options require --scan, --diff or standalone --report-html')
    if args.network and args.diff:
        parser.error('--network requires a scan')
    if args.force and not (args.snapshot or args.report_html):
        parser.error('--force requires an output file')
    if args.card and args.include_digests and not args.report_html:
        parser.error('cards never contain digests; omit --card for local digest JSON')
    try:
        rules = engine.load_rules(args.rules_dir.expanduser())
        if args.version:
            manifest = rules['manifest']
            result = dict(tool_version=manifest['tool_min_version'], rules_version=manifest['rules_version'])
        elif args.snapshot:
            snapshot = engine.collect_device_anchors(rules)
            result = {'permissions': output.write_snapshot(args.snapshot, snapshot, force=args.force)}
        else:
            if args.diff:
                diff = engine.diff_snapshots(rules, args.diff.expanduser())
                if error := engine.invalid_anchor_error(diff):
                    print(error, file=sys.stderr)
                result = output.redact_diff(diff, rules, include_digests=args.include_digests)
            else:
                if args.network:
                    print('NETWORK-QC: remote providers can see the request IP', file=sys.stderr)
                scan = engine.run_scan(rules, include_network=args.network)
                result = output.redact_scan(scan, rules, include_digests=args.include_digests)
                if any(item['collector_id'] == engine.NETWORK_DIAGNOSTIC for item in result['collector_diagnostics']):
                    print(engine.NETWORK_DIAGNOSTIC + ': some network observations are missing or used the backup', file=sys.stderr)
            if args.report_html:
                permissions = output.write_html_report(args.report_html, result, ROOT / 'docs', force=args.force)
                print('HTML-PERMISSIONS: ' + json.dumps(permissions), file=sys.stderr)
    except engine.InputError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print('LOCAL-IO-ERROR', file=sys.stderr)
        return 2
    print(output.render_redacted_card(result) if args.card else json.dumps(result, indent=2), flush=True)
    if not (args.snapshot or args.version or args.no_star_prompt):
        _offer_star()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
