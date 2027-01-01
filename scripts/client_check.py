#!/usr/bin/env python3
"""CloudMirror's read-only local CLI and opt-in artifact writer."""

import sys

sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path

from cloudmirror import engine, output

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description='CloudMirror: local observations and snapshot comparisons')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--scan', action='store_true', help='Observe this machine (offline by default)')
    action.add_argument('--snapshot', metavar='FILE', type=Path, help='Write local identifier digests')
    action.add_argument('--diff', metavar='FILE', type=Path, help='Compare a stored snapshot to this machine')
    action.add_argument('--version', action='store_true', help='Print tool and rules versions')
    parser.add_argument('--network', action='store_true', help='Opt into one third-party egress lookup')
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
                scan = engine.run_scan(rules, include_network=args.network)
                if args.network:
                    state = scan['probes']['network']['state']
                    print('NETWORK-LOOKUP: ' + state + ' (the provider can see the request IP)', file=sys.stderr)
                result = output.redact_scan(scan, rules, include_digests=args.include_digests)
            if args.report_html:
                permissions = output.write_html_report(args.report_html, result, ROOT / 'docs', force=args.force)
                print('HTML-PERMISSIONS: ' + json.dumps(permissions), file=sys.stderr)
    except engine.InputError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print('LOCAL-IO-ERROR', file=sys.stderr)
        return 2
    print(output.render_redacted_card(result) if args.card else json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
