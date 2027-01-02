#!/usr/bin/env python3
"""CloudMirror's local observations and explicit maintenance CLI."""

import sys

if sys.version_info < (3, 10):
    sys.stderr.write('PYTHON-VERSION-UNSUPPORTED: CloudMirror requires Python 3.10+ (detected %d.%d.%d)\n' % sys.version_info[:3])
    raise SystemExit(2)

sys.dont_write_bytecode = True

import argparse
import json
import math
import os
import shutil
import subprocess
import webbrowser
from pathlib import Path

from cloudmirror import engine, output

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = 'https://github.com/zlxlabs/cloud-mirror'


def _utf8_streams():
    """Windows consoles default to cp1252/gbk; Chinese output must never crash the CLI."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')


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
    _utf8_streams()
    parser = argparse.ArgumentParser(description='CloudMirror: local observations and snapshot comparisons')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--scan', action='store_true', help='Observe this machine (network checks run unless --offline)')
    action.add_argument('--snapshot', metavar='FILE', type=Path, help='Write local identifier digests')
    action.add_argument('--diff', metavar='FILE', type=Path, help='Compare a stored snapshot to this machine')
    action.add_argument('--version', action='store_true', help='Print tool and rules versions')
    action.add_argument('--check-update', action='store_true', help='Check public tool and rules versions')
    action.add_argument('--upgrade', action='store_true', help='Explicitly fast-forward a clean Git installation')
    action.add_argument('--update-snooze', action='store_const', dest='update_preference', const='snooze',
                        help='Snooze notifications for the last available update')
    action.add_argument('--update-disable', action='store_const', dest='update_preference', const='disable',
                        help='Persistently turn off update checks')
    action.add_argument('--update-enable', action='store_const', dest='update_preference', const='enable',
                        help='Re-enable update checks')
    action.add_argument('--semantic-sample', action='store_true',
                        help='Print local-only scrubbed excerpts for Agent review (never share; 0 network, 0 writes)')
    action.add_argument('--bug-report', action='store_true',
                        help='Print a whitelisted redacted bug report and GitHub Issue URL (0 network, 0 writes)')
    network = parser.add_mutually_exclusive_group()
    network.add_argument('--network', action='store_true', help='Run the five network checks (default; kept for compatibility)')
    network.add_argument('--offline', action='store_true', help='Skip all network checks (zero connections)')
    parser.add_argument('--profile', choices=('friendly', 'intrusive', 'shameless'), default='friendly',
                        help='friendly: environment, network and session mtime rhythm only (default); '
                             'intrusive: add processes, ports, hosts, MAC/hardware ids; '
                             'shameless: add local redacted semantic counts from recent conversations')
    parser.add_argument('--claude-dir', metavar='DIR', type=Path,
                        help='Claude Code projects directory (default $CLAUDE_CONFIG_DIR/projects or ~/.claude/projects)')
    parser.add_argument('--token-bill', action='store_true', help='Estimate 30-day Claude Code API cost from local assistant usage (automatic in shameless)')
    parser.add_argument('--plan-usd', type=float, metavar='USD', help='Positive monthly plan price in USD (default: 200 when estimating)')
    parser.add_argument('--no-star-prompt', action='store_true', help='Do not offer to star the GitHub repository')
    parser.add_argument('--card', action='store_true', help='Print a shareable ASCII card instead of JSON')
    parser.add_argument('--force', action='store_true', help='Replace an output file or clear update cache and snooze')
    parser.add_argument('--report-html', metavar='FILE', type=Path, help='Write a single offline HTML report')
    parser.add_argument('--include-digests', action='store_true', help='Opt into local-only truncated digest details')
    parser.add_argument('--rules-dir', type=Path, help='Use a different rules bundle')
    parser.add_argument('--error-code', metavar='CODE', help='Optional error code for --bug-report')
    parser.add_argument('--failed-cmd', metavar='STR', help='Optional failed command string to sanitize for --bug-report')
    args = parser.parse_args()
    maintenance = args.check_update or args.upgrade or args.update_preference
    if not (args.scan or args.snapshot or args.diff or args.version or args.report_html
            or maintenance or args.semantic_sample or args.bug_report):
        parser.error('choose an action (see --help)')
    if args.semantic_sample and (
        args.report_html or args.card or args.include_digests or args.network or args.offline
        or args.token_bill or args.plan_usd is not None or args.force or args.profile != 'friendly'
        or args.error_code is not None or args.failed_cmd is not None or args.rules_dir is not None
    ):
        parser.error('--semantic-sample is local-only and only accepts --claude-dir and --no-star-prompt')
    if args.bug_report and (
        args.report_html or args.card or args.include_digests or args.network or args.offline
        or args.token_bill or args.plan_usd is not None or args.force or args.profile != 'friendly'
        or args.claude_dir is not None
    ):
        parser.error('--bug-report only accepts --error-code, --failed-cmd, --rules-dir and --no-star-prompt')
    if (args.error_code is not None or args.failed_cmd is not None) and not args.bug_report:
        parser.error('--error-code and --failed-cmd require --bug-report')
    if (args.snapshot or args.version or maintenance) and (args.report_html or args.card or args.network or args.include_digests):
        parser.error('report options require --scan, --diff or standalone --report-html')
    if (args.network or args.offline or args.profile != 'friendly') and not args.scan:
        parser.error('--network, --offline and --profile require --scan')
    if args.claude_dir and not (args.scan or args.semantic_sample):
        parser.error('--claude-dir requires --scan or --semantic-sample')
    if (args.token_bill or args.plan_usd is not None) and not args.scan:
        parser.error('--token-bill and --plan-usd require --scan')
    if args.plan_usd is not None and not (math.isfinite(args.plan_usd) and args.plan_usd > 0):
        parser.error('--plan-usd must be a finite positive number')
    if args.force and not (args.snapshot or args.report_html or args.check_update):
        parser.error('--force requires an output file or --check-update')
    if args.upgrade and args.rules_dir is not None:
        parser.error('--upgrade only updates the bundled rules')
    if args.card and args.include_digests and not args.report_html:
        parser.error('cards never contain digests; omit --card for local digest JSON')
    rules_dir = args.rules_dir.expanduser() if args.rules_dir is not None else ROOT / 'rules'
    if args.bug_report:
        from cloudmirror import diagnostics

        print(diagnostics.render_bug_report(ROOT, rules_dir, error_code=args.error_code, failed_cmd=args.failed_cmd), flush=True)
        return 0
    if args.semantic_sample:
        from cloudmirror import sampler

        projects = args.claude_dir.expanduser() if args.claude_dir else engine._config_dir(Path.home()) / 'projects'
        print(sampler.LOCAL_ONLY_WARNING, file=sys.stderr)
        sample_result = sampler.collect_semantic_samples(projects)
        print(json.dumps(sample_result, ensure_ascii=False, indent=2), flush=True)
        return 0
    if maintenance:
        from cloudmirror import updater

        try:
            if args.check_update:
                result = updater.check_update(ROOT, rules_dir, force=args.force)
                if result['status'] == 'check_failed':
                    print(updater.CHECK_FAILED, file=sys.stderr)
            elif args.upgrade:
                result = updater.upgrade(ROOT)
            else:
                result = updater.update_preference(ROOT, rules_dir, args.update_preference)
        except updater.UpdateError as exc:
            print(f'MAINTENANCE-ERROR: {exc}', file=sys.stderr)
            return 2
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired):
            print('MAINTENANCE-ERROR: unable to read versions or state, or complete the local command', file=sys.stderr)
            return 2
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    stage = 'rules'
    try:
        rules = engine.load_rules(rules_dir)
        if args.version:
            stage = 'version'
            from cloudmirror.updater import tool_version

            manifest = rules['manifest']
            try:
                # Legacy scripts/rules copies and explicit bundles retain their original version contract.
                legacy_copy = not (ROOT / '.git').exists() and not (ROOT / 'VERSION').exists()
                tool = manifest['tool_min_version'] if args.rules_dir is not None or legacy_copy else tool_version(ROOT)
            except ValueError:
                print('VERSION-INVALID', file=sys.stderr)
                return 2
            result = dict(tool_version=tool, rules_version=manifest['rules_version'])
        elif args.snapshot:
            stage = 'snapshot'
            snapshot = engine.collect_device_anchors(rules)
            result = {'permissions': output.write_snapshot(args.snapshot, snapshot, force=args.force)}
        else:
            if args.diff:
                stage = 'diff'
                diff = engine.diff_snapshots(rules, args.diff.expanduser())
                if error := engine.invalid_anchor_error(diff):
                    print(error, file=sys.stderr)
                result = output.redact_diff(diff, rules, include_digests=args.include_digests)
            else:
                stage = 'scan'
                if not args.offline:
                    print('NETWORK-QC: remote providers can see the request IP (add --offline for zero network)', file=sys.stderr)
                scan = engine.run_scan(rules, profile=args.profile, offline=args.offline,
                                       claude_dir=args.claude_dir.expanduser() if args.claude_dir else None,
                                       token_bill=args.token_bill, plan_usd=args.plan_usd)
                result = output.redact_scan(scan, rules, include_digests=args.include_digests)
                for item in result['collector_diagnostics']:
                    if item['collector_id'] == engine.NETWORK_DIAGNOSTIC:
                        print(engine.NETWORK_DIAGNOSTIC + ': some network observations are missing or used the backup', file=sys.stderr)
                    elif item['collector_id'] == engine.TOKEN_BILL_DIAGNOSTIC:
                        print(engine.TOKEN_BILL_DIAGNOSTIC + ': usage sampling incomplete; unavailable data is not zero', file=sys.stderr)
                    elif item['collector_id'] == engine.SEMANTIC_DIAGNOSTIC:
                        print(engine.SEMANTIC_DIAGNOSTIC + ': some conversation files could not be read; '
                              'counts are incomplete, not zero', file=sys.stderr)
            if args.report_html:
                stage = 'write_html'
                permissions = output.write_html_report(args.report_html, result, ROOT / 'docs', force=args.force)
                print('HTML-PERMISSIONS: ' + json.dumps(permissions), file=sys.stderr)
                print('REPORT-HTML-PATH: ' + str(args.report_html.expanduser().resolve()), file=sys.stderr)
    except engine.InputError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, UnicodeError) as exc:
        print(f'LOCAL-IO-ERROR: {stage}:{type(exc).__name__}', file=sys.stderr)
        return 2
    try:
        print(output.render_redacted_card(result, rules) if args.card else json.dumps(result, indent=2), flush=True)
    except (OSError, UnicodeError) as exc:
        print(f'LOCAL-IO-ERROR: stdout:{type(exc).__name__}', file=sys.stderr)
        return 2
    if not (args.snapshot or args.version or args.no_star_prompt):
        _offer_star()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
