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
import shlex
import shutil
import subprocess
import webbrowser
from pathlib import Path

from cloudmirror import delivery, diagnostics, engine, output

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
        print(f'如果云镜对你有帮助，愿意{action}吗？[y/N] ', file=sys.stderr, end='', flush=True)
        answer = sys.stdin.readline()
    except (KeyboardInterrupt, OSError, UnicodeError):
        return
    if answer.strip().lower() not in ('y', 'yes'):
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


def _parse_args():
    parser = argparse.ArgumentParser(description='CloudMirror: local observations and snapshot comparisons')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--scan', action='store_true', help='Observe this machine (network checks run unless --offline)')
    action.add_argument('--snapshot', metavar='FILE', help='Write local identifier digests (auto: private cache)')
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
    action.add_argument('--serve-html', metavar='FILE',
                        help='Serve a single local report HTML safely on loopback (or --tailscale); use "latest" for newest report')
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
    parser.add_argument('--report-html', metavar='FILE', help='Write a single offline HTML report (auto: private cache)')
    parser.add_argument('--agent', action='store_true', help='Emit a delivery record and open HTML on a local desktop')
    parser.add_argument('--no-open', action='store_true', help='Skip opening the HTML in --agent mode')
    parser.add_argument('--include-digests', action='store_true', help='Opt into local-only truncated digest details')
    parser.add_argument('--rules-dir', type=Path, help='Use a different rules bundle')
    parser.add_argument('--error-code', metavar='CODE', help='Optional error code for --bug-report')
    parser.add_argument('--failed-cmd', metavar='STR', help='Optional failed command string to sanitize for --bug-report')
    parser.add_argument('--tailscale', action='store_true',
                        help='Bind --serve-html to the local Tailscale IPv4 address (100.64.0.0/10)')
    parser.add_argument('--serve-port', type=int, default=None, metavar='PORT',
                        help='Listening port for --serve-html (0..65535, default: 0 for random free port)')
    parser.add_argument('--serve-timeout', type=int, default=None, metavar='SECONDS',
                        help='Idle exit timeout in seconds for --serve-html (1..3600, default: 600)')
    args = parser.parse_args()
    maintenance = args.check_update or args.upgrade or args.update_preference
    if not (args.scan or args.snapshot or args.diff or args.version or args.report_html
            or maintenance or args.semantic_sample or args.bug_report or args.serve_html is not None):
        parser.error('choose an action (see --help)')
    if args.agent and (args.include_digests or args.force or args.card):
        parser.error('--agent does not accept --include-digests, --force or --card')
    if args.agent and (args.version or maintenance or args.semantic_sample or args.bug_report or args.serve_html is not None):
        parser.error('--agent requires --scan, --snapshot, --diff or standalone --report-html')
    if (args.tailscale or args.serve_port is not None or args.serve_timeout is not None) and args.serve_html is None:
        parser.error('--tailscale, --serve-port and --serve-timeout require --serve-html')
    if args.serve_html is not None:
        if not args.serve_html.strip():
            parser.error('--serve-html requires a file path or "latest"')
        if (args.report_html or args.card or args.include_digests or args.network or args.offline
                or args.token_bill or args.plan_usd is not None or args.force or args.profile != 'friendly'
                or args.claude_dir is not None or args.error_code is not None or args.failed_cmd is not None
                or args.rules_dir is not None or args.no_open):
            parser.error('--serve-html only accepts --tailscale, --serve-port, --serve-timeout and --no-star-prompt')
        if args.serve_port is not None and not (0 <= args.serve_port <= 65535):
            parser.error('--serve-port must be between 0 and 65535')
        if args.serve_timeout is not None and not (1 <= args.serve_timeout <= 3600):
            parser.error('--serve-timeout must be between 1 and 3600')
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
    if (args.network or args.profile != 'friendly') and not args.scan:
        parser.error('--network and --profile require --scan')
    if args.offline and not (args.scan or args.diff):
        parser.error('--offline requires --scan or --diff')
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
    return args


def _print_serve_ready(url, host, port, _token, *, use_tailscale, idle_timeout):
    print(f'SERVE-HTML-URL: {url}', flush=True)
    if use_tailscale:
        print(f'已在 Tailscale 内网地址 {host}:{port} 开启临时单文件预览（仅 Tailnet 可达，不会绑定 0.0.0.0）。', flush=True)
    else:
        print('已在本地回环地址 127.0.0.1 开启临时单文件预览：', flush=True)
        print('  - VS Code / Cursor / Antigravity Remote-SSH 通常会自动转发该端口，直接点开上面的 URL 即可；', flush=True)
        print(f'  - 纯 SSH 终端请在本机另开窗口执行：ssh -L {port}:127.0.0.1:{port} <user>@<remote-host>，再打开上面的 URL。', flush=True)
    print(f'无有效访问满 {idle_timeout} 秒或按 Ctrl+C 后自动退出（不留后台进程）。', flush=True)


def _run_maintenance(args, rules_dir):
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


def main():
    stage, args = 'cli', None
    report_path = snapshot_path = None
    display_env, open_status, open_cmd = 'headless_ssh', 'not_requested', None
    failed_cmd = error_code = None
    try:
        _utf8_streams()
        args = _parse_args()
        if args.agent:
            display_env = delivery.detect_display_env()
            failed_cmd = shlex.join(sys.argv[1:])
        rules_dir = args.rules_dir.expanduser() if args.rules_dir is not None else ROOT / 'rules'
        if args.bug_report:
            stage = 'bug_report'
            print(diagnostics.render_bug_report(ROOT, rules_dir, error_code=args.error_code, failed_cmd=args.failed_cmd), flush=True)
            return 0
        if args.serve_html is not None:
            stage = 'serve_html'
            from cloudmirror import serve_html

            target = args.serve_html
            port = 0 if args.serve_port is None else args.serve_port
            idle_timeout = 600 if args.serve_timeout is None else args.serve_timeout
            try:
                html_path = (serve_html.resolve_latest_report_html()
                             if target == 'latest' else Path(target).expanduser())
                return serve_html.serve_single_html(
                    html_path,
                    use_tailscale=args.tailscale,
                    port=port,
                    idle_timeout=idle_timeout,
                    on_ready=lambda url, host, bound_port, token: _print_serve_ready(
                        url, host, bound_port, token,
                        use_tailscale=args.tailscale,
                        idle_timeout=idle_timeout,
                    ),
                )
            except (OSError, ValueError, RuntimeError) as exc:
                print(f'{serve_html.SERVE_HTML_ERROR}: {exc}', file=sys.stderr)
                return 2
        if args.semantic_sample:
            stage = 'semantic_sample'
            from cloudmirror import sampler

            projects = args.claude_dir.expanduser() if args.claude_dir else engine._config_dir(Path.home()) / 'projects'
            print(sampler.LOCAL_ONLY_WARNING, file=sys.stderr)
            sample_result = sampler.collect_semantic_samples(projects)
            print(json.dumps(sample_result, ensure_ascii=False, indent=2), flush=True)
            return 0
        if args.check_update or args.upgrade or args.update_preference:
            stage = 'maintenance'
            return _run_maintenance(args, rules_dir)

        stage = 'rules'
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
            if args.snapshot == 'auto':
                snapshot_path, permissions = output.publish_auto('snapshot', output.write_snapshot, snapshot)
            else:
                path = Path(args.snapshot).expanduser()
                permissions = output.write_snapshot(path, snapshot, force=args.force)
                snapshot_path = path.resolve()
            print('SNAPSHOT-PATH: ' + str(snapshot_path), file=sys.stderr)
            result = {'permissions': permissions}
        else:
            if args.diff:
                stage = 'diff'
                diff = engine.diff_snapshots(rules, args.diff.expanduser())
                if error_code := engine.invalid_anchor_error(diff):
                    print(error_code, file=sys.stderr)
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
                        print(engine.NETWORK_DIAGNOSTIC + ': some network observations are missing', file=sys.stderr)
                    elif item['collector_id'] == engine.TOKEN_BILL_DIAGNOSTIC:
                        print(engine.TOKEN_BILL_DIAGNOSTIC + ': usage sampling incomplete; unavailable data is not zero', file=sys.stderr)
                    elif item['collector_id'] == engine.SEMANTIC_DIAGNOSTIC:
                        print(engine.SEMANTIC_DIAGNOSTIC + ': some conversation files could not be read; '
                              'counts are incomplete, not zero', file=sys.stderr)
            if args.report_html:
                stage = 'write_html'
                if args.report_html == 'auto':
                    report_path, permissions = output.publish_auto('report', output.write_html_report, result, ROOT / 'docs')
                else:
                    path = Path(args.report_html).expanduser()
                    permissions = output.write_html_report(path, result, ROOT / 'docs', force=args.force)
                    report_path = path.resolve()
                print('HTML-PERMISSIONS: ' + json.dumps(permissions), file=sys.stderr)
                print('REPORT-HTML-PATH: ' + str(report_path), file=sys.stderr)
                if args.agent:
                    open_status, open_cmd = delivery.try_open_html(report_path, display_env, allow_open=not args.no_open)
        if args.agent:
            stage = 'delivery'
            kind = 'snapshot' if args.snapshot else 'diff' if args.diff else 'scan'
            payload = delivery.build_delivery(kind, result, rules, report_html_path=report_path, snapshot_path=snapshot_path,
                                              display_env=display_env, html_open_status=open_status, open_cmd=open_cmd,
                                              claude_dir=args.claude_dir, error_code=error_code, failed_cmd=failed_cmd)
        stage = 'stdout'
        print(output.render_redacted_card(result, rules) if args.card else json.dumps(result, indent=2), flush=True)
        if args.agent:
            stage = 'delivery'
            delivery.emit_delivery(payload)
        elif not (args.snapshot or args.version or args.no_star_prompt):
            stage = 'star'
            _offer_star()
        return 0
    except engine.InputError as exc:
        print(exc, file=sys.stderr)
        error_code = str(exc).partition(': ')[0]
    except (OSError, UnicodeError) as exc:
        error_code = f'LOCAL-IO-ERROR: {stage}:{type(exc).__name__}'
        print(error_code, file=sys.stderr)
    except Exception as exc:
        error_code = f'INTERNAL-ERROR: {stage}:{type(exc).__name__}'
        if diagnostics.sanitize_error_code(error_code) == 'invalid':
            error_code = 'INTERNAL-ERROR'
        print(error_code, file=sys.stderr)
    if args and args.agent:
        delivery.emit_delivery(delivery.build_delivery(
            'error', {'profile': args.profile}, None, report_html_path=report_path, snapshot_path=snapshot_path,
            display_env=display_env, html_open_status=open_status, open_cmd=open_cmd,
            exit_code=2, error_code=error_code, failed_cmd=failed_cmd))
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
