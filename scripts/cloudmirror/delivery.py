"""Local artifact locations, desktop handoff, and the Agent delivery projection."""

import datetime as dt
import errno
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from sync_docs_data import NETWORK_DIAGNOSTIC, PROFILES, SEMANTIC_DIAGNOSTIC, TOKEN_BILL_DIAGNOSTIC

from .diagnostics import sanitize_error_code, sanitize_failed_cmd

ROOT = Path(__file__).resolve().parents[2]
CLI = ('python3', 'scripts/client_check.py')
_AUTO_NAMES = {'report': ('reports', 'local', 'html'), 'snapshot': ('snapshots', 'before', 'json')}
_REGION_NAMES = dict(CN='中国', HK='香港', MO='澳门', TW='台湾', SG='新加坡', US='美国', JP='日本', GB='英国',
                     AU='澳大利亚', CA='加拿大', DE='德国', FR='法国', KR='韩国', UA='乌克兰')
_USER_ERRORS = {'RULES-PATH', 'RULES-PERMISSION', 'OUTPUT-EXISTS', 'OUTPUT-SYMLINK', 'OUTPUT-NOT-REGULAR',
                'INVALID-PROFILE', 'CLI-USAGE'}


_READONLY_ERRNOS = frozenset((errno.EACCES, errno.EROFS, errno.EPERM))


def _auto_root_candidates():
    if sys.platform == 'win32':
        base = Path(os.environ.get('LOCALAPPDATA') or tempfile.gettempdir())
        return [(base / 'cloudmirror', False)]
    candidates = []
    xdg = os.environ.get('XDG_CACHE_HOME')
    if xdg and xdg.strip():
        candidates.append((Path(xdg).expanduser() / 'cloudmirror', False))
    candidates.append((Path.home() / '.cache' / 'cloudmirror', False))
    candidates.append((Path(tempfile.gettempdir()) / f'cloudmirror-{os.getuid()}', True))
    unique = []
    seen = set()
    for root, strict_root in candidates:
        if root not in seen:
            seen.add(root)
            unique.append((root, strict_root))
    return unique


def _check_auto_dir(path, *, strict_mode):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError('unsafe auto output directory')
    if os.name != 'nt':
        mode = stat.S_IMODE(info.st_mode)
        # Older update-state writers may already own the shared cache root with mode 0755.
        if info.st_uid != os.getuid() or mode & 0o022 or (strict_mode and mode != 0o700):
            raise PermissionError('auto output directory is not private')


def _prepare_auto_dir(root, folder, *, strict_root):
    directory = root / folder
    if directory.resolve().is_relative_to(ROOT):
        raise PermissionError('auto output must be outside the installation')
    root.parent.mkdir(parents=True, exist_ok=True)
    for path, strict_mode in ((root, strict_root), (directory, True)):
        try:
            _check_auto_dir(path, strict_mode=strict_mode)
            continue
        except FileNotFoundError:
            pass
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        _check_auto_dir(path, strict_mode=strict_mode)
    if os.name != 'nt':
        fd, probe = tempfile.mkstemp(prefix='.cloudmirror-probe-', dir=directory)
        try:
            os.close(fd)
        finally:
            Path(probe).unlink(missing_ok=True)
    return directory


def resolve_auto_path(kind):
    folder, tag, extension = _AUTO_NAMES[kind]
    candidates = _auto_root_candidates()
    for index, (root, strict_root) in enumerate(candidates):
        try:
            directory = _prepare_auto_dir(root, folder, strict_root=strict_root)
            break
        except OSError as exc:
            if sys.platform == 'win32' or exc.errno not in _READONLY_ERRNOS or index == len(candidates) - 1:
                raise
    stamp = dt.datetime.now().strftime('%Y%m%d-%H%M%S')
    return directory.resolve() / f'cloudmirror-{tag}-{stamp}-{secrets.token_hex(2)}.{extension}'


def detect_display_env():
    if any(key in os.environ for key in ('SSH_CONNECTION', 'SSH_TTY', 'CI', 'CLOUDMIRROR_NO_OPEN')):
        return 'headless_ssh'
    if sys.platform == 'darwin':
        return 'macos_desktop'
    if sys.platform == 'win32':
        return 'windows_desktop'
    if sys.platform.startswith('linux') and (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')):
        return 'linux_desktop'
    return 'headless_ssh'


def _powershell_quote(text):
    return "'" + text.replace("'", "''") + "'"


def _command(*argv):
    if sys.platform == 'win32':
        return ' '.join(arg if re.fullmatch(r'[A-Za-z0-9_/.:=-]+', arg) else _powershell_quote(arg) for arg in argv)
    return shlex.join(argv)


def try_open_html(abs_path, display_env, allow_open=True):
    if display_env == 'headless_ssh':
        return 'no_desktop', None
    path = str(abs_path)
    if display_env == 'windows_desktop':
        command = 'Start-Process -FilePath ' + _powershell_quote(path)
    else:
        argv = ['open' if display_env == 'macos_desktop' else 'xdg-open', path]
        command = shlex.join(argv)
    if not allow_open:
        return 'skipped_no_open', command
    try:
        if display_env == 'windows_desktop':
            os.startfile(path)
        else:
            subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return 'failed', command
    return 'launched', command


def _bill_summary(bill):
    if not bill.get('checked'):
        return '未请求账单估算'
    plan = bill['plan_usd']
    price = f'月费 ${plan:g}'
    if bill['deduped_responses'] <= bill['unpriced_responses'] or not bill['total_tokens_m']:
        return f'尚无可计价样本 · {price}'
    cost = bill['estimated_api_usd']
    estimate = f'实测估算 ${cost:.2f} · {price}'
    if bill['read_errors'] or bill['unpriced_responses'] or bill['truncated_files']:
        if cost < plan:
            return f'部分统计 · 暂不判回本 · {estimate}'
        return f'至少已吃回 ${cost:.2f}（仅已计价部分） · {price}'
    return f'{estimate} · {"已回本" if cost >= plan else "未达月费"}'


def _receipt_preview(kind, report, rules, profile):
    anchors = report.get('anchor_observations', [])
    if kind == 'diff':
        done = sum(item.get('status') in ('UNCHANGED', 'CHANGED', 'CONFIRMED_REMOVED', 'ADDED') for item in anchors)
    else:
        done = sum(item.get('state') in ('present', 'absent') for item in anchors)
    network = report.get('network_quality', {})
    policy = rules.get('vendors', {}).get('anthropic', {}).get('network_qc', {}).get('region_policy', {})
    code = network.get('egress_country')
    unsupported = code in policy.get('unsupported', ())
    supported = code in policy.get('supported', ())
    conflict = (network.get('domain_route_consistent') == 'country_mismatch'
                or network.get('dual_stack_consistency') == 'country_mismatch'
                or network.get('proxy_route_consistency') == 'proxied_split_country')
    signals = sum(item.get('kind') == 'process_pattern' and item.get('count', 0) > 0
                  for item in report.get('observations', []))
    process_clear = any(item.get('collector_id') == 'process_patterns' and item.get('state') == 'ok'
                        for item in report.get('collector_diagnostics', []))
    env = '资料不足'
    if kind == 'diff' and done:
        env = '对比完成'
    elif kind == 'scan':
        if signals or unsupported or conflict:
            env = '环境显眼'
        elif process_clear and supported and network.get('domain_route_consistent') == 'consistent':
            env = '环境清爽'
    greeting = ''
    if isinstance(code, str) and re.fullmatch('[A-Z]{2}', code) and code != 'XX':
        name = _REGION_NAMES.get(code, code)
        if unsupported:
            greeting = '你好，我的中国朋友'
        elif not supported:
            greeting = f'出口地区 {name} · 官方支持状态未确认'
        elif conflict or signals >= 2 or network.get('timezone_alignment') in ('offset_diff', 'cross_region_diff'):
            greeting = f'模拟{name}穿帮 · 你好，我的中国朋友'
        else:
            greeting = f'你好，我的{name}朋友'
    bill = _bill_summary(report.get('token_bill', {}))
    lines = [f'CLAUDE 风控体检小票 · {env}', f'完成核查 {done} 项' + (f' · 档位：{profile}' if profile else ''),
             greeting or '不展示出口地区称呼', bill]
    caption = '\n\n'.join((lines[0], lines[1], bill + '。本机只读观察，不代表账号安全或封禁判定。',
                           '查看云镜：cloudmirror.dev'))
    return dict(env_status=env, done_count=done, region_greeting=greeting, bill_summary=bill, lines=lines,
                share_caption=caption)


def _classify(report, kind, error_code):
    limits, candidates = [], []
    network = report.get('network_quality', {})
    if kind == 'scan' and not network.get('checked'):
        limits.append('offline_network_skipped')
    if network.get('dual_stack_consistency') == 'ipv4_only':
        limits.append('ipv6_unavailable')
    if network.get('dual_stack_consistency') == 'ipv6_only':
        limits.append('ipv4_unavailable')
    bill = report.get('token_bill', {})
    if bill.get('truncated_files'):
        limits.append('bill_truncated')
    if bill.get('unpriced_responses'):
        limits.append('bill_unpriced')
    if bill.get('read_errors'):
        candidates.append(TOKEN_BILL_DIAGNOSTIC)
    if report.get('semantic_exposure', {}).get('read_errors'):
        candidates.append(SEMANTIC_DIAGNOSTIC)
    for item in report.get('collector_diagnostics', []):
        id_, state, error = (item.get(key) for key in ('collector_id', 'state', 'error_class'))
        if id_ == NETWORK_DIAGNOSTIC and state == 'read_error':
            limits.append('network_observations_missing')
        elif id_ == 'hardware_dmi_serial' and error == 'permission_denied':
            limits.append('dmi_permission_denied')
        elif state == 'read_error' and id_ not in (TOKEN_BILL_DIAGNOSTIC, SEMANTIC_DIAGNOSTIC):
            limits.append('collector_unavailable')
    user_fixable = (error_code in _USER_ERRORS
                    or error_code.startswith(('LOCAL-IO-ERROR', 'INVALID-SNAPSHOT-')))
    if error_code not in ('none', 'invalid') and not user_fixable:
        candidates.insert(0, error_code)
    tier = ('tool_bug_candidate' if candidates else 'user_fixable' if user_fixable else 'env_limit' if limits else 'none')
    return tier, list(dict.fromkeys(limits)), list(dict.fromkeys(candidates))


def build_delivery(kind, report, rules, *, report_html_path=None, snapshot_path=None, display_env='headless_ssh',
                   html_open_status='not_requested', open_cmd=None, claude_dir=None, exit_code=0, error_code=None,
                   failed_cmd=None):
    """Build from the whitelisted report; only explicit local handoff paths enter commands."""
    report, rules = report or {}, rules or {}
    profile = report.get('profile')
    profile = profile if profile in PROFILES else None
    tier, limits, codes = _classify(report, kind, sanitize_error_code(error_code))
    issues = [dict(error_code=code, bug_report_cmd=_command(
        *CLI, '--bug-report', '--no-star-prompt', '--error-code', code, '--failed-cmd', sanitize_failed_cmd(failed_cmd)))
        for code in codes]
    actions = []
    if issues:
        actions.append(dict(action='report_bug_issue'))
    if kind == 'scan':
        if profile == 'shameless' and report.get('semantic_exposure', {}).get('sampled_user_messages', 0) > 0:
            args = ('--claude-dir', str(claude_dir)) if claude_dir is not None else ()
            actions.append(dict(action='semantic_eval', semantic_command=_command(*CLI, '--semantic-sample', '--no-star-prompt', *args)))
        actions.append(dict(action='snapshot_diff', snapshot_command=_command(*CLI, '--agent', '--snapshot', 'auto')))
    if kind == 'snapshot' and snapshot_path:
        actions.append(dict(action='snapshot_diff', diff_command=_command(
            *CLI, '--agent', '--diff', str(snapshot_path), '--offline', '--report-html', 'auto')))
    if exit_code == 0 and tier in ('none', 'env_limit'):
        actions.append(dict(action='star'))
    actions.append(dict(action='done'))
    serve_html_cmd = (_command(*CLI, '--serve-html', str(report_html_path))
                      if display_env == 'headless_ssh' and report_html_path else None)
    remote_hint = (
        f'若通过 SSH，有两种安全查看方式：① 在远端终端运行 {serve_html_cmd} 开启 10 分钟临时本地预览'
        '（VS Code / Cursor Remote-SSH 自动转发端口，纯 SSH 用 ssh -L，有 Tailscale 可加 --tailscale）；'
        '② 或直接用 scp / 编辑器远程文件树下载 HTML 到本机打开。'
        if serve_html_cmd else None
    )
    return dict(schema='cloud-mirror.delivery.v1', kind=kind, profile=profile,
                report_html_path=str(report_html_path) if report_html_path is not None else None,
                snapshot_path=str(snapshot_path) if snapshot_path is not None else None,
                display_env=display_env, html_open_status=html_open_status,
                open_cmd=None if display_env == 'headless_ssh' else open_cmd,
                serve_html_cmd=serve_html_cmd,
                remote_retrieval_hint=remote_hint,
                receipt_preview=_receipt_preview(kind, report, rules, profile), diagnostics_tier=tier, env_limits=limits,
                issue_candidates=issues, next_actions=actions)


def emit_delivery(payload):
    print('CLOUDMIRROR-DELIVERY: ' + json.dumps(payload, ensure_ascii=False), file=sys.stderr, flush=True)
