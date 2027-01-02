"""Whitelisted, zero-network, zero-write diagnostics for --bug-report."""

import json
import os
import re
import shlex
import struct
import sys
from pathlib import Path
from urllib.parse import urlencode

REPO_ISSUES_URL = 'https://github.com/zlxlabs/cloud-mirror/issues/new'
TEMPLATE_NAME = 'bug-report.yml'
MAX_PREFILL_URL_LEN = 2000

_SEMVER_RE = re.compile(
    r'^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)'
    r'(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
    r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$'
)
_RULES_VERSION_RE = re.compile(r'^[0-9]{4}\.[0-9]{2}\.[1-9][0-9]*$')
_HEX_SHA_RE = re.compile(r'^[0-9a-f]{40}$|^[0-9a-f]{64}$')
_SAFE_TOKEN_RE = re.compile(r'^[A-Za-z0-9._-]{1,32}$')
_MAJOR_VERSION_RE = re.compile(r'^(\d+)')

_ALLOWED_ERROR_CODES = frozenset({
    'RULES-MISSING',
    'RULES-JSON',
    'RULES-INVALID',
    'RULES-PATH',
    'RULES-PERMISSION',
    'RULES-IO',
    'RULES-MARKERS',
    'RULES-STALE-OUTPUT',
    'RULES-SYNC-DRIFT',
    'OUTPUT-EXISTS',
    'OUTPUT-SYMLINK',
    'OUTPUT-NOT-REGULAR',
    'OUTPUT-PERMISSIONS',
    'HTML-ASSET-UNREADABLE',
    'HTML-ASSET-UNSAFE',
    'HTML-ASSET-TEMPLATE',
    'INTERNAL-ERROR',
    'UNSUPPORTED-PYTHON',
    'PYTHON-VERSION-UNSUPPORTED',
    'LOCAL-IO-ERROR',
    'CLI-USAGE',
    'RUNTIME-ERROR',
    'UNKNOWN',
    'INVALID-PROFILE',
    'INVALID-SNAPSHOT-TIME',
    'INVALID-SNAPSHOT-FILE',
    'INVALID-SNAPSHOT-SCHEMA',
    'INVALID-SNAPSHOT-ANCHORS',
    'INVALID-SNAPSHOT-TIME-ORDER',
    'INVALID-SNAPSHOT-ANCHOR',
    'VERSION-INVALID',
    'MAINTENANCE-ERROR',
    'SKILL-INSTALL-ERROR',
    'UPDATE-CHECK-FAILED',
    'NETWORK-QC-DEGRADED',
    'SEMANTIC-AUDIT-DEGRADED',
    'TOKEN-BILL-DEGRADED',
})
_ERROR_STAGES = r'(?:cli|rules|version|snapshot|diff|scan|write_html|stdout|delivery|star|bug_report|semantic_sample|maintenance)'
_LOCAL_IO_ERROR_RE = re.compile(
    rf'^LOCAL-IO-ERROR: ?{_ERROR_STAGES}:'
    r'(?:OSError|PermissionError|FileNotFoundError|IsADirectoryError|NotADirectoryError|'
    r'FileExistsError|UnicodeError|UnicodeDecodeError|UnicodeEncodeError|TimeoutError|'
    r'BrokenPipeError|IOError)$'
)
_INTERNAL_ERROR_RE = re.compile(rf'^INTERNAL-ERROR: ?{_ERROR_STAGES}:[A-Za-z_][A-Za-z0-9_]{{0,63}}$')
_REQUIRED_MEMES = (
    'check_under.webp',
    'check_over.webp',
    'steady_under.webp',
    'steady_over.webp',
)
_REQUIRED_ASSETS = (
    'rules/anthropic.json',
    'docs/data.js',
    'docs/receipt.js',
    'docs/report.html',
    'docs/styles.css',
    'docs/app.js',
    'docs/memes/check_under.webp',
    'docs/memes/check_over.webp',
    'docs/memes/steady_under.webp',
    'docs/memes/steady_over.webp',
)

_ALLOWED_FLAGS = frozenset({
    '--scan',
    '--snapshot',
    '--diff',
    '--version',
    '--check-update',
    '--upgrade',
    '--update-snooze',
    '--update-disable',
    '--update-enable',
    '--semantic-sample',
    '--bug-report',
    '--network',
    '--offline',
    '--profile',
    '--claude-dir',
    '--token-bill',
    '--plan-usd',
    '--no-star-prompt',
    '--agent',
    '--no-open',
    '--card',
    '--force',
    '--report-html',
    '--include-digests',
    '--rules-dir',
    '--error-code',
    '--failed-cmd',
    '--help',
    '-h',
})


def _safe_tool_version(root):
    path = root / 'VERSION'
    if not path.is_file():
        return 'missing'
    try:
        value = path.read_text(encoding='utf-8').strip()
    except (OSError, UnicodeError):
        return 'invalid'
    return value if _SEMVER_RE.fullmatch(value) else 'invalid'


def _safe_rules_version(rules_dir):
    path = rules_dir / 'manifest.json'
    if not path.is_file():
        return 'missing'
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError):
        return 'invalid'
    value = data.get('rules_version') if isinstance(data, dict) else None
    return value if isinstance(value, str) and _RULES_VERSION_RE.fullmatch(value) else 'invalid'


def _safe_git_head_short(root):
    """Return 8-char lowercase hex SHA or 'none'; never emit branch names."""
    try:
        directory = root / '.git'
        if directory.is_file():
            pointer = directory.read_text(encoding='utf-8').strip()
            if not pointer.startswith('gitdir: '):
                return 'none'
            target = Path(pointer.removeprefix('gitdir: '))
            directory = target if target.is_absolute() else (root / target)
        elif not directory.is_dir():
            return 'none'
        head = (directory / 'HEAD').read_text(encoding='utf-8').strip()
        if head.startswith('ref: '):
            ref = head[5:]
            if not ref.startswith(('refs/heads/', 'refs/tags/')) or '..' in ref or '\\' in ref:
                return 'none'
            common = directory / 'commondir'
            if common.is_file():
                common_target = Path(common.read_text(encoding='utf-8').strip())
                directory = common_target if common_target.is_absolute() else (directory / common_target)
            loose = directory / ref
            if loose.is_file():
                head = loose.read_text(encoding='utf-8').strip()
            else:
                packed = directory / 'packed-refs'
                if not packed.is_file():
                    return 'none'
                head = next(
                    (
                        line.partition(' ')[0]
                        for line in packed.read_text(encoding='utf-8').splitlines()
                        if line.partition(' ')[2] == ref
                    ),
                    '',
                )
        head = head.lower()
        return head[:8] if _HEX_SHA_RE.fullmatch(head) else 'none'
    except (OSError, UnicodeError, ValueError):
        return 'none'


def _install_mode(root):
    if root.is_symlink():
        return 'symlink'
    if (root / '.git').exists():
        return 'git_repo'
    marker = root / '.cloudmirror-managed.json'
    if marker.is_file() and not marker.is_symlink():
        return 'managed_copy'
    return 'unmanaged_copy'


def _check_rules_ok(rules_dir):
    # Must stay resilient even when rules/ is missing, corrupt, or invalid JSON.
    try:
        from sync_docs_data import load_rules

        load_rules(rules_dir)
        return True
    except (SystemExit, OSError, UnicodeError, ValueError, RuntimeError, ImportError):
        return False


def _assets_ok(root, rules_dir):
    assets = {'rules': _check_rules_ok(rules_dir)}
    for rel in _REQUIRED_ASSETS:
        target = (rules_dir / 'anthropic.json') if rel == 'rules/anthropic.json' else (root / rel)
        assets[rel] = target.is_file()
    assets['memes'] = all(assets[f'docs/memes/{name}'] for name in _REQUIRED_MEMES)
    return assets


_WIN_ARCH_MAP = {
    'amd64': 'x86_64',
    'x64': 'x86_64',
    'x86_64': 'x86_64',
    'arm64': 'arm64',
    'aarch64': 'arm64',
    'x86': 'x86',
    'i386': 'x86',
    'i686': 'x86',
}


def _os_info():
    # Avoid platform.uname()/release()/machine(): on Windows they call socket.gethostname().
    if sys.platform == 'win32':
        os_name = 'windows'
        try:
            winver = sys.getwindowsversion()
            os_release_short = '11' if winver.major == 10 and winver.build >= 22000 else str(winver.major)
        except AttributeError:
            os_release_short = 'unknown'
        raw_arch = (os.environ.get('PROCESSOR_ARCHITEW6432') or os.environ.get('PROCESSOR_ARCHITECTURE') or '').strip().lower()
        arch = _WIN_ARCH_MAP.get(raw_arch) or f'{struct.calcsize("P") * 8}bit'
        return os_name, os_release_short, arch

    if sys.platform == 'darwin':
        os_name = 'darwin'
    elif sys.platform.startswith('linux'):
        os_name = 'linux'
    else:
        os_name = 'other'

    if hasattr(os, 'uname'):
        uname = os.uname()
        match = _MAJOR_VERSION_RE.match(str(uname.release).strip())
        os_release_short = match.group(1) if match else 'unknown'
        raw_arch = str(uname.machine).lower()
        arch = raw_arch if _SAFE_TOKEN_RE.fullmatch(raw_arch) else 'unknown'
    else:
        os_release_short = 'unknown'
        arch = f'{struct.calcsize("P") * 8}bit'
    return os_name, os_release_short, arch


def _in_container_or_wsl():
    if os.environ.get('WSL_DISTRO_NAME') or os.environ.get('WSL_INTEROP'):
        return True
    for marker in ('/.dockerenv', '/run/.containerenv'):
        try:
            if Path(marker).exists():
                return True
        except OSError:
            pass
    for path, keywords in (
        ('/proc/version', ('microsoft', 'wsl')),
        ('/proc/1/cgroup', ('docker', 'kubepods', 'containerd', 'lxc')),
    ):
        try:
            content = Path(path).read_text(encoding='utf-8', errors='replace').lower()
        except OSError:
            continue
        if any(word in content for word in keywords):
            return True
    return False


def _console_encoding():
    def safe_enc(stream):
        value = getattr(stream, 'encoding', None)
        if isinstance(value, str) and _SAFE_TOKEN_RE.fullmatch(value):
            return value
        return 'unknown'

    return {'stdout': safe_enc(sys.stdout), 'stderr': safe_enc(sys.stderr)}


def _proxy_info():
    folded = {k.lower(): v for k, v in os.environ.items() if isinstance(v, str)}
    raw_https = folded.get('https_proxy', '').strip()
    raw_all = folded.get('all_proxy', '').strip()
    raw_http = folded.get('http_proxy', '').strip()
    no_proxy_set = bool(folded.get('no_proxy', '').strip())
    https_active = bool(raw_https or raw_all)
    chosen = raw_https or raw_all or raw_http
    if not chosen:
        return False, 'none', False, no_proxy_set
    if '://' in chosen:
        scheme = chosen.split('://', 1)[0].strip().lower()
        if scheme == 'http':
            enum = 'http'
        elif scheme == 'https':
            enum = 'https'
        elif scheme.startswith('socks'):
            enum = 'socks'
        else:
            enum = 'other'
    else:
        enum = 'other'
    return True, enum, https_active, no_proxy_set


def sanitize_failed_cmd(raw):
    """Keep only whitelisted CLI flag names; replace all values/paths/unknown args with <ARG>."""
    if not raw or not str(raw).strip():
        return 'none'
    text = str(raw).strip()[:1024]
    try:
        tokens = shlex.split(text, posix=(os.name != 'nt'))
    except ValueError:
        tokens = text.split()
    sanitized = []
    for token in tokens[:32]:
        if '=' in token and token.startswith('-'):
            flag = token.split('=', 1)[0]
            sanitized.append(f'{flag}=<ARG>' if flag in _ALLOWED_FLAGS else '<ARG>')
        elif token in _ALLOWED_FLAGS:
            sanitized.append(token)
        else:
            sanitized.append('<ARG>')
    return ' '.join(sanitized) if sanitized else 'none'


def sanitize_error_code(raw):
    if raw is None or not str(raw).strip():
        return 'none'
    value = str(raw).strip()
    if value in _ALLOWED_ERROR_CODES:
        return value
    if _LOCAL_IO_ERROR_RE.fullmatch(value) or _INTERNAL_ERROR_RE.fullmatch(value):
        return value.replace(': ', ':', 1)
    return 'invalid'


def collect_diagnostics(root, rules_dir, *, error_code=None, failed_cmd=None):
    """Collect the whitelisted diagnostic fields with zero network and zero disk writes."""
    root = Path(root)
    rules_dir = Path(rules_dir)
    os_name, os_release_short, arch = _os_info()
    proxy_present, proxy_scheme, https_active, no_proxy_set = _proxy_info()
    assets = _assets_ok(root, rules_dir)
    return {
        'tool_version': _safe_tool_version(root),
        'rules_version': _safe_rules_version(rules_dir),
        'git_head_short': _safe_git_head_short(root),
        'install_mode': _install_mode(root),
        'assets_ok': assets,
        'os': os_name,
        'os_release_short': os_release_short,
        'arch': arch,
        'in_container_or_wsl': _in_container_or_wsl(),
        'python_version': f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}',
        'console_encoding': _console_encoding(),
        'proxy_env_present': proxy_present,
        'proxy_scheme': proxy_scheme,
        'https_proxy_active': https_active,
        'no_proxy_set': no_proxy_set,
        'failed_cmd_sanitized': sanitize_failed_cmd(failed_cmd),
        'error_code': sanitize_error_code(error_code),
    }


def _compact_diagnostics(data):
    assets = data.get('assets_ok') or {}
    missing = [key for key in _REQUIRED_ASSETS if not assets.get(key)]
    if assets.get('rules') is False and 'rules' not in missing:
        missing.insert(0, 'rules')
    enc = data.get('console_encoding') or {}
    return '\n'.join((
        f'tool={data.get("tool_version", "unknown")} rules={data.get("rules_version", "unknown")} '
        f'head={data.get("git_head_short", "none")} mode={data.get("install_mode", "unknown")}',
        f'os={data.get("os", "unknown")}/{data.get("os_release_short", "unknown")}/{data.get("arch", "unknown")} '
        f'wsl_or_ct={str(bool(data.get("in_container_or_wsl"))).lower()} py={data.get("python_version", "unknown")}',
        f'enc={enc.get("stdout", "unknown")}/{enc.get("stderr", "unknown")}',
        f'proxy={str(bool(data.get("proxy_env_present"))).lower()} scheme={data.get("proxy_scheme", "none")} '
        f'https_active={str(bool(data.get("https_proxy_active"))).lower()} no_proxy={str(bool(data.get("no_proxy_set"))).lower()}',
        f'rules_ok={str(bool(assets.get("rules"))).lower()} missing_assets={",".join(missing) if missing else "none"}',
        f'error_code={sanitize_error_code(data.get("error_code"))}',
        f'cmd={data.get("failed_cmd_sanitized", "none")}',
    ))


def format_markdown(data):
    rules_ok_text = 'true' if data['assets_ok']['rules'] else 'false'
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    return (
        '## CloudMirror 脱敏诊断信息（仅白名单字段）\n\n'
        f'- tool_version: `{data["tool_version"]}`\n'
        f'- rules_version: `{data["rules_version"]}`\n'
        f'- rules_ok: {rules_ok_text}\n'
        f'- git_head_short: `{data["git_head_short"]}`\n'
        f'- install_mode: `{data["install_mode"]}`\n'
        f'- os: `{data["os"]}` ({data["os_release_short"]}, `{data["arch"]}`, container_or_wsl={str(data["in_container_or_wsl"]).lower()})\n'
        f'- python_version: `{data["python_version"]}`\n'
        f'- proxy_env_present: `{str(data["proxy_env_present"]).lower()}` (scheme=`{data["proxy_scheme"]}`, https_proxy_active=`{str(data["https_proxy_active"]).lower()}`, no_proxy_set=`{str(data["no_proxy_set"]).lower()}`)\n'
        f'- error_code: `{data["error_code"]}`\n'
        f'- failed_cmd_sanitized: `{data["failed_cmd_sanitized"]}`\n\n'
        '```json\n'
        f'{payload}\n'
        '```'
    )


def build_issue_url(data, markdown):
    """Build a prefilled GitHub Issue URL capped strictly at <= 2,000 ASCII characters."""
    fallback = f'{REPO_ISSUES_URL}?{urlencode({"template": TEMPLATE_NAME})}'
    safe_code = sanitize_error_code(data.get('error_code'))
    title_code = safe_code if safe_code not in ('none', 'invalid') else 'Bug'
    diagnostics_text = _compact_diagnostics(data) if ('assets_ok' in data and 'os' in data) else (markdown or '')
    params = {
        'template': TEMPLATE_NAME,
        'title': f'[Bug]: {title_code}',
        'diagnostics': diagnostics_text,
    }
    url = f'{REPO_ISSUES_URL}?{urlencode(params)}'
    if len(url) <= MAX_PREFILL_URL_LEN and url.isascii():
        return url, False
    return fallback, True


def render_bug_report(root, rules_dir, *, error_code=None, failed_cmd=None):
    data = collect_diagnostics(root, rules_dir, error_code=error_code, failed_cmd=failed_cmd)
    markdown = format_markdown(data)
    url, truncated = build_issue_url(data, markdown)
    lines = [
        markdown,
        '',
        '## 新建 GitHub Issue 链接',
        '',
        url,
    ]
    if truncated:
        lines.append('')
        lines.append('（诊断块预填链接超过 2,000 字符上限，已回退为空模板链接；请直接复制上方脱敏 Markdown 块粘贴进 Issue。）')
    return '\n'.join(lines)
