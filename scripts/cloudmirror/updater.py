"""Explicit, anonymous update checks and opt-in Git upgrades."""

import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib import request
from urllib.parse import urlsplit

RAW_BASE = 'https://raw.githubusercontent.com/zlxlabs/cloud-mirror/main'
CHECK_FAILED = 'UPDATE-CHECK-FAILED'
HOUR = 3600
SNOOZE_HOURS = (24, 48, 168)
SEMVER = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
                    r'(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?'
                    r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')


class UpdateError(Exception):
    """An operation stopped with a user-facing explanation."""


def state_dir():
    if override := os.environ.get('CLOUDMIRROR_STATE_DIR'):
        return Path(override).expanduser()
    cache = os.environ.get('LOCALAPPDATA' if os.name == 'nt' else 'XDG_CACHE_HOME')
    return (Path(cache).expanduser() if cache else Path.home() / '.cache') / 'cloudmirror'


def read_state(path):
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}
    if not isinstance(state, dict):
        raise ValueError('expected a JSON state object')
    return state


def write_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        pending = Path(directory) / path.name
        pending.write_text(json.dumps(state, indent=2) + '\n', encoding='utf-8')
        pending.replace(path)


def version_key(value, kind):
    if kind == 'rules':
        if not isinstance(value, str) or not re.fullmatch(r'[0-9]{4}\.[0-9]{2}\.[1-9][0-9]*', value):
            raise ValueError('invalid rules version')
        return tuple(map(int, value.split('.')))
    match = SEMVER.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError('invalid tool version')
    prerelease = []
    if match[4]:
        for part in match[4].split('.'):
            if part.isdigit():
                if len(part) > 1 and part.startswith('0'):
                    raise ValueError('invalid numeric prerelease identifier')
                prerelease.append((0, int(part)))
            else:
                prerelease.append((1, part))
    return (*map(int, match.groups()[:3]), not prerelease, tuple(prerelease))


def tool_version(root):
    value = (root / 'VERSION').read_text(encoding='utf-8').strip()
    version_key(value, 'tool')
    return value


def manifest_version(text):
    manifest = json.loads(text)
    value = manifest.get('rules_version') if isinstance(manifest, dict) else None
    version_key(value, 'rules')
    return value


def git_head(root):
    # Check-only installs need no Git executable. Read Git's files layout, including worktrees.
    directory = root / '.git'
    if directory.is_file():
        pointer = directory.read_text(encoding='utf-8').strip()
        if not pointer.startswith('gitdir: '):
            raise ValueError('invalid gitdir pointer')
        directory = root / pointer.removeprefix('gitdir: ')
    elif not directory.exists():
        return None
    head = (directory / 'HEAD').read_text(encoding='utf-8').strip()
    if head.startswith('ref: '):
        ref = head[5:]
        if not ref.startswith(('refs/heads/', 'refs/tags/')) or '..' in ref or '\\' in ref:
            raise ValueError('unsupported symbolic HEAD')
        common = directory / 'commondir'
        if common.is_file():
            directory /= common.read_text(encoding='utf-8').strip()
        loose = directory / ref
        if loose.is_file():
            head = loose.read_text(encoding='utf-8').strip()
        else:
            head = next((line.partition(' ')[0] for line in (directory / 'packed-refs').read_text(
                encoding='utf-8').splitlines() if line.partition(' ')[2] == ref), '')
    if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', head):
        raise ValueError('unresolved Git HEAD')
    return head


def check_context(root, rules_dir, result):
    result['local_tool_version'] = tool_version(root)
    result['local_rules_version'] = manifest_version((rules_dir / 'manifest.json').read_text(encoding='utf-8'))
    result['git_head'] = git_head(root)
    base = os.environ.get('CLOUDMIRROR_REMOTE_RAW_BASE', RAW_BASE).rstrip('/')
    url = urlsplit(base)
    if url.scheme not in ('http', 'https') or not url.hostname or url.username is not None or url.query or url.fragment:
        raise ValueError('invalid raw base URL')
    return [base, result['git_head'], result['local_tool_version'], result['local_rules_version']]


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def remote_versions(base):
    # No environment proxy credentials, cookies, authentication handlers or redirect requests.
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())

    def get(path):
        with opener.open(f'{base}/{path}', timeout=4) as response:
            if response.status != 200:
                raise ValueError('non-200 update response')
            body = response.read(65537)
            if len(body) > 65536:
                raise ValueError('oversized update response')
            return body.decode('utf-8')

    tool = get('VERSION').strip()
    version_key(tool, 'tool')
    return tool, manifest_version(get('rules/manifest.json'))


def remote_key(result):
    return [result[f'remote_{kind}_version'] for kind in ('tool', 'rules')]


def check_update(root, rules_dir, force=False):
    result = dict(local_tool_version=None, remote_tool_version=None, local_rules_version=None,
                  remote_rules_version=None, git_head=None, upgrades=[])
    try:
        binding = check_context(root, rules_dir, result)
        path = state_dir() / 'update-state.json'
        state = read_state(path)
        if state.get('disabled'):
            return dict(result, status='disabled')
        now = time.time()
        cache = state.get('cache', {})
        snooze = state.get('snooze', {}) if not force else {}
        snoozing = snooze.get('base') == binding[0] and snooze.get('until', 0) > now
        if (not force and cache.get('binding') == binding and cache['expires_at'] > now
                and (not snoozing or cache['result']['status'] == 'check_failed')):
            return cache['result']

        try:
            result['remote_tool_version'], result['remote_rules_version'] = remote_versions(binding[0])
            for kind in ('tool', 'rules'):
                if version_key(result[f'remote_{kind}_version'], kind) > version_key(result[f'local_{kind}_version'], kind):
                    result['upgrades'].append(kind)
            result['status'] = 'upgrade_available' if result['upgrades'] else 'up_to_date'
            if snooze.get('base') != binding[0] or snooze.get('target') != remote_key(result) or not result['upgrades']:
                snooze = {}
        except (OSError, ValueError, http.client.HTTPException):
            result.update(status='check_failed', diagnostic=CHECK_FAILED)
        ttl = HOUR if result['status'] == 'check_failed' else 24 * HOUR
        state.update(snooze=snooze, cache=dict(binding=binding, expires_at=time.time() + ttl, result=result))
        write_state(path, state)
        if result['status'] == 'upgrade_available' and snooze.get('until', 0) > now:
            return dict(result, status='snoozed', snoozed_until=snooze['until'], snooze_level=snooze['level'])
        return result
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return dict(result, status='check_failed', diagnostic=CHECK_FAILED)


def update_preference(root, rules_dir, action):
    path = state_dir() / 'update-state.json'
    state = read_state(path)
    if action == 'disable':
        state = {'disabled': True}
        result = {'status': 'disabled'}
    elif action == 'enable':
        state = {}
        result = {'status': 'enabled'}
    else:
        if state.get('disabled'):
            raise UpdateError('Update checks are disabled; run --update-enable first.')
        binding = check_context(root, rules_dir, {})
        cache = state.get('cache', {})
        now = time.time()
        if (cache.get('binding') != binding or cache['expires_at'] <= now
                or cache['result']['status'] != 'upgrade_available'):
            raise UpdateError('Run --check-update and obtain an available upgrade before snoozing.')
        target = remote_key(cache['result'])
        previous = state.get('snooze', {})
        same_target = previous.get('base') == binding[0] and previous.get('target') == target
        level = min(previous['level'] + 1, len(SNOOZE_HOURS)) if same_target else 1
        until = now + SNOOZE_HOURS[level - 1] * HOUR
        state['snooze'] = dict(base=binding[0], target=target, level=level, until=until)
        result = dict(cache['result'], status='snoozed', snoozed_until=until, snooze_level=level)
    write_state(path, state)
    return result


def changelog(root, before, after):
    text = (root / 'CHANGELOG.md').read_text(encoding='utf-8')
    sections = []
    for section in re.split(r'(?m)(?=^## )', text):
        heading = re.match(r'## (?:(v)|rules\s+)(\S+)', section)
        if heading:
            kind = 'tool' if heading[1] else 'rules'
            key = version_key(heading[2], kind)
            if version_key(before[kind], kind) < key <= version_key(after[kind], kind):
                sections.append(section.strip())
    return '\n\n'.join(sections)


def upgrade(root):
    from install_skill import refresh_registered

    if not (root / '.git').exists():
        raise UpdateError('Not a Git installation. Keep this copy and install the latest version in a new directory: '
                          'git clone https://github.com/zlxlabs/cloud-mirror.git cloud-mirror-new; '
                          'then run python scripts/install_skill.py --hosts auto from the new checkout after removing the old registrations.')

    def git(*args, expected=(0,)):
        completed = subprocess.run(['git', '--no-optional-locks', *args], cwd=root, stdin=subprocess.DEVNULL,
                                   capture_output=True, encoding='utf-8', errors='replace', timeout=120,
                                   env=dict(os.environ, GIT_TERMINAL_PROMPT='0'))
        if completed.returncode not in expected:
            raise UpdateError(f'Git {args[0]} failed. Inspect origin/main and the working tree; no reset was run.')
        return completed

    def versions():
        return dict(tool=tool_version(root), rules=manifest_version((root / 'rules/manifest.json').read_text(encoding='utf-8')))

    def require_clean():
        if git('status', '--porcelain', '--untracked-files=all', '--ignore-submodules=none').stdout:
            raise UpdateError('Dirty working tree. Commit or move local changes before upgrading.')

    def require_ancestor(target):
        if git('merge-base', '--is-ancestor', 'HEAD', target, expected=(0, 1)).returncode:
            raise UpdateError('Local commits are unpushed or diverged from origin/main. Preserve and reconcile them manually.')

    if Path(git('rev-parse', '--show-toplevel').stdout.strip()).resolve() != root:
        raise UpdateError('Not a standalone CloudMirror Git installation; update the containing repository manually.')
    require_clean()
    if git('symbolic-ref', '--quiet', 'HEAD', expected=(0, 1)).returncode:
        raise UpdateError('Detached HEAD. Switch to the intended local branch before upgrading.')
    upstream = 'refs/remotes/origin/main'
    if git('show-ref', '--verify', '--quiet', upstream, expected=(0, 1)).returncode == 0:
        require_ancestor(upstream)
    before = versions()
    git('fetch', '--no-recurse-submodules', 'origin', '+refs/heads/main:' + upstream)
    target = git('rev-parse', '--verify', upstream + '^{commit}').stdout.strip()
    require_clean()
    require_ancestor(target)
    git('merge', '--ff-only', '--no-overwrite-ignore', target)
    validation = subprocess.run([sys.executable, '-B', 'scripts/sync_docs_data.py', '--check'], cwd=root,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    if validation.returncode:
        raise UpdateError('Git fast-forward completed, but scripts/sync_docs_data.py --check failed. '
                          'Run the check manually; Skills have not been refreshed.')
    after = versions()
    summary = changelog(root, before, after)
    refreshed = refresh_registered(root, state_dir())
    return dict(status='upgraded', previous_versions=before, versions=after, changelog=summary, refreshed=refreshed)
