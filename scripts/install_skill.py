#!/usr/bin/env python3
"""Install the CloudMirror Skill in one or more local hosts."""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import shutil
import stat
import tempfile
from pathlib import Path

from cloudmirror.updater import UpdateError, read_state, state_dir, write_state

ROOT = Path(__file__).resolve().parents[1]
HOSTS = {
    'claude': '.claude/skills',
    'codex': '.codex/skills',
    'cursor': '.cursor/skills',
    'gemini': '.gemini/config/skills',
}
NAME = 'cloud-mirror'
MARKER = '.cloudmirror-managed.json'


def marker_value(root):
    return {'skill': NAME, 'source': str(root), 'schema': 1}


def managed(target, root):
    if target.is_symlink():
        return target.resolve() == root
    if not target.is_dir():
        return False
    marker = target / MARKER
    if not marker.is_file() or marker.is_symlink():
        return False
    try:
        return read_state(marker) == marker_value(root)
    except ValueError:
        return False


def copy_skill(root, directory):
    files = [Path(name) for name in (
        'VERSION', 'SKILL.md', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'LICENSE', 'scripts/client_check.py',
        'scripts/install_skill.py', 'scripts/behavior_check.py', 'scripts/sync_docs_data.py',
        'docs/report.html', 'docs/styles.css', 'docs/data.js', 'docs/receipt.js', 'docs/app.js',
    )]
    for part, pattern in (('scripts/cloudmirror', '*.py'), ('rules', '*.json'), ('references', '*.md'), ('docs/memes', '*.webp')):
        files.extend(path.relative_to(root) for path in (root / part).glob(pattern) if not path.name.startswith('.'))
    for relative in files:
        source = root / relative
        if not source.resolve().is_relative_to(root) or not source.is_file():
            raise UpdateError(f'Unsafe or missing Skill asset: {relative}')
        target = directory / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    (directory / MARKER).write_text(json.dumps(marker_value(root)) + '\n', encoding='utf-8')


def install_host(root, home, host, action, dry_run=False, force=False):
    target = home / HOSTS[host] / NAME
    location = target.parent.resolve() / NAME
    if root.is_relative_to(location) or location.is_relative_to(root):
        raise UpdateError(f'Refusing to modify a Skill path overlapping its source: {target}')
    present = target.exists() or target.is_symlink()
    if (present and not target.is_symlink()
            and getattr(target.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise UpdateError(f'Refusing to modify a reparse point: {target}')
    owned = managed(target, root)
    result = dict(host=host, path=str(target), action=action)
    if action in ('uninstall', 'refresh') and not owned and not force:
        return dict(result, action='skipped_unmanaged' if present else 'absent')
    if present and not owned and not force:
        raise UpdateError(f'Refusing to replace unmanaged Skill: {target}. Use --force to replace it explicitly.')
    if owned and target.is_symlink() and action != 'uninstall':
        return dict(result, action='linked')
    if dry_run:
        return result

    def remove():
        if target.is_symlink() or not target.is_dir():
            target.unlink()
        else:
            shutil.rmtree(target)

    if action == 'uninstall':
        remove()
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Prepare the replacement before removing anything from the host.
        with tempfile.TemporaryDirectory(dir=target.parent) as directory:
            staged = Path(directory) / NAME
            try:
                staged.symlink_to(root, target_is_directory=True)
            except OSError as exc:
                if getattr(exc, 'winerror', None) not in (1, 5, 50, 1314):
                    raise
                copy_skill(root, staged)
            if present:
                remove()
            staged.rename(target)
        result['mode'] = 'link' if target.is_symlink() else 'copy'
    return result


def refresh_registered(root, directory):
    registry = read_state(directory / 'skill-installations.json')
    return [install_host(root, Path(home), host, 'refresh')
            for home, hosts in registry.get(str(root), {}).items() for host in hosts]


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hosts', default='auto', help='auto, all, or a comma-separated list of ' + ', '.join(HOSTS))
    parser.add_argument('--dry-run', action='store_true', help='Show the plan without changing files')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--refresh', action='store_true', help='Refresh managed entries in the selected hosts')
    action.add_argument('--uninstall', action='store_true', help='Remove only entries managed by this checkout')
    parser.add_argument('--force', action='store_true', help='Allow replacing unmanaged entries when installing')
    parser.add_argument('--state-dir', type=Path, help='Override the registry directory')
    parser.add_argument('--home', type=Path, default=Path.home(), help='Override the host home directory')
    args = parser.parse_args()
    if args.force and (args.uninstall or args.refresh):
        parser.error('--force is only available when installing')
    home = args.home.expanduser().resolve()
    if args.hosts == 'auto':
        hosts = [host for host, directory in HOSTS.items() if (home / directory).is_dir()]
    elif args.hosts == 'all':
        hosts = list(HOSTS)
    else:
        hosts = list(dict.fromkeys(args.hosts.split(',')))
        if any(host not in HOSTS for host in hosts):
            parser.error('unknown host; choose ' + ', '.join(HOSTS))
    operation = 'uninstall' if args.uninstall else 'refresh' if args.refresh else 'install'
    try:
        registry_path = (args.state_dir.expanduser() if args.state_dir else state_dir()) / 'skill-installations.json'
        registry = read_state(registry_path) if not args.dry_run else {}
        homes = registry.get(str(ROOT), {})
        registered = set(homes.get(str(home), []))
        plans = [install_host(ROOT, home, host, operation, dry_run=True, force=args.force) for host in hosts]
        results = plans if args.dry_run else [install_host(ROOT, home, host, operation, force=args.force) for host in hosts]
        if not args.dry_run:
            previous = registered.copy()
            for result in results:
                if result['action'] in ('uninstall', 'absent', 'skipped_unmanaged'):
                    registered.discard(result['host'])
                else:
                    registered.add(result['host'])
            if registered != previous:
                if registered:
                    homes[str(home)] = sorted(registered)
                else:
                    homes.pop(str(home), None)
                if homes:
                    registry[str(ROOT)] = homes
                else:
                    registry.pop(str(ROOT), None)
                write_state(registry_path, registry)
    except (UpdateError, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'SKILL-INSTALL-ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(dict(dry_run=args.dry_run, hosts=results), ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
