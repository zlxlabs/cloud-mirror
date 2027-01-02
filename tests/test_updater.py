import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = json.loads((ROOT / 'rules/manifest.json').read_text(encoding='utf-8'))['rules_version']
NEXT_RULES = '2027.02.1'
HOUR = 3600
MARKER = '.cloudmirror-managed.json'
DENY_SYMLINK = '''
import pathlib, runpy, sys
from unittest.mock import patch
script = sys.argv.pop(1)
sys.path.insert(0, str(pathlib.Path(script).parent))
error = OSError('test platform denies directory symlinks')
error.winerror = 1314
with patch.object(pathlib.Path, 'symlink_to', side_effect=error):
    runpy.run_path(script, run_name='__main__')
'''


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def save(path, obj):
    path.write_text(json.dumps(obj), encoding='utf-8')


def bump_rules(directory, **manifest_fields):
    manifest_path = directory / 'manifest.json'
    manifest = load(manifest_path)
    manifest.update(rules_version=NEXT_RULES, **manifest_fields)
    save(manifest_path, manifest)
    examples_path = directory / 'report-schema.example.json'
    examples = load(examples_path)
    for kind in ('scan', 'diff'):
        examples[kind]['rules_version'] = NEXT_RULES
    save(examples_path, examples)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.app = self.root / 'app'
        self.home = self.root / 'home'
        self.state = self.root / 'state'
        self.update_state = self.state / 'update-state.json'
        self.env = dict(os.environ, CLOUDMIRROR_STATE_DIR=str(self.state), HOME=str(self.home),
                        USERPROFILE=str(self.home), GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                        GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        for name in ('scripts', 'rules', 'docs', 'references'):
            shutil.copytree(ROOT / name, self.app / name, ignore=shutil.ignore_patterns('__pycache__'))
        for name in ('VERSION', 'SKILL.md', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'LICENSE', '.gitattributes', '.gitignore'):
            shutil.copyfile(ROOT / name, self.app / name)

    def run_cmd(self, *args, cwd=None, code=0, env=None):
        proc = subprocess.run(args, cwd=cwd or self.app, env=self.env if env is None else env,
                              capture_output=True, encoding='utf-8', timeout=30)
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        return proc

    def git(self, *args, cwd=None):
        return self.run_cmd('git', *args, cwd=cwd).stdout.strip()

    def cli(self, *args, cwd=None, code=0, env=None):
        return self.run_cmd(sys.executable, '-B', str((cwd or self.app) / 'scripts/client_check.py'),
                            *args, cwd=cwd, code=code, env=env)

    def installer(self, *args, cwd=None, code=0, copy_mode=False):
        script = str((cwd or self.app) / 'scripts/install_skill.py')
        prefix = ['-c', DENY_SYMLINK] if copy_mode else []
        return self.run_cmd(sys.executable, '-B', *prefix, script, '--home', str(self.home),
                            '--state-dir', str(self.state), *args, cwd=cwd, code=code)

    def snapshot(self, path):
        return {item.relative_to(path).as_posix(): item.read_bytes() if item.is_file() else None
                for item in path.rglob('*')}


class UpdateCheckTests(Fixture):
    def setUp(self):
        super().setUp()
        self.requests = []
        self.responses = {}
        self.remote('1.0.0', RULES)
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                fixture.requests.append((self.command, self.path, dict(self.headers)))
                status, body = fixture.responses.get(self.path, (404, b''))
                if status is None:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                self.send_response(status)
                if status == 302:
                    self.send_header('Location', '/raw/rules/manifest.json')
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(server.server_close)
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        self.env['CLOUDMIRROR_REMOTE_RAW_BASE'] = f'http://127.0.0.1:{server.server_port}/raw'

    def remote(self, tool, rules):
        self.responses['/raw/VERSION'] = (200, (tool + '\n').encode())
        self.responses['/raw/rules/manifest.json'] = (200, json.dumps({'rules_version': rules}).encode())

    def check(self, *args, status='upgrade_available', cwd=None, env=None):
        output = self.cli('--check-update', *args, cwd=cwd, env=env)
        data = json.loads(output.stdout)
        self.assertEqual(data['status'], status, output.stderr)
        self.assertEqual('UPDATE-CHECK-FAILED' in output.stderr, status == 'check_failed')
        self.assertTrue({'local_tool_version', 'local_rules_version', 'remote_tool_version',
                         'remote_rules_version', 'git_head', 'status'} <= data.keys())
        return data

    def test_dual_versions_anonymous_payload_and_force(self):
        self.remote('1.0.10', RULES)
        before = time.time()
        first = self.check()
        self.assertEqual(first, dict(local_tool_version='1.0.0', local_rules_version=RULES,
                                     remote_tool_version='1.0.10', remote_rules_version=RULES,
                                     git_head=None, status='upgrade_available', upgrades=['tool']))
        self.assertEqual([(method, path) for method, path, _ in self.requests],
                         [('GET', '/raw/VERSION'), ('GET', '/raw/rules/manifest.json')])
        for _, _, headers in self.requests:
            self.assertTrue({'authorization', 'cookie', 'proxy-authorization'}.isdisjoint(k.lower() for k in headers))
        expiry = load(self.update_state)['cache']['expires_at']
        self.assertLessEqual(before + 24 * HOUR, expiry)
        self.assertLessEqual(expiry, time.time() + 24 * HOUR)
        self.remote('1.0.0', NEXT_RULES)
        self.assertEqual(self.check(), first)
        self.assertEqual(len(self.requests), 2)
        forced = self.check('--force')
        self.assertEqual(forced['upgrades'], ['rules'])
        self.assertEqual(forced['remote_rules_version'], NEXT_RULES)
        self.assertEqual(len(self.requests), 4)
        self.remote('1.1.0-rc.10', NEXT_RULES)
        self.assertEqual(self.check('--force')['upgrades'], ['tool', 'rules'])
        self.remote('1.0.0+build.99', RULES)
        self.assertEqual(self.check('--force', status='up_to_date')['upgrades'], [])

    def test_manifest_bad_http_and_transport_failures_have_short_ttl(self):
        for failure in ((500, b''), (204, b''), (302, b''), (200, b'{'), (None, b'')):
            with self.subTest(failure=failure):
                self.responses['/raw/rules/manifest.json'] = failure
                before = time.time()
                count = len(self.requests)
                failed = self.check('--force', status='check_failed')
                self.assertEqual(len(self.requests), count + 2)
                self.assertIsNone(failed['remote_rules_version'])
                state = load(self.update_state)
                self.assertEqual(state['cache']['result']['status'], 'check_failed')
                expiry = state['cache']['expires_at']
                self.assertLessEqual(before + HOUR, expiry)
                self.assertLessEqual(expiry, time.time() + HOUR)
                self.remote('1.0.0', RULES)
                self.assertEqual(self.check(status='check_failed'), failed)
                self.assertEqual(len(self.requests), count + 2)
                state['cache']['expires_at'] = before - 1
                save(self.update_state, state)
                self.check(status='up_to_date')
                self.assertEqual(len(self.requests), count + 4)

    def test_local_head_and_upstream_bind_cache_without_git_executable(self):
        self.git('init', '-b', 'main')
        self.git('add', 'VERSION')
        self.git('commit', '-m', 'Initial')
        self.git('pack-refs', '--all')
        previous = self.git('rev-parse', 'HEAD')
        env = dict(self.env, PATH='')
        self.assertEqual(self.check(status='up_to_date', env=env)['git_head'], previous)
        self.git('commit', '--allow-empty', '-m', 'New HEAD')
        self.assertEqual(self.check(status='up_to_date', env=env)['git_head'], self.git('rev-parse', 'HEAD'))
        self.assertEqual(len(self.requests), 4)
        env['CLOUDMIRROR_REMOTE_RAW_BASE'] += '/other'
        self.check(status='check_failed', env=env)
        self.assertEqual(self.requests[-1][1], '/raw/other/VERSION')
        self.assertEqual(len(self.requests), 5)
        linked = self.root / 'linked'
        self.git('add', 'scripts', 'rules')
        self.git('commit', '-m', 'Install application')
        self.git('worktree', 'add', '--detach', str(linked), 'HEAD')
        self.assertEqual(self.check(status='up_to_date', cwd=linked)['git_head'], self.git('rev-parse', 'HEAD'))
        self.git('switch', '-c', 'linked', cwd=linked)
        self.git('pack-refs', '--all')
        self.assertEqual(self.check(status='up_to_date', cwd=linked)['git_head'], self.git('rev-parse', 'HEAD'))

    def test_snooze_escalates_and_new_version_breaks_active_snooze(self):
        self.remote('1.1.0', RULES)
        self.check()
        for level, hours in enumerate((24, 48, 168), start=1):
            before = time.time()
            snoozed = json.loads(self.cli('--update-snooze').stdout)
            self.assertEqual(snoozed['status'], 'snoozed')
            self.assertEqual(snoozed['snooze_level'], level)
            expiry = snoozed['snoozed_until']
            self.assertLessEqual(before + hours * HOUR, expiry)
            self.assertLessEqual(expiry, time.time() + hours * HOUR)
            self.assertEqual(self.check(status='snoozed'), snoozed)
            if level < 3:
                state = load(self.update_state)
                state['snooze']['until'] = before - 1
                save(self.update_state, state)
                self.check()
        self.remote('1.1.1', RULES)
        self.assertEqual(self.check()['remote_tool_version'], '1.1.1')
        self.assertEqual(json.loads(self.cli('--update-snooze').stdout)['snooze_level'], 1)
        self.check('--force')
        self.assertEqual(json.loads(self.cli('--update-snooze').stdout)['snooze_level'], 1)

    def test_disable_enable_offline_and_rules_dir(self):
        self.assertEqual(json.loads(self.cli('--update-disable').stdout), {'status': 'disabled'})
        state = self.update_state.read_bytes()
        self.check('--force', status='disabled')
        self.assertEqual(self.update_state.read_bytes(), state)
        self.cli('--check-update', '--offline', code=2)
        self.cli('--check-update', '--scan', code=2)
        self.cli('--upgrade', '--diff', 'snapshot.json', code=2)
        self.assertEqual(self.requests, [])
        self.assertEqual(json.loads(self.cli('--update-enable').stdout), {'status': 'enabled'})
        self.check(status='up_to_date')
        self.assertEqual(len(self.requests), 2)
        shutil.rmtree(self.state)
        self.cli('--scan', '--offline', '--no-star-prompt')
        self.assertEqual(len(self.requests), 2)
        self.assertFalse(self.state.exists())
        custom = self.root / 'custom-rules'
        shutil.copytree(self.app / 'rules', custom)
        bump_rules(custom, tool_min_version='1.3.0')
        (self.app / 'VERSION').write_text('1.2.0\n', encoding='utf-8')
        self.assertEqual(json.loads(self.cli('--version').stdout), {'tool_version': '1.2.0', 'rules_version': RULES})
        self.assertEqual(json.loads(self.cli('--version', '--rules-dir', str(custom)).stdout),
                         {'tool_version': '1.3.0', 'rules_version': NEXT_RULES})
        result = self.check('--rules-dir', str(custom), status='up_to_date')
        self.assertEqual((result['local_tool_version'], result['local_rules_version']), ('1.2.0', NEXT_RULES))
        (self.app / 'VERSION').unlink()
        self.check(status='check_failed')
        self.assertEqual(len(self.requests), 4)

    def test_state_location_default_and_platform_override(self):
        env = self.env.copy()
        del env['CLOUDMIRROR_STATE_DIR']
        key = 'LOCALAPPDATA' if os.name == 'nt' else 'XDG_CACHE_HOME'
        env.pop(key, None)
        self.cli('--update-disable', env=env)
        self.assertTrue((self.home / '.cache/cloudmirror/update-state.json').is_file())
        env[key] = str(self.root / 'platform-cache')
        self.cli('--update-disable', env=env)
        self.assertTrue((self.root / 'platform-cache/cloudmirror/update-state.json').is_file())
        self.assertFalse(self.state.exists())


class InstallerTests(Fixture):
    def test_auto_dry_run_protection_refresh_and_uninstall(self):
        claude = self.home / '.claude/skills/cloud-mirror'
        gemini = self.home / '.gemini/config/skills/cloud-mirror'
        claude.parent.mkdir(parents=True)
        gemini.parent.mkdir(parents=True)
        before = self.snapshot(self.root)
        plan = json.loads(self.installer('--dry-run').stdout)
        self.assertEqual([row['host'] for row in plan['hosts']], ['claude', 'gemini'])
        self.assertEqual(self.snapshot(self.root), before)
        gemini.mkdir()
        personal = gemini / 'SKILL.md'
        personal.write_text('personal notes', encoding='utf-8')
        self.assertIn('unmanaged', self.installer(code=2).stderr)
        self.assertEqual(personal.read_text(encoding='utf-8'), 'personal notes')
        self.assertFalse(claude.exists())
        self.installer('--uninstall')
        self.assertTrue(personal.is_file())
        modes = json.loads(self.installer('--force').stdout)['hosts']
        for mode, target in zip(modes, (claude, gemini)):
            self.assertEqual((target / 'SKILL.md').read_bytes(), (self.app / 'SKILL.md').read_bytes())
            if mode['mode'] == 'link':
                self.assertTrue(target.is_symlink())
                self.assertEqual(target.resolve(), self.app)
            else:
                self.assertEqual(load(target / MARKER)['source'], str(self.app))
        for key in ('steady_under', 'steady_over', 'check_under', 'check_over'):
            rel = Path('docs/memes') / f'{key}.webp'
            self.assertEqual((target / rel).read_bytes(), (self.app / rel).read_bytes())
        if os.name != 'nt':
            self.assertEqual([mode['mode'] for mode in modes], ['link', 'link'])
        self.assertFalse((self.home / '.codex').exists())
        self.installer('--uninstall')
        self.assertFalse(claude.exists() or claude.is_symlink())
        self.assertFalse(gemini.exists() or gemini.is_symlink())
        self.assertEqual(load(self.state / 'skill-installations.json'), {})
        self.assertTrue((self.app / 'SKILL.md').is_file())

    def test_managed_copy_refresh_is_scoped_and_runs_as_non_git(self):
        (self.app / '.secret').write_text('not a shipped asset', encoding='utf-8')
        self.installer('--hosts', 'cursor', copy_mode=True)
        target = self.home / '.cursor/skills/cloud-mirror'
        self.assertFalse(target.is_symlink())
        self.assertFalse((target / '.secret').exists())
        self.assertEqual(load(target / MARKER)['source'], str(self.app))
        for key in ('steady_under', 'steady_over', 'check_under', 'check_over'):
            rel = Path('docs/memes') / f'{key}.webp'
            self.assertEqual((target / rel).read_bytes(), (self.app / rel).read_bytes())
        skill = self.app / 'SKILL.md'
        skill.write_text('updated', encoding='utf-8')
        self.installer('--refresh', copy_mode=True)
        self.assertEqual((target / 'SKILL.md').read_text(encoding='utf-8'), 'updated')
        self.assertEqual((target / 'docs/receipt.js').read_bytes(), (self.app / 'docs/receipt.js').read_bytes())
        old = self.snapshot(target)
        self.assertIn('Not a Git installation', self.cli('--upgrade', cwd=target, code=2).stderr)
        self.assertEqual(self.snapshot(target), old)
        self.installer('--hosts', 'cursor', '--uninstall')
        self.assertFalse(target.exists())


class UpgradeTests(Fixture):
    def setUp(self):
        super().setUp()
        self.bare = self.root / 'origin.git'
        self.clone = self.root / 'installed'
        self.git('init', '--bare', '-b', 'main', str(self.bare))
        self.git('init', '-b', 'main')
        self.git('add', '.')
        self.git('commit', '-m', 'Seed installation')
        self.git('remote', 'add', 'origin', str(self.bare))
        self.git('push', '-u', 'origin', 'main')
        self.git('clone', str(self.bare), str(self.clone))
        self.old_head = self.git('rev-parse', 'HEAD', cwd=self.clone)

    def publish(self, consistent=True):
        (self.app / 'VERSION').write_text('1.2.0\n', encoding='utf-8')
        bump_rules(self.app / 'rules')
        (self.app / 'CHANGELOG.md').write_text(
            '# Changelog\n\n## v2.0.0 — future\nFuture only\n\n## v1.2.0 — latest\nCurrent feature\n\n'
            '## v1.1.0 — intermediate\nIntermediate fix\n\n## v1.0.0 — initial\nAlready installed\n\n'
            f'## rules {NEXT_RULES} — recent\nNew rules\n\n## rules {RULES} — older\nAlready installed\n', encoding='utf-8')
        if consistent:
            self.run_cmd(sys.executable, '-B', 'scripts/sync_docs_data.py', '--write')
        self.git('add', '.')
        self.git('commit', '-m', 'Publish update')
        self.git('push', 'origin', 'main')
        return self.git('rev-parse', 'HEAD')

    def test_fast_forward_changelog_and_registered_copy_refresh(self):
        self.installer('--hosts', 'codex', cwd=self.clone, copy_mode=True)
        skill = self.home / '.codex/skills/cloud-mirror'
        self.assertEqual((skill / 'VERSION').read_text(encoding='utf-8').strip(), '1.0.0')
        new_head = self.publish()
        result = json.loads(self.cli('--upgrade', cwd=self.clone).stdout)
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=self.clone), new_head)
        self.assertEqual(result['status'], 'upgraded')
        self.assertEqual(result['previous_versions'], {'tool': '1.0.0', 'rules': RULES})
        self.assertEqual(result['versions'], {'tool': '1.2.0', 'rules': NEXT_RULES})
        self.assertIn('Current feature', result['changelog'])
        self.assertIn('Intermediate fix', result['changelog'])
        self.assertIn('New rules', result['changelog'])
        self.assertNotIn('Already installed', result['changelog'])
        self.assertNotIn('Future only', result['changelog'])
        self.assertEqual([row['host'] for row in result['refreshed']], ['codex'])
        self.assertEqual((skill / 'VERSION').read_text(encoding='utf-8').strip(), '1.2.0')
        self.assertEqual(self.git('status', '--porcelain', cwd=self.clone), '')

    def test_dirty_and_diverged_rejected_without_losing_files_or_commits(self):
        new_head = self.publish()
        personal = self.clone / 'local-notes.txt'
        personal.write_text('local notes', encoding='utf-8')
        self.assertIn('Dirty working tree', self.cli('--upgrade', cwd=self.clone, code=2).stderr)
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=self.clone), self.old_head)
        self.assertEqual(self.git('rev-parse', 'origin/main', cwd=self.clone), self.old_head)
        self.assertEqual(personal.read_text(encoding='utf-8'), 'local notes')
        self.git('add', personal.name, cwd=self.clone)
        self.git('commit', '-m', 'Local only', cwd=self.clone)
        local_head = self.git('rev-parse', 'HEAD', cwd=self.clone)
        self.assertNotEqual(local_head, new_head)
        self.assertIn('unpushed or diverged', self.cli('--upgrade', cwd=self.clone, code=2).stderr)
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=self.clone), local_head)
        self.assertEqual(self.git('rev-parse', 'origin/main', cwd=self.clone), self.old_head)
        self.assertEqual(personal.read_text(encoding='utf-8'), 'local notes')
        self.assertEqual(self.git('status', '--porcelain', cwd=self.clone), '')

    def test_ignored_local_file_is_not_overwritten_by_fast_forward(self):
        collision = 'local-artifact.txt'
        (self.clone / '.git/info/exclude').write_text(collision + '\n', encoding='utf-8')
        local = self.clone / collision
        local.write_text('local artifact', encoding='utf-8')
        (self.app / collision).write_text('published artifact', encoding='utf-8')
        self.publish()
        self.assertEqual(self.git('status', '--porcelain', cwd=self.clone), '')
        self.assertIn('Git merge failed', self.cli('--upgrade', cwd=self.clone, code=2).stderr)
        self.assertEqual(local.read_text(encoding='utf-8'), 'local artifact')
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=self.clone), self.old_head)

    def test_fetched_non_fast_forward_and_failed_sync_gate(self):
        self.installer('--hosts', 'codex', cwd=self.clone, copy_mode=True)
        skill = self.home / '.codex/skills/cloud-mirror'
        self.git('checkout', '--orphan', 'replacement')
        self.git('commit', '-m', 'Independent upstream')
        fork_head = self.git('rev-parse', 'HEAD')
        self.git('push', '--force', 'origin', 'HEAD:main')
        self.assertIn('unpushed or diverged', self.cli('--upgrade', cwd=self.clone, code=2).stderr)
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=self.clone), self.old_head)
        self.assertEqual(self.git('rev-parse', 'origin/main', cwd=self.clone), fork_head)
        self.git('switch', 'main')
        self.git('push', '--force', 'origin', 'main')
        self.git('fetch', 'origin', cwd=self.clone)
        invalid_head = self.publish(consistent=False)
        self.assertIn('fast-forward completed', self.cli('--upgrade', cwd=self.clone, code=2).stderr)
        self.assertEqual(self.git('rev-parse', 'HEAD', cwd=self.clone), invalid_head)
        self.assertEqual((skill / 'VERSION').read_text(encoding='utf-8').strip(), '1.0.0')
