import contextlib
import datetime as dt
import errno
import io
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import client_check
from cloudmirror import delivery, engine, output

PREFIX = 'CLOUDMIRROR-DELIVERY: '


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home), LOCALAPPDATA=str(self.home),
                        CLAUDE_CONFIG_DIR=str(self.home / 'config'), SSH_CONNECTION='203.0.113.7 PRIVATE_HOST')

    def cli(self, *args, root=ROOT, code=0):
        result = subprocess.run([sys.executable, str(root / 'scripts/client_check.py'), *args], cwd=root, env=self.env,
                                capture_output=True, encoding='utf-8', timeout=30)
        self.assertEqual(result.returncode, code, result.stderr)
        return result

    def main(self, *args, code=0):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.dict(os.environ, self.env, clear=True), patch.object(sys, 'argv', ['client_check.py', *args]),
              contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
            self.assertEqual(client_check.main(), code, stderr.getvalue())
        return SimpleNamespace(stdout=stdout.getvalue(), stderr=stderr.getvalue())

    def payload(self, result):
        lines = [line.removeprefix(PREFIX) for line in result.stderr.splitlines() if line.startswith(PREFIX)]
        self.assertEqual(len(lines), 1, result.stderr)
        envelope = json.loads(lines[0])
        self.assertEqual(envelope['schema'], 'cloud-mirror.delivery.v1')
        self.assertEqual(envelope['next_actions'][-1], {'action': 'done'})
        self.assertEqual(len(envelope['receipt_preview']['lines']), 4)
        caption = envelope['receipt_preview']['share_caption']
        self.assertEqual(len(caption.split('\n\n')), 4)
        self.assertIn('cloudmirror.dev', caption)
        return envelope

    def check_auto_path(self, path, folder, tag, extension):
        path = Path(path)
        self.assertTrue(path.is_file())
        self.assertFalse(path.is_relative_to(ROOT))
        base = self.home if sys.platform == 'win32' else self.home / '.cache'
        self.assertEqual(path.parent, base / 'cloudmirror' / folder)
        self.assertRegex(path.name, rf'^cloudmirror-{tag}-\d{{8}}-\d{{6}}-[0-9a-f]{{4}}\.{extension}$')
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            for parent in (path.parent, path.parent.parent):
                self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
        return path

    def test_auto_report_twice_stays_outside_git_and_never_suggests_open_on_ssh(self):
        status = lambda: subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, timeout=10)
        before = status()
        paths = []
        for _ in range(2):
            result = self.cli('--agent', '--scan', '--offline', '--report-html', 'auto', '--no-open')
            envelope = self.payload(result)
            path = self.check_auto_path(envelope['report_html_path'], 'reports', 'local', 'html')
            paths.append(path)
            self.assertIn('REPORT-HTML-PATH: ' + str(path), result.stderr.splitlines())
            html = path.read_text(encoding='utf-8')
            embedded = html.split('<script id="cloudmirror-report-data" type="application/json">')[1].split('</script>')[0]
            stdout = json.loads(result.stdout)
            self.assertEqual(json.loads(embedded), stdout)
            self.assertEqual(stdout['schema'], 'cloud-mirror.scan.v3')
            self.assertEqual(envelope['display_env'], 'headless_ssh')
            self.assertEqual(envelope['html_open_status'], 'no_desktop')
            self.assertIsNone(envelope['open_cmd'])
            self.assertIn('scp', envelope['remote_retrieval_hint'])
            self.assertIn('编辑器', envelope['remote_retrieval_hint'])
            for forbidden in ('xdg-open', '203.0.113.7', 'PRIVATE_HOST'):
                self.assertNotIn(forbidden, result.stderr)
            self.assertEqual(envelope['diagnostics_tier'], 'env_limit')
            self.assertEqual(envelope['issue_candidates'], [])
            self.assertIn('offline_network_skipped', envelope['env_limits'])
            self.assertEqual([item['action'] for item in envelope['next_actions']], ['snapshot_diff', 'star', 'done'])
        self.assertNotEqual(*paths)
        self.assertEqual(status(), before)

    def test_auto_report_coexists_with_legacy_update_state_directory(self):
        self.env.pop('CLOUDMIRROR_STATE_DIR', None)
        self.env.pop('XDG_CACHE_HOME', None)
        self.cli('--update-disable')
        base = self.home if sys.platform == 'win32' else self.home / '.cache'
        cache = base / 'cloudmirror'
        if os.name != 'nt':
            cache.chmod(0o755)
        state = cache / 'update-state.json'
        before = state.read_bytes()
        self.assertEqual(json.loads(before), {'disabled': True})
        result = self.cli('--agent', '--scan', '--offline', '--report-html', 'auto')
        path = Path(self.payload(result)['report_html_path'])
        self.assertTrue(path.is_file())
        self.assertEqual(path.parent, cache / 'reports')
        self.assertEqual(state.read_bytes(), before)
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o755)

    def test_auto_collision_is_reallocated_without_overwriting(self):
        with patch.dict(os.environ, self.env, clear=True):
            existing = delivery.resolve_auto_path('snapshot')
            next_path = existing.with_name('fresh.json')
            output.write_snapshot(existing, {'fixture': 1})
            with patch.object(delivery, 'resolve_auto_path', side_effect=[existing, next_path]):
                path, _ = output.publish_auto('snapshot', output.write_snapshot, {'fixture': 2})
        self.assertEqual(path, next_path)
        self.assertEqual(json.loads(existing.read_bytes()), {'fixture': 1})
        self.assertEqual(json.loads(next_path.read_bytes()), {'fixture': 2})

    def test_auto_output_respects_xdg_cache_home_outside_repo(self):
        if os.name == 'nt':
            return
        xdg = self.home / 'xdg-cache'
        self.env['XDG_CACHE_HOME'] = str(xdg)
        report = self.cli('--agent', '--scan', '--offline', '--report-html', 'auto', '--no-open')
        report_path = Path(self.payload(report)['report_html_path'])
        snapshot = self.cli('--agent', '--snapshot', 'auto')
        snapshot_path = Path(self.payload(snapshot)['snapshot_path'])
        for path, folder, tag, ext in (
            (report_path, 'reports', 'local', 'html'),
            (snapshot_path, 'snapshots', 'before', 'json'),
        ):
            self.assertTrue(path.is_file())
            self.assertFalse(path.is_relative_to(ROOT))
            self.assertEqual(path.parent, xdg / 'cloudmirror' / folder)
            self.assertRegex(path.name, rf'^cloudmirror-{tag}-\d{{8}}-\d{{6}}-[0-9a-f]{{4}}\.{ext}$')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.parent.parent.stat().st_mode), 0o700)
        self.assertFalse((self.home / '.cache' / 'cloudmirror').exists())

    def test_readonly_home_cache_falls_back_to_private_temp_dir(self):
        if os.name == 'nt':
            return
        self.env.pop('XDG_CACHE_HOME', None)
        cache = self.home / '.cache'
        cache.mkdir(mode=0o700)
        cache.chmod(0o500)
        self.addCleanup(cache.chmod, 0o700)
        sandbox_tmp = self.home / 'sandbox-tmp'
        sandbox_tmp.mkdir(mode=0o700)
        self.env['TMPDIR'] = str(sandbox_tmp)
        expected_root = sandbox_tmp / f'cloudmirror-{os.getuid()}'
        expected_dir = expected_root / 'reports'

        with patch.dict(os.environ, self.env, clear=True), patch.object(tempfile, 'tempdir', None):
            direct = delivery.resolve_auto_path('report')
        self.assertEqual(direct.parent, expected_dir)
        self.assertFalse(direct.is_relative_to(ROOT))
        self.assertEqual(stat.S_IMODE(expected_root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(expected_dir.stat().st_mode), 0o700)
        self.assertEqual(list(expected_dir.glob('.cloudmirror-probe-*')), [])

        result = self.cli('--agent', '--scan', '--offline', '--report-html', 'auto', '--no-open')
        path = Path(self.payload(result)['report_html_path'])
        self.assertTrue(path.is_file())
        self.assertFalse(path.is_relative_to(ROOT))
        self.assertEqual(path.parent, expected_dir)
        self.assertRegex(path.name, r'^cloudmirror-local-\d{8}-\d{6}-[0-9a-f]{4}\.html$')
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(expected_root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(expected_dir.stat().st_mode), 0o700)
        self.assertFalse((cache / 'cloudmirror').exists())

        # Existing 0700 cache dir that rejects writes (e.g., EROFS) also falls back via probe.
        cache.chmod(0o700)
        primary_root = cache / 'cloudmirror'
        primary_root.mkdir(mode=0o700)
        primary_reports = primary_root / 'reports'
        primary_reports.mkdir(mode=0o700)
        real_mkstemp = tempfile.mkstemp

        def erofs_on_primary(*args, **kwargs):
            if kwargs.get('dir') == primary_reports:
                raise OSError(errno.EROFS, 'Read-only file system')
            return real_mkstemp(*args, **kwargs)

        with (patch.dict(os.environ, self.env, clear=True), patch.object(tempfile, 'tempdir', None),
              patch.object(delivery.tempfile, 'mkstemp', side_effect=erofs_on_primary)):
            probed = delivery.resolve_auto_path('report')
        self.assertEqual(probed.parent, expected_dir)

        # When every candidate root is unwritable, the original OSError surfaces.
        def erofs_everywhere(*args, **kwargs):
            raise OSError(errno.EROFS, 'Read-only file system')

        with (patch.dict(os.environ, self.env, clear=True), patch.object(tempfile, 'tempdir', None),
              patch.object(delivery.tempfile, 'mkstemp', side_effect=erofs_everywhere)):
            with self.assertRaises(OSError) as caught:
                delivery.resolve_auto_path('report')
        self.assertEqual(caught.exception.errno, errno.EROFS)

    def test_unsafe_cache_paths_fail_fast_without_fallback(self):
        if os.name == 'nt':
            return
        sandbox_tmp = self.home / 'sandbox-tmp'
        sandbox_tmp.mkdir(mode=0o700)
        target = self.home / 'target'
        target.mkdir(mode=0o700)
        fallback_root = sandbox_tmp / f'cloudmirror-{os.getuid()}'

        def make_env(xdg):
            return dict(self.env, XDG_CACHE_HOME=str(xdg), TMPDIR=str(sandbox_tmp))

        cases = (
            ('root_symlink', 'unsafe auto output directory'),
            ('dangling_symlink', 'unsafe auto output directory'),
            ('folder_symlink', 'unsafe auto output directory'),
            ('root_wide_mode', 'auto output directory is not private'),
            ('folder_not_0700', 'auto output directory is not private'),
            ('inside_repo', 'auto output must be outside the installation'),
            ('fallback_wide_mode', 'auto output directory is not private'),
            ('fallback_symlink', 'unsafe auto output directory'),
        )
        for case, expected_msg in cases:
            with self.subTest(case=case):
                case_dir = self.home / case
                case_dir.mkdir(mode=0o700)
                if case == 'root_symlink':
                    (case_dir / 'cloudmirror').symlink_to(target)
                    env = make_env(case_dir)
                elif case == 'dangling_symlink':
                    (case_dir / 'cloudmirror').symlink_to(case_dir / 'missing')
                    env = make_env(case_dir)
                elif case == 'folder_symlink':
                    root = case_dir / 'cloudmirror'
                    root.mkdir(mode=0o700)
                    (root / 'reports').symlink_to(target)
                    env = make_env(case_dir)
                elif case == 'root_wide_mode':
                    root = case_dir / 'cloudmirror'
                    root.mkdir(mode=0o700)
                    root.chmod(0o775)
                    env = make_env(case_dir)
                elif case == 'folder_not_0700':
                    root = case_dir / 'cloudmirror'
                    root.mkdir(mode=0o700)
                    reports = root / 'reports'
                    reports.mkdir(mode=0o700)
                    reports.chmod(0o755)
                    env = make_env(case_dir)
                elif case == 'inside_repo':
                    env = make_env(ROOT / '.cache-test-must-fail')
                elif case == 'fallback_wide_mode':
                    cache = case_dir / '.cache'
                    cache.mkdir(mode=0o700)
                    cache.chmod(0o500)
                    self.addCleanup(cache.chmod, 0o700)
                    fallback_root.mkdir(mode=0o700)
                    fallback_root.chmod(0o755)
                    env = dict(self.env, HOME=str(case_dir), TMPDIR=str(sandbox_tmp))
                    env.pop('XDG_CACHE_HOME', None)
                else:
                    cache = case_dir / '.cache'
                    cache.mkdir(mode=0o700)
                    cache.chmod(0o500)
                    self.addCleanup(cache.chmod, 0o700)
                    fallback_root.symlink_to(target)
                    env = dict(self.env, HOME=str(case_dir), TMPDIR=str(sandbox_tmp))
                    env.pop('XDG_CACHE_HOME', None)

                with patch.dict(os.environ, env, clear=True), patch.object(tempfile, 'tempdir', None):
                    with self.assertRaisesRegex(PermissionError, expected_msg):
                        delivery.resolve_auto_path('report')

                if case in ('fallback_wide_mode', 'fallback_symlink'):
                    if fallback_root.is_symlink():
                        fallback_root.unlink()
                    else:
                        shutil.rmtree(fallback_root)
                else:
                    self.assertFalse(fallback_root.exists())
                    self.assertFalse((self.home / '.cache' / 'cloudmirror').exists())

        # CLI surfaces the security rejection as LOCAL-IO-ERROR without writing to fallback.
        bad_xdg = self.home / 'cli-symlink-xdg'
        bad_xdg.mkdir(mode=0o700)
        (bad_xdg / 'cloudmirror').symlink_to(target)
        self.env['XDG_CACHE_HOME'] = str(bad_xdg)
        self.env['TMPDIR'] = str(sandbox_tmp)
        result = self.cli('--agent', '--scan', '--offline', '--report-html', 'auto', '--no-open', code=2)
        self.assertIn('LOCAL-IO-ERROR: write_html:PermissionError', result.stderr.splitlines())
        self.assertFalse(fallback_root.exists())

    def test_desktop_default_launches_only_after_html_exists_and_no_open_does_not(self):
        def launched(argv, **kwargs):
            self.assertTrue(Path(argv[1]).is_file())
            self.assertEqual(kwargs, dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

        for flags, status, error in (([], 'launched', None), (['--no-open'], 'skipped_no_open', None),
                                     ([], 'failed', FileNotFoundError('no browser'))):
            with self.subTest(status=status):
                spawn = Mock(side_effect=error or launched)
                path = self.home / (status + ' report.html')
                with (patch.object(delivery, 'detect_display_env', return_value='linux_desktop'),
                      patch.object(delivery, 'subprocess', SimpleNamespace(Popen=spawn, DEVNULL=subprocess.DEVNULL)),
                      patch.object(client_check, '_offer_star') as star):
                    result = self.main('--agent', '--scan', '--offline', '--report-html', str(path), *flags)
                envelope = self.payload(result)
                self.assertEqual(envelope['display_env'], 'linux_desktop')
                self.assertEqual(envelope['html_open_status'], status)
                self.assertEqual(shlex.split(envelope['open_cmd']), ['xdg-open', str(path)])
                self.assertIsNone(envelope['remote_retrieval_hint'])
                if flags:
                    spawn.assert_not_called()
                else:
                    self.assertEqual(spawn.call_args.args, (['xdg-open', str(path)],))
                    spawn.assert_called_once()
                star.assert_not_called()

    def test_display_detection_precedence_and_platform_openers(self):
        cases = [('darwin', {}, 'macos_desktop'), ('win32', {}, 'windows_desktop'),
                 ('linux', {'DISPLAY': ':0'}, 'linux_desktop'), ('linux', {'WAYLAND_DISPLAY': 'wayland-0'}, 'linux_desktop'),
                 ('linux', {'WSL_INTEROP': '/run/WSL'}, 'headless_ssh'), ('freebsd', {'DISPLAY': ':0'}, 'headless_ssh')]
        cases += [('darwin', {key: '', 'DISPLAY': ':0'}, 'headless_ssh')
                  for key in ('SSH_CONNECTION', 'SSH_TTY', 'CI', 'CLOUDMIRROR_NO_OPEN')]
        for platform, env, expected in cases:
            with self.subTest(platform=platform, env=env), patch.object(sys, 'platform', platform), patch.dict(os.environ, env, clear=True):
                self.assertEqual(delivery.detect_display_env(), expected)
        with patch.object(delivery.subprocess, 'Popen') as spawn, patch.object(delivery.os, 'startfile', create=True) as start:
            self.assertEqual(delivery.try_open_html(self.home, 'headless_ssh'), ('no_desktop', None))
            spawn.assert_not_called()
            start.assert_not_called()
            self.assertEqual(delivery.try_open_html(self.home, 'macos_desktop')[0], 'launched')
            spawn.assert_called_once_with(['open', str(self.home)], stdin=subprocess.DEVNULL,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.assertEqual(delivery.try_open_html(self.home, 'windows_desktop')[0], 'launched')
            start.assert_called_once_with(str(self.home))

    def test_snapshot_announces_path_and_produces_offline_diff_command(self):
        result = self.cli('--agent', '--snapshot', 'auto')
        envelope = self.payload(result)
        self.assertEqual(envelope['kind'], 'snapshot')
        announced = [line.removeprefix('SNAPSHOT-PATH: ') for line in result.stderr.splitlines()
                     if line.startswith('SNAPSHOT-PATH: ')]
        self.assertEqual(len(announced), 1)
        path = self.check_auto_path(announced[0], 'snapshots', 'before', 'json')
        self.assertEqual(envelope['snapshot_path'], str(path))
        stdout = json.loads(result.stdout)
        self.assertEqual(set(stdout), {'permissions'})
        self.assertIn('enforced', stdout['permissions'])
        self.assertEqual(json.loads(path.read_bytes())['schema'], engine.SNAPSHOT_V3)
        args = shlex.split(envelope['next_actions'][0]['diff_command'])
        self.assertEqual(args, ['python3', 'scripts/client_check.py', '--agent', '--diff', str(path), '--offline', '--report-html', 'auto'])
        diff = self.cli(*args[2:])
        self.assertEqual(json.loads(diff.stdout)['schema'], 'cloud-mirror.diff.v3')
        self.assertEqual(self.payload(diff)['kind'], 'diff')

    def test_agent_rejects_local_digest_force_and_card_flags(self):
        for flag in ('--include-digests', '--force', '--card'):
            with self.subTest(flag=flag):
                result = self.cli('--agent', '--scan', '--offline', flag, code=2)
                self.assertIn('--agent does not accept', result.stderr)
                self.assertEqual(result.stdout, '')

    def assert_issue(self, payload, code, *, root=ROOT):
        self.assertEqual(payload['diagnostics_tier'], 'tool_bug_candidate')
        self.assertEqual(payload['next_actions'][0], {'action': 'report_bug_issue'})
        self.assertIn(code, [item['error_code'] for item in payload['issue_candidates']])
        item = next(item for item in payload['issue_candidates'] if item['error_code'] == code)
        argv = shlex.split(item['bug_report_cmd'])
        self.assertEqual(argv[:5], ['python3', 'scripts/client_check.py', '--bug-report', '--no-star-prompt', '--error-code'])
        self.assertEqual(argv[5:7], [code, '--failed-cmd'])
        self.assertNotIn('CANARY', item['bug_report_cmd'])
        report = self.cli(*argv[2:], root=root)
        diagnostic = json.loads(report.stdout.split('```json\n')[1].split('\n```')[0])
        self.assertEqual(diagnostic['error_code'], code)
        self.assertIn('--agent', diagnostic['failed_cmd_sanitized'].split())
        return diagnostic

    def test_broken_rules_and_missing_stylesheet_offer_runnable_issue_commands(self):
        bad = self.home / 'CANARY-bad-rules'
        shutil.copytree(ROOT / 'rules', bad)
        (bad / 'manifest.json').write_text('{invalid', encoding='utf-8')
        result = self.cli('--agent', '--scan', '--offline', '--rules-dir', str(bad), code=2)
        self.assertNotIn('CANARY', result.stderr)
        self.assert_issue(self.payload(result), 'RULES-JSON')

        app = self.home / 'app'
        shutil.copytree(ROOT / 'scripts', app / 'scripts', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copytree(ROOT / 'rules', app / 'rules')
        shutil.copytree(ROOT / 'docs', app / 'docs', ignore=shutil.ignore_patterns('styles.css'))
        result = self.cli('--agent', '--scan', '--offline', '--report-html', 'auto', root=app, code=2)
        self.assertIn('HTML-ASSET-UNREADABLE: styles.css', result.stderr)
        diagnostic = self.assert_issue(self.payload(result), 'HTML-ASSET-UNREADABLE', root=app)
        self.assertIs(diagnostic['assets_ok']['docs/styles.css'], False)

    def test_unexpected_error_is_visible_without_traceback_or_private_message(self):
        with patch.object(engine, 'run_scan', side_effect=ValueError('/CANARY/private-host/203.0.113.7')):
            for flags in ([], ['--agent']):
                result = self.main('--scan', '--offline', *flags, code=2)
                self.assertIn('INTERNAL-ERROR: scan:ValueError', result.stderr.splitlines())
                for secret in ('Traceback', 'CANARY', 'private-host', '203.0.113.7'):
                    self.assertNotIn(secret, result.stderr)
                if flags:
                    payload = self.payload(result)
                    self.assertEqual(payload['kind'], 'error')
                    self.assert_issue(payload, 'INTERNAL-ERROR:scan:ValueError')
                else:
                    self.assertEqual(result.stderr.strip(), 'INTERNAL-ERROR: scan:ValueError')

    def test_local_output_error_is_user_fixable_without_issuing_a_bug(self):
        path = self.home / 'CANARY-existing.html'
        path.write_text('user content', encoding='utf-8')
        result = self.cli('--agent', '--scan', '--offline', '--report-html', str(path), code=2)
        self.assertIn('OUTPUT-EXISTS', result.stderr.splitlines())
        self.assertNotIn('CANARY', result.stderr)
        envelope = self.payload(result)
        self.assertEqual(envelope['diagnostics_tier'], 'user_fixable')
        self.assertEqual(envelope['issue_candidates'], [])
        self.assertEqual(path.read_text(encoding='utf-8'), 'user content')

    def test_bill_read_error_offers_bug_report_and_semantic_action_preserves_directory(self):
        projects = self.home / 'CANARY Claude projects'
        project = projects / 'proj'
        project.mkdir(parents=True)
        timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
        messages = [json.dumps(dict(type='user', timestamp=timestamp, message=dict(role='user', content='CANARY-USER-TEXT'))),
                    '{"type":"assistant","message":{"usage":{"output_tokens":10}}, broken']
        (project / 'log.jsonl').write_text('\n'.join(messages) + '\n', encoding='utf-8')
        result = self.cli('--agent', '--scan', '--offline', '--profile', 'shameless', '--claude-dir', str(projects))
        self.assertEqual(json.loads(result.stdout)['token_bill']['read_errors'], 1)
        self.assertNotIn('CANARY-USER-TEXT', result.stdout + result.stderr)
        envelope = self.payload(result)
        self.assert_issue(envelope, 'TOKEN-BILL-DEGRADED')
        command = next(item['semantic_command'] for item in envelope['next_actions'] if item['action'] == 'semantic_eval')
        self.assertEqual(shlex.split(command), ['python3', 'scripts/client_check.py', '--semantic-sample', '--no-star-prompt',
                                               '--claude-dir', str(projects)])
        bill = envelope['receipt_preview']['bill_summary']
        self.assertIn('尚无可计价样本', bill)
        self.assertNotIn('吃回 $0', json.dumps(envelope, ensure_ascii=False))

    def test_single_stack_and_backup_network_source_do_not_suggest_an_issue(self):
        for backup in (False, True):
            def reply(host, path, proxy=None, family=socket.AF_UNSPEC, **kwargs):
                if host == 'ipinfo.io':
                    if backup:
                        return 'timeout', b''
                    return 200, b'{"country":"JP","org":"AS64500 Secret ISP 198.51.100.4"}'
                if host == 'ipwho.is':
                    return 200, b'{"country_code":"JP","connection":{"asn":64500,"org":"Secret ISP"}}'
                if family == socket.AF_INET6:
                    return 'network_error', b''
                return 200, b'loc=JP\ncolo=NRT\nip=198.51.100.4\n'

            with self.subTest(backup=backup), patch.object(engine, '_network_request', side_effect=reply) as request:
                result = self.main('--agent', '--scan')
            network = json.loads(result.stdout)['network_quality']
            self.assertEqual(network['dual_stack_consistency'], 'ipv4_only')
            self.assertEqual(network['network_type_hint'], 'isp_or_residential_unverified')
            self.assertEqual(any(call.args[0] == 'ipwho.is' for call in request.call_args_list), backup)
            self.assertNotIn('NETWORK-QC-DEGRADED', result.stderr)
            payload = self.payload(result)
            self.assertEqual(payload['diagnostics_tier'], 'env_limit')
            self.assertEqual(payload['issue_candidates'], [])
            self.assertIn('ipv6_unavailable', payload['env_limits'])
            self.assertEqual(payload['receipt_preview']['region_greeting'], '你好，我的日本朋友')
            for forbidden in ('198.51.100.4', 'Secret ISP', 'claude.ai', 'NRT'):
                self.assertNotIn(forbidden, result.stderr)

    def test_receipt_keeps_partial_bill_and_policy_conflict_facts(self):
        rules = engine.load_rules(ROOT / 'rules')
        scan = {'profile': 'intrusive',
                'anchor_observations': [{'state': 'present'}, {'state': 'absent'}, {'state': 'read_error'}],
                'collector_diagnostics': [{'collector_id': 'process_patterns', 'state': 'ok'},
                                          {'collector_id': 'hardware_dmi_serial', 'state': 'read_error', 'error_class': 'permission_denied'}],
                'network_quality': {'checked': True, 'egress_country': 'SG', 'domain_route_consistent': 'consistent'},
                'token_bill': {'checked': True, 'deduped_responses': 1, 'unpriced_responses': 0, 'total_tokens_m': 1,
                               'estimated_api_usd': 3, 'plan_usd': 20, 'read_errors': 0, 'truncated_files': 1}}
        payload = delivery.build_delivery('scan', scan, rules)
        preview = payload['receipt_preview']
        self.assertEqual(preview['done_count'], 2)
        self.assertEqual(preview['env_status'], '环境清爽')
        self.assertEqual(preview['region_greeting'], '你好，我的新加坡朋友')
        self.assertEqual(payload['env_limits'], ['bill_truncated', 'dmi_permission_denied'])
        self.assertIn('部分统计 · 暂不判回本', preview['bill_summary'])
        self.assertNotIn('Lv.0', preview['share_caption'])
        scan['network_quality']['dual_stack_consistency'] = 'country_mismatch'
        preview = delivery.build_delivery('scan', scan, rules)['receipt_preview']
        self.assertEqual(preview['env_status'], '环境显眼')
        self.assertIn('模拟新加坡穿帮', preview['region_greeting'])
        scan['network_quality']['egress_country'] = 'CN'
        self.assertEqual(delivery.build_delivery('scan', scan, rules)['receipt_preview']['region_greeting'], '你好，我的中国朋友')

    def test_star_prompt_empty_answer_has_no_external_effect(self):
        stdin = io.StringIO('\n')
        stdout, stderr = io.StringIO(), io.StringIO()
        for stream in (stdin, stdout, stderr):
            stream.isatty = lambda: True
        with (patch.dict(os.environ, {}, clear=True), patch.object(sys, 'stdin', stdin), contextlib.redirect_stdout(stdout),
              contextlib.redirect_stderr(stderr), patch.object(client_check.shutil, 'which', return_value='/bin/gh'),
              patch.object(client_check.subprocess, 'run') as run, patch.object(client_check.webbrowser, 'open') as browser):
            client_check._offer_star()
        self.assertIn('[y/N]', stderr.getvalue())
        run.assert_not_called()
        browser.assert_not_called()
