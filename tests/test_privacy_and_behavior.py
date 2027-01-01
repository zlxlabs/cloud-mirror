import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'scripts'))
import behavior_check
import client_check
from cloudmirror import engine, output

USER = 'private-user-CANARY'
HOST = 'private-host-canary.example'
IP = '192.168.251.209'
PATH = '/home/' + USER + '/private'
RAW = 'private-user-id-CANARY'
DIGEST = hashlib.sha256(RAW.encode()).hexdigest()[:16]
NOTE = f'{PATH} {HOST} {IP} sha256:{DIGEST}'
ATTACK = '</script><img onerror=alert(1)>&\u2028\u2029'


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.assets = self.root / 'docs'
        shutil.copytree(ROOT / 'docs', self.assets)
        self.rules = engine.load_rules(ROOT / 'rules')
        self.examples = self.rules['report_examples']

    def no_canaries(self, text):
        for value in (USER, HOST, IP, PATH, RAW, DIGEST, ATTACK):
            self.assertNotIn(value, text)

    def assert_contract(self, report, kind, *, network=False):
        example = self.examples[kind]
        keys = example.keys() if network else example.keys() - {'network_quality'}
        self.assertEqual(report.keys(), keys)
        self.assertEqual(report['schema'], example['schema'])
        self.assertEqual(report['redaction_mode'], example['redaction_mode'])
        self.assertEqual(report['unobservable_server_boundary'], example['unobservable_server_boundary'])
        self.assertEqual(report['rules_version'], example['rules_version'])
        self.assertEqual(report['tool_version'], example['tool_version'])
        self.assertEqual(report['anchor_summary'].keys(), example['anchor_summary'].keys())
        catalog = {item['id']: item for item in self.rules['vendors']['anthropic']['anchors']}
        self.assertEqual({a['anchor_id'] for a in report['anchor_observations']}, catalog.keys())
        self.assertEqual(len(report['anchor_observations']), len(catalog))
        summary = {tier: {} for tier in example['anchor_summary']}
        for item in report['anchor_observations']:
            self.assertEqual(item.keys(), example['anchor_observations'][0].keys())
            status = item['state'] if kind == 'scan' else item['status']
            self.assertIn(status, engine.STATES if kind == 'scan' else output.STATUSES)
            if kind == 'diff':
                self.assertIn(item['substatus'], (None, 'invalid_anchor_record', 'not_observed', 'newly_observed_cache'))
                if item['substatus']:
                    self.assertEqual(status, 'INCOMPARABLE')
            counts = summary[catalog[item['anchor_id']]['tier']]
            counts[status] = counts.get(status, 0) + 1
        self.assertEqual(report['anchor_summary'], summary)
        self.assertTrue(report['collector_diagnostics'])
        for diag in report['collector_diagnostics']:
            self.assertEqual(diag.keys(), example['collector_diagnostics'][0].keys())
            self.assertIn(diag['collector_id'], catalog.keys() | {'process_patterns'} |
                          ({engine.NETWORK_DIAGNOSTIC} if network else set()))
            self.assertIn(diag['state'], ('ok', 'read_error', 'unsupported'))
            if diag['state'] == 'read_error':
                self.assertIn(diag['error_class'], engine.ERRORS)
            else:
                self.assertIsNone(diag['error_class'])
        if kind == 'diff':
            self.assertEqual(report['observations'], [])
            self.assertLessEqual(report['before_captured_at'], report['after_captured_at'])
        else:
            for obs in report['observations']:
                self.assertEqual(obs.keys(), example['observations'][0].keys())
                self.assertEqual((obs['rule_id'], obs['kind'], obs['evidence_level']), ('R1', 'process_pattern', 'B'))
                self.assertIn(obs['category'], self.rules['vendors']['anthropic']['probes']['process_patterns']['reversed_sample'])
                self.assertIs(type(obs['count']), int)
                self.assertGreater(obs['count'], 0)
        self.no_canaries(json.dumps(report, ensure_ascii=False))

    def test_scan_diff_card_and_html_regenerate_from_structured_fields(self):
        raw = {'captured_at_utc': '2027-01-01T00:00:00Z', 'summary': NOTE, 'note': ATTACK,
               'anchors': {'hostname': {'state': 'present', 'digest': DIGEST, 'source_id': PATH}},
               'collector_diagnostics': [dict(collector_id='hostname', state='read_error', error_class=HOST, note=NOTE),
                                         dict(collector_id=USER, state='ok')],
               'probes': {'process_patterns': {'value': {'reversed_sample': {'clash': 2, HOST: 3},
                                                         'local_extension': {'reverse_and_mitm': 1}}}},
               'observations': [{'summary': NOTE, 'detail': ATTACK}]}
        scan = output.redact_scan(raw, self.rules)
        self.assert_contract(scan, 'scan')
        self.assertEqual(scan['observations'], [dict(rule_id='R1', kind='process_pattern', category='clash', count=2, evidence_level='B')])
        self.assertEqual(scan['collector_diagnostics'], [dict(collector_id='hostname', state='read_error', error_class='io_error')])
        diff = output.redact_diff(dict(raw, before_captured_at=raw['captured_at_utc'], after_captured_at=raw['captured_at_utc'],
                                      details={'hostname': dict(status='CHANGED', substatus=NOTE, summary=NOTE,
                                                                 before=raw['anchors']['hostname'])}), self.rules)
        self.assert_contract(diff, 'diff')
        for report in (scan, diff):
            self.no_canaries(output.render_redacted_card(report))
            self.no_canaries(output.render_offline_html(report, self.assets))
        local = output.redact_scan(raw, self.rules, include_digests=True)
        self.assertEqual(local['local_digests'], {'hostname': {'digest': DIGEST}})
        html = output.render_offline_html(local, self.assets)
        self.assertIn('禁止对外转发', html)
        self.assertIn('id="digest-banner"', html)
        self.assertIn('background: var(--red-bg); color: var(--red)', html)
        self.assertIn('"redaction_mode": "local_digests"', html)
        self.assertNotIn(NOTE, html)

    def test_json_embedding_escapes_script_breakout_and_unicode(self):
        report = dict(self.examples['scan'], fixture=ATTACK)
        html = output.render_offline_html(report, self.assets)
        self.assertIn(f'http-equiv="Content-Security-Policy" content="{output.CSP}"', html)
        self.assertEqual(output.CSP, "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:;")
        data = re.search(r'<script id="cloudmirror-report-data" type="application/json">(.*?)</script>', html, re.S)[1]
        self.assertEqual(html.count('</script>'), 3, 'only document-generated closing tags are allowed')
        self.assertNotIn('<img onerror', html)
        self.assertNotRegex(data, r'[<>&\u2028\u2029]')
        self.assertEqual(json.loads(data)['fixture'], ATTACK)
        for name in ('styles.css', 'data.js', 'app.js'):
            self.assertIn((self.assets / name).read_text(encoding='utf-8'), html)
        self.assertNotRegex(html, r'<(?:script|link)\b[^>]*(?:src|href)=')
        (self.assets / 'app.js').write_text('/* </ScRiPt><img> */', encoding='utf-8')
        with self.assertRaisesRegex(engine.InputError, 'HTML-ASSET-UNSAFE'):
            output.render_offline_html(report, self.assets)

    def test_html_template_requires_unique_mount_slots(self):
        template = self.assets / 'index.html'
        document = template.read_text(encoding='utf-8')
        for broken in (document.replace('id="cloudmirror-report-data"', 'id="other"'),
                       document + '<script src="data.js"></script>'):
            with self.subTest(length=len(broken)):
                template.write_text(broken, encoding='utf-8')
                with self.assertRaisesRegex(engine.InputError, 'HTML-ASSET-TEMPLATE: index.html'):
                    output.render_offline_html(self.examples['scan'], self.assets)

    def test_atomic_writes_protect_existing_target_and_symlink(self):
        target, link = self.root / 'target.json', self.root / 'link.json'
        permissions = output.write_snapshot(target, {'revision': 1})
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertIs(permissions['enforced'], True)
        with self.assertRaisesRegex(engine.InputError, 'OUTPUT-EXISTS'):
            output.write_snapshot(target, {'revision': 2})
        self.assertEqual(json.loads(target.read_bytes()), {'revision': 1})
        output.write_snapshot(target, {'revision': 3}, force=True)
        self.assertEqual(json.loads(target.read_bytes()), {'revision': 3})
        if os.name != 'nt':  # Windows symlink creation can require a host privilege.
            link.symlink_to(target)
            with self.assertRaisesRegex(engine.InputError, 'OUTPUT-SYMLINK'):
                output.write_snapshot(link, {'revision': 4}, force=True)
            self.assertEqual(json.loads(target.read_bytes()), {'revision': 3})
            link.unlink()
            link.symlink_to(self.root / 'missing')
            with self.assertRaisesRegex(engine.InputError, 'OUTPUT-SYMLINK'):
                output.write_html_report(link, self.examples['scan'], self.assets, force=True)
            self.assertTrue(link.is_symlink())
        self.assertEqual(list(self.root.glob('.cloudmirror-*')), [])

    def test_no_clobber_if_a_file_appears_at_publication_time(self):
        target = self.root / 'raced.json'
        real_link = os.link

        def competing_writer(temp, path):
            path.write_text('competing writer', encoding='utf-8')
            real_link(temp, path)

        with patch.object(output.os, 'link', side_effect=competing_writer):
            with self.assertRaisesRegex(engine.InputError, 'OUTPUT-EXISTS'):
                output.write_snapshot(target, {'revision': 1})
        self.assertEqual(target.read_text(encoding='utf-8'), 'competing writer')
        self.assertEqual(list(self.root.glob('.cloudmirror-*')), [])

    def test_windows_acl_claim_tracks_icacls_result_and_never_claims_posix_mode(self):
        path = self.root / 'output'
        whoami = subprocess.CompletedProcess([], 0, stdout='"private-user-CANARY","S-1-5-21-42"\n')
        for outcome in (subprocess.CompletedProcess([], 0), subprocess.CalledProcessError(1, ['icacls'])):
            with self.subTest(outcome=outcome), patch.object(output.subprocess, 'run', side_effect=[whoami, outcome]) as run:
                result = output._windows_permissions(path)
                self.assertIs(result['enforced'], isinstance(outcome, subprocess.CompletedProcess))
                self.assertEqual(result['platform'], 'windows')
                self.assertNotIn('mode', result)
                self.no_canaries(json.dumps(result))
                self.assertEqual(run.call_args.args[0], ['icacls', str(path), '/inheritance:r', '/grant:r', '*S-1-5-21-42:(F)'])
                self.assertEqual(run.call_args.kwargs['timeout'], 3.0)

    def test_cli_processes_publish_real_payloads_without_bytecode(self):
        app, cwd, home = (self.root / part for part in ('app', 'work', USER))
        cwd.mkdir()
        projects = home / '.claude/projects'
        projects.mkdir(parents=True)
        project = projects / HOST
        project.mkdir()
        (project / 'entry.jsonl').write_text(NOTE, encoding='utf-8')
        (home / '.claude.json').write_text(json.dumps({'userID': RAW, 'summary': NOTE}), encoding='utf-8')
        shutil.copytree(ROOT / 'scripts', app / 'scripts', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copytree(ROOT / 'rules', app / 'rules')
        shutil.copytree(self.assets, app / 'docs')
        if os.name == 'nt':
            # Windows powershell.exe creates %USERPROFILE%\AppData\Roaming on startup if absent.
            (home / 'AppData/Roaming').mkdir(parents=True, exist_ok=True)
        baseline = set(self.root.rglob('*'))
        env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), CLAUDE_CONFIG_DIR=str(home / '.claude'),
                   SSH_CONNECTION=IP, COMPUTERNAME=HOST, USER=USER)
        for key in ('PYTHONDONTWRITEBYTECODE', 'PYTHONPYCACHEPREFIX', 'PYTHONPATH', 'PYTHONHOME'):
            env.pop(key, None)

        def cli(*args, script='client_check.py', code=0):
            child = subprocess.run([sys.executable, str(app / 'scripts' / script), *args], cwd=cwd, env=env,
                                   capture_output=True, encoding='utf-8', timeout=90)
            self.assertEqual(child.returncode, code, child.stderr)
            self.no_canaries(child.stderr)
            return child

        scan = json.loads(cli('--scan').stdout)
        self.assert_contract(scan, 'scan')
        self.assertEqual(json.loads(cli('--version').stdout), {'tool_version': '1.0.0', 'rules_version': scan['rules_version']})
        behavior = json.loads(cli('--dir', str(projects), script='behavior_check.py').stdout)
        self.assertEqual(behavior['sample_size']['recent_updated_files'], 1)
        self.no_canaries(json.dumps(behavior))
        self.no_canaries(cli('--scan', '--card').stdout)
        guard = '''
import runpy, sys
from pathlib import Path

def check(event, args):
    if event.startswith('socket.') and event != 'socket.gethostname':
        raise AssertionError('unexpected network: ' + event)

sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
sys.addaudithook(check)
runpy.run_path(sys.argv[0], run_name='__main__')
'''
        def offline_cli(*args):
            child = subprocess.run([sys.executable, '-c', guard, str(app / 'scripts/client_check.py'), *args],
                                   cwd=cwd, env=env, capture_output=True, encoding='utf-8', timeout=90)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertNotIn('[Y/n]', child.stderr)
            return json.loads(child.stdout)

        self.assert_contract(offline_cli('--scan'), 'scan')
        offline_cli('--snapshot', 'audit.json')
        self.assert_contract(offline_cli('--diff', 'audit.json'), 'diff')
        (cwd / 'audit.json').unlink()
        self.assertEqual(set(self.root.rglob('*')), baseline)
        self.assertEqual(json.loads(cli('--scan', '--include-digests').stdout)['local_digests']['claude_json_user_id']['digest'], DIGEST)

        ack = json.loads(cli('--snapshot', 'v3.json').stdout)
        snapshot_path = cwd / 'v3.json'
        v3 = json.loads(snapshot_path.read_bytes())
        self.assertEqual(v3['schema'], 'cloud-mirror.snapshot.v3')
        self.assertEqual(v3['tool_version'], scan['tool_version'])
        self.assertEqual(v3['rules_version'], scan['rules_version'])
        self.assertEqual(v3['anchors']['claude_json_user_id'], dict(state='present', digest='sha256:' + DIGEST,
                             source_id='claude_json:home', tier='app_soft', volatility='persistent'))
        if os.name != 'nt':
            self.assertEqual(ack['permissions']['mode'], '0600')
        else:
            self.assertEqual(ack['permissions']['platform'], 'windows')
            self.assertNotIn('mode', ack['permissions'])
        self.no_canaries(json.dumps(ack))
        diff = json.loads(cli('--diff', 'v3.json').stdout)
        self.assert_contract(diff, 'diff')
        self.assertEqual(diff['before_captured_at'], v3['captured_at_utc'])
        self.assertIn({'anchor_id': 'claude_json_user_id', 'status': 'UNCHANGED', 'substatus': None}, diff['anchor_observations'])
        self.assertIn('OUTPUT-EXISTS', cli('--snapshot', 'v3.json', code=2).stderr)

        v2 = dict(schema='cloud-mirror.snapshot.v2', captured_at_utc='2027-01-01T00:00:00.123+00:00', summary=NOTE,
                  os=HOST, anchors={'hostname': {'state': 'present', 'digest': DIGEST, 'source': PATH, 'note': ATTACK},
                                    'claude_json_user_id': {'state': 'present', 'digest': HOST, 'source': NOTE}})
        v2['captured_at_utc'] = v3['captured_at_utc'].replace('Z', '.123+00:00')
        legacy_path = cwd / 'v2.json'
        legacy_path.write_text(json.dumps(v2), encoding='utf-8')
        child = cli('--diff', 'v2.json', '--report-html', 'report.html')
        self.assertIn('INVALID-SNAPSHOT-ANCHOR', child.stderr)
        self.assertIn('HTML-PERMISSIONS:', child.stderr)
        report = json.loads(child.stdout)
        self.assert_contract(report, 'diff')
        report_path = cwd / 'report.html'
        document = report_path.read_text(encoding='utf-8')
        self.no_canaries(document)
        self.assertEqual(json.loads(re.search(r'id="cloudmirror-report-data" type="application/json">(.*?)</script>',
                                               document, re.S)[1]), report)
        self.assertIn('INVALID-SNAPSHOT-ANCHOR', cli('--diff', 'v2.json', '--card').stderr)
        self.no_canaries(cli('--diff', 'v2.json', '--card').stdout)
        cli('--scan', '--report-html', 'local.html', '--include-digests')
        local_path = cwd / 'local.html'
        local = local_path.read_text(encoding='utf-8')
        self.assertIn('禁止对外转发', local)
        self.assertIn(DIGEST, local)
        self.assertEqual(set(self.root.rglob('*')) - baseline, {snapshot_path, legacy_path, report_path, local_path})

        (app / 'docs/app.js').unlink()
        child = cli('--report-html', 'missing.html', code=2)
        self.assertIn('HTML-ASSET-UNREADABLE: app.js', child.stderr)
        self.assertFalse((cwd / 'missing.html').exists())

    def test_real_cli_network_payloads_redact_injected_fields(self):
        canaries = ('198.51.100.42', '2001:db8::42', 'http://canaryuser:canarypass@proxy.example:8080',
                    'canaryuser', 'canarypass', 'RAW_CANARY_ORG', ATTACK)
        script = '''
import json, runpy, sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(sys.argv[1]).parent))
from cloudmirror import engine
canaries = json.loads(sys.argv[2])
sys.argv = [sys.argv[1], *sys.argv[3:]]

def no_network(event, _):
    if event.startswith('socket.') and event != 'socket.gethostname':
        raise AssertionError(event)

sys.addaudithook(no_network)

def tainted(spec, system, diagnostics):
    diagnostics.append(engine._diag('NETWORK-QC-DEGRADED', 'read_error', canaries[5]))
    return dict(checked=True, domains={
        spec['domains'][0]: dict(http_state='blocked_403', country='US', colo='SJC', latency='lt_500ms', raw=canaries[-1]),
        spec['domains'][1]: dict(http_state=canaries[-1], country=canaries[0], colo=canaries[1], proxy=canaries[2]),
        canaries[1]: {'ip': canaries[0]},
    }, egress_country=canaries[0], ipv6_country=canaries[1], proxy_env_set=canaries[2],
       proxy_route_consistency=canaries[2], network_type_hint=canaries[5], response=' '.join(canaries))

engine._network = tainted
runpy.run_path(sys.argv[0], run_name='__main__')
'''
        report_path = self.root / 'network.html'

        def cli(*args):
            child = subprocess.run([sys.executable, '-c', script, str(ROOT / 'scripts/client_check.py'),
                                    json.dumps(canaries), '--scan', '--network', *args], capture_output=True, encoding='utf-8', timeout=90)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertIn('NETWORK-QC-DEGRADED', child.stderr)
            self.assertNotIn('[Y/n]', child.stderr)
            self.assertFalse(any(value in child.stdout or value in child.stderr for value in canaries))
            return child.stdout

        report = json.loads(cli('--report-html', str(report_path)))
        self.assert_contract(report, 'scan', network=True)
        network = report['network_quality']
        self.assertEqual(network.keys(), self.examples['scan']['network_quality'].keys())
        self.assertEqual(set(network['domains']), set(self.rules['vendors']['anthropic']['network_qc']['domains']))
        self.assertEqual(network['domains']['claude.ai'], dict(country='US', colo='SJC', http_state='blocked_403', latency='lt_500ms'))
        self.assertEqual(network['domains']['api.anthropic.com'], dict(country=None, colo=None, http_state='network_error', latency='unknown'))
        self.assertIs(network['proxy_env_set'], False)
        self.assertIsNone(network['ipv6_country'])
        self.assertEqual(network['network_type_hint'], 'unknown')
        self.assertIn('claude.ai blocked_403 lt_500ms US SJC', cli('--card'))
        document = report_path.read_text(encoding='utf-8')
        self.assertFalse(any(value in document for value in canaries))
        self.assertEqual(json.loads(re.search(r'id="cloudmirror-report-data" type="application/json">(.*?)</script>',
                                               document, re.S)[1]), report)

    def test_rules_cli_fails_fast_without_hardcoded_fallback(self):
        rules = self.root / 'rules'
        shutil.copytree(ROOT / 'rules', rules)
        vendor, manifest = rules / 'anthropic.json', rules / 'manifest.json'
        old_vendor, old_manifest = vendor.read_bytes(), manifest.read_bytes()

        def run(code, error):
            child = subprocess.run([sys.executable, str(ROOT / 'scripts/client_check.py'), '--version', '--rules-dir', str(rules)],
                                   capture_output=True, text=True, timeout=10)
            self.assertEqual(child.returncode, code, child.stderr)
            if code:
                self.assertIn(error, child.stderr)
                self.assertEqual(child.stdout, '')
            return child

        updated = json.loads(old_manifest)
        updated['tool_min_version'] = '1.2.3'
        manifest.write_text(json.dumps(updated), encoding='utf-8')
        self.assertEqual(json.loads(run(0, None).stdout)['tool_version'], '1.2.3')
        manifest.write_bytes(old_manifest)
        vendor.unlink()
        run(2, 'RULES-MISSING')
        vendor.write_text('{"duplicate": 0, "duplicate": 1}', encoding='utf-8')
        run(2, 'RULES-JSON')
        bad_vendor = json.loads(old_vendor)
        bad_vendor['rules'][0]['evidence_level'] = 'Z'
        vendor.write_text(json.dumps(bad_vendor), encoding='utf-8')
        run(2, 'RULES-INVALID')
        vendor.write_bytes(old_vendor)
        updated['vendors'][0]['path'] = '../anthropic.json'
        manifest.write_text(json.dumps(updated), encoding='utf-8')
        run(2, 'RULES-PATH')


class StarPromptTests(unittest.TestCase):
    def cli(self, answer='\n', *, tty=(True, True, True), argv=('--scan',), env=None, gh='fake-gh', gh_result=0):
        stdin, stdout, stderr = io.StringIO(), io.StringIO(), io.StringIO()
        for stream, interactive in zip((stdin, stdout, stderr), tty):
            stream.isatty = lambda interactive=interactive: interactive
        raw = dict(captured_at_utc='2027-01-01T00:00:00Z', anchors={})
        payload = output.redact_scan(raw, engine.load_rules(ROOT / 'rules'))

        def read():
            self.assertEqual(json.loads(stdout.getvalue()), payload, 'stdout must be complete before asking')
            self.assertIn('[Y/n]', stderr.getvalue())
            run.assert_not_called()
            browser.assert_not_called()
            if isinstance(answer, BaseException):
                raise answer
            return answer

        stdin.readline = Mock(side_effect=read)
        error = gh_result if isinstance(gh_result, BaseException) else None
        with (patch.dict(os.environ, env or {}, clear=True),
              patch.object(sys, 'argv', ['client_check.py', *argv]), patch.object(sys, 'stdin', stdin),
              patch.object(sys, 'stdout', stdout), patch.object(sys, 'stderr', stderr),
              patch.object(engine, 'run_scan', return_value=raw),
              patch.object(client_check.shutil, 'which', return_value=gh) as which,
              patch.object(client_check.subprocess, 'run', return_value=Mock(returncode=gh_result), side_effect=error) as run,
              patch.object(client_check.webbrowser, 'open') as browser):
            self.assertEqual(client_check.main(), 0)
        self.assertEqual(json.loads(stdout.getvalue()), payload)
        return stderr.getvalue(), stdin.readline, which, run, browser

    def test_star_silent_for_each_non_tty_and_opt_out(self):
        cases = [{'tty': tuple(j != i for j in range(3))} for i in range(3)]
        cases += [{'argv': ('--scan', '--no-star-prompt')}, {'env': {'CI': ''}}, {'env': {'CLOUDMIRROR_NO_STAR_PROMPT': '1'}}]
        for case in cases:
            with self.subTest(case=case):
                text, *calls = self.cli(**case)
                self.assertEqual(text, '')
                for spy in calls:
                    spy.assert_not_called()

    def test_star_confirm_enter_exact_gh_command_and_no_browser(self):
        text, read, which, run, browser = self.cli()
        self.assertIn('感谢', text)
        read.assert_called_once_with()
        which.assert_called_once_with('gh')
        run.assert_called_once_with(['fake-gh', 'api', '-X', 'PUT', '/user/starred/zlxlabs/cloud-mirror'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        browser.assert_not_called()

    def test_star_confirm_gh_failure_timeout_or_absence_opens_browser(self):
        for case in ({'gh_result': 1}, {'gh_result': subprocess.TimeoutExpired('gh', 8)}, {'gh': None}):
            with self.subTest(case=case):
                text, _, _, run, browser = self.cli('yes\n', **case)
                browser.assert_called_once_with('https://github.com/zlxlabs/cloud-mirror')
                self.assertIn('https://github.com/zlxlabs/cloud-mirror', text)
                self.assertEqual(run.call_count, int('gh' not in case))

    def test_star_no_eof_or_interrupt_never_calls_external_tools(self):
        for answer in ('n\n', '', KeyboardInterrupt()):
            with self.subTest(answer=answer):
                text, read, _, run, browser = self.cli(answer)
                self.assertTrue(text.endswith('[Y/n] '))
                read.assert_called_once_with()
                run.assert_not_called()
                browser.assert_not_called()


class BehaviorTests(unittest.TestCase):
    def test_mtime_only_with_all_body_reads_forbidden_and_stat_errors_visible(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            project = root / USER
            project.mkdir()
            for filename in ('fail.jsonl', 'good.jsonl', 'ignore.txt'):
                (project / filename).write_text(NOTE, encoding='utf-8')
            with os.scandir(project) as entries:
                items = {entry.name: entry for entry in entries}
            (project / 'nested').mkdir()
            (project / 'nested' / 'ignore.jsonl').write_text(NOTE, encoding='utf-8')
            real_scandir = os.scandir

            class ForbiddenStat:
                name = 'fail.jsonl'

                def stat(self, **_):
                    raise PermissionError(NOTE)

            def scandir(path):
                if Path(path) == project:
                    return nullcontext([ForbiddenStat(), items['good.jsonl'], items['ignore.txt']])
                return real_scandir(path)

            blocked = AssertionError('body read attempted')
            with (patch('builtins.open', side_effect=blocked), patch.object(Path, 'open', side_effect=blocked),
                  patch.object(Path, 'read_text', side_effect=blocked), patch.object(Path, 'read_bytes', side_effect=blocked),
                  patch.object(behavior_check.os, 'scandir', side_effect=scandir)):
                result = behavior_check.analyze_claude_projects(root, 30)
            self.assertEqual(result['sample_size']['recent_updated_files'], 1)
            self.assertEqual(result['sample_size']['skipped_entries'], 1)
            self.assertNotIn(USER, json.dumps(result))
            # Native scandir sees the nested directory, but not the nested JSONL.
            native = behavior_check.analyze_claude_projects(root, 30)
            self.assertEqual(native['sample_size']['total_jsonl_scanned'], 2)


if __name__ == '__main__':
    unittest.main()
