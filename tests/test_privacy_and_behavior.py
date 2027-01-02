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
import time
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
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
IP = '192.0.2.209'
PATH = '/home/' + USER + '/private'
RAW = 'private-user-id-CANARY'
DIGEST = hashlib.sha256(RAW.encode()).hexdigest()[:16]
NOTE = f'{PATH} {HOST} {IP} sha256:{DIGEST}'
ATTACK = '</script><img onerror=alert(1)>&\u2028\u2029'
SECRET_PROMPT = 'CANARY_SECRET_PROMPT_TEXT'
PROJECT_DIR = '-home-SECRET-PROJECT-DIR-NAME'
TRANSCRIPT = 'SECRET-TRANSCRIPT-FILE.jsonl'
SEMANTIC_CANARIES = (SECRET_PROMPT, PROJECT_DIR, TRANSCRIPT, 'broken.jsonl', '</script> 203', '203.0.113.9',
                     '上海', '阿里云', '加班', '这是中文注释')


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
        if report.get('profile') != 'shameless':
            keys = keys - {'semantic_exposure', 'token_bill'}
        self.assertEqual(report.keys(), keys)
        if kind == 'scan':
            self.assertIn(report['profile'], ('friendly', 'intrusive', 'shameless'))
            self.assertEqual(report['behavior_rhythm'].keys(), example['behavior_rhythm'].keys())
            self.assertIs(report['behavior_rhythm']['checked'], True)
            self.assertEqual(len(report['behavior_rhythm']['hour_histogram']), 24)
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
                          ({engine.NETWORK_DIAGNOSTIC} if network else set()) |
                          ({engine.SEMANTIC_DIAGNOSTIC, engine.TOKEN_BILL_DIAGNOSTIC} if report.get('profile') == 'shameless' else set()))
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
            self.no_canaries(output.render_redacted_card(report, self.rules))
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
        self.assertEqual(output.CSP, "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:; base-uri 'none'; form-action 'none'")
        self.assertNotIn('a7s.ai', html)
        for match in re.finditer(r'<(script|style)\b[^>]*>([\s\S]*?)</\1>', html, re.I):
            self.assertNotRegex(match.group(2), r'https?://', f'<{match.group(1)}> must not contain URLs')
        allowed_urls = {
            'https://cloudmirror.dev/',
            'https://cloudmirror.dev/guide/',
            'https://x.com/bylixing',
            'https://github.com/zlxlabs/cloud-mirror',
        }
        seen_urls = set()
        stripped = re.sub(r'<(script|style)\b[^>]*>[\s\S]*?</\1>', '', html, flags=re.I)

        def _strip_allowed_anchor(match):
            tag = match.group(0)
            href = re.search(r'\bhref="(https?://[^"]*)"', tag, re.I)
            if not href:
                return tag
            url = href.group(1)
            self.assertIn(url, allowed_urls, f'unexpected offline link URL: {url}')
            self.assertRegex(tag, r'\btarget="_blank"')
            self.assertRegex(tag, r'\brel="noopener noreferrer"')
            seen_urls.add(url)
            return re.sub(r'\bhref="https?://[^"]*"', '', tag, flags=re.I)

        remainder = re.sub(r'<a\b[^>]*>', _strip_allowed_anchor, stripped, flags=re.I)
        self.assertNotRegex(remainder, r'https?://')
        self.assertEqual(seen_urls, allowed_urls)
        self.assertNotIn('Dario 的算力自助餐厅', html)
        data = re.search(r'<script id="cloudmirror-report-data" type="application/json">(.*?)</script>', html, re.S)[1]
        memes_raw = re.search(r'<script id="cloudmirror-memes" type="application/json">(.*?)</script>', html, re.S)[1]
        self.assertEqual(html.count('</script>'), 5, 'only document-generated closing tags are allowed')
        self.assertNotIn('<img onerror', html)
        self.assertNotRegex(data, r'[<>&\u2028\u2029]')
        self.assertNotRegex(memes_raw, r'[<>&\u2028\u2029]')
        self.assertEqual(json.loads(data)['fixture'], ATTACK)
        memes = json.loads(memes_raw)
        self.assertEqual(set(memes), {'steady_under', 'steady_over', 'check_under', 'check_over'})
        for key, uri in memes.items():
            self.assertTrue(uri.startswith('data:image/webp;base64,'), key)
        self.assertIn('class="brand-icon"', html)
        for name in ('styles.css', 'data.js', 'receipt.js', 'app.js'):
            self.assertIn((self.assets / name).read_text(encoding='utf-8'), html)
        self.assertNotRegex(html, r'<(?:script|link)\b[^>]*(?:src|href)=')
        (self.assets / 'memes/check_under.webp').unlink()
        with self.assertRaisesRegex(engine.InputError, 'HTML-ASSET-UNREADABLE: memes/check_under.webp'):
            output.render_offline_html(report, self.assets)
        shutil.copyfile(ROOT / 'docs/memes/check_under.webp', self.assets / 'memes/check_under.webp')
        (self.assets / 'receipt.js').unlink()
        with self.assertRaisesRegex(engine.InputError, 'HTML-ASSET-UNREADABLE: receipt.js'):
            output.render_offline_html(report, self.assets)
        shutil.copyfile(ROOT / 'docs/receipt.js', self.assets / 'receipt.js')
        (self.assets / 'app.js').write_text('/* </ScRiPt><img> */', encoding='utf-8')
        with self.assertRaisesRegex(engine.InputError, 'HTML-ASSET-UNSAFE'):
            output.render_offline_html(report, self.assets)

    def test_html_template_requires_unique_mount_slots(self):
        (self.assets / 'index.html').unlink()
        self.assertIn('<title>CloudMirror 云镜 · 本机离线报告</title>', output.render_offline_html(self.examples['scan'], self.assets))
        template = self.assets / 'report.html'
        document = template.read_text(encoding='utf-8')
        for broken in (document.replace('id="cloudmirror-report-data"', 'id="other"'),
                       document.replace('id="cloudmirror-memes"', 'id="other-memes"'),
                       document.replace('<script src="receipt.js"></script>', ''),
                       document + '<script src="data.js"></script>'):
            with self.subTest(length=len(broken)):
                template.write_text(broken, encoding='utf-8')
                with self.assertRaisesRegex(engine.InputError, 'HTML-ASSET-TEMPLATE: report.html'):
                    output.render_offline_html(self.examples['scan'], self.assets)

    def test_token_bill_real_cli_projects_only_usage_and_reports_partial_coverage(self):
        projects = self.root / 'projects'
        project = projects / PROJECT_DIR
        project.mkdir(parents=True)
        now = datetime.now(timezone.utc) - timedelta(minutes=1)

        def row(model, usage, *, message='m', request='r', when=now, role='assistant'):
            return dict(type=role, timestamp=when.isoformat(), requestId=request,
                        message=dict(id=message, model=model, usage=usage, content=SECRET_PROMPT + ATTACK))

        def write(name, rows):
            (project / name).write_text('\n'.join(json.dumps(record) for record in rows) + '\n', encoding='utf-8')

        write(TRANSCRIPT, [
            row('claude-opus-5-6-20270101', dict(output_tokens=1)),
            row('claude-sonnet-4-6-preview', dict(input_tokens=1_000_000, output_tokens=1_000_000), request='s'),
            row('claude-haiku-4-5', dict(input_tokens=1_000_000), message='haiku'),
            row('claude-sonnet-4-9', dict(output_tokens=1_000_000), request='unknown'),
            row('claude-opus-5-6', dict(output_tokens=1_000_000), when=now - timedelta(days=31), request='old'),
            row('claude-opus-5-6', dict(output_tokens=1_000_000), when=now + timedelta(days=1), request='future'),
            row('claude-opus-5-6', dict(output_tokens=1_000_000), request='not-assistant', role='user'),
        ])
        write('stream.jsonl', [row('claude-opus-5-6', dict(input_tokens=1_000_000, output_tokens=1_000_000,
              cache_read_input_tokens=1_000_000, cache_creation_input_tokens=2_000_000,
              cache_creation=dict(ephemeral_5m_input_tokens=1_000_000, ephemeral_1h_input_tokens=1_000_000)))])
        (project / 'broken.jsonl').write_bytes(b'\xff broken')
        path = self.root / 'token-report.html'
        cli = str(ROOT / 'scripts/client_check.py')
        args = ['--scan', '--offline', '--no-star-prompt', '--claude-dir', str(projects)]
        guard = '''
import runpy, sys
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
def no_jsonl(event, args):
    if event == 'open' and str(args[0]).endswith('.jsonl'):
        raise AssertionError('opened a transcript without opt-in')
sys.addaudithook(no_jsonl)
runpy.run_path(sys.argv[0], run_name='__main__')
'''
        for profile in ('friendly', 'intrusive'):
            child = subprocess.run([sys.executable, '-c', guard, cli, *args, '--profile', profile, '--plan-usd', '100'],
                                   capture_output=True, encoding='utf-8', timeout=90)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertNotIn('token_bill', json.loads(child.stdout))
        child = subprocess.run([sys.executable, cli, *args, '--token-bill', '--plan-usd', '20', '--report-html', str(path)],
                               capture_output=True, encoding='utf-8', timeout=90)
        self.assertEqual(child.returncode, 0, child.stderr)
        report = json.loads(child.stdout)
        bill = report['token_bill']
        self.assertEqual(bill.keys(), self.examples['scan']['token_bill'].keys())
        self.assertEqual((bill['deduped_responses'], bill['unpriced_responses'], bill['read_errors']), (4, 1, 1))
        self.assertEqual(bill['total_tokens_m'], 9)
        self.assertEqual(bill['by_family'], dict(opus=37.2, sonnet=18, haiku=1, fable=0, mythos=0, other=0))
        self.assertAlmostEqual(bill['estimated_api_usd'], 56.2)
        self.assertAlmostEqual(bill['roi_multiple'], 2.81)
        self.assertEqual(bill['roi_band'], 'feast')
        self.assertNotIn('semantic_exposure', report)
        self.assertIn('TOKEN-BILL-DEGRADED', child.stderr)
        self.assertIn(engine._diag(engine.TOKEN_BILL_DIAGNOSTIC, 'read_error', 'io_error'), report['collector_diagnostics'])
        html = path.read_text(encoding='utf-8')
        embedded = re.search(r'<script id="cloudmirror-report-data" type="application/json">(.*?)</script>', html, re.S)[1]
        self.assertEqual(json.loads(embedded), report)
        for text in (child.stdout, child.stderr, html):
            self.assertNotRegex(text, 'CANARY_SECRET_PROMPT_TEXT|SECRET-PROJECT-DIR-NAME|SECRET-TRANSCRIPT-FILE|broken\\.jsonl')
        for invalid in ('NaN', 'inf', '0', '-10'):
            bad = subprocess.run([sys.executable, cli, *args, '--token-bill', '--plan-usd', invalid],
                                 capture_output=True, encoding='utf-8', timeout=90)
            self.assertEqual(bad.returncode, 2)
            self.assertIn('--plan-usd must be a finite positive number', bad.stderr)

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

        scan = json.loads(cli('--scan', '--offline').stdout)
        self.assertEqual(scan['profile'], 'friendly')
        self.assert_contract(scan, 'scan')
        self.assertEqual(json.loads(cli('--version').stdout), {'tool_version': '1.0.0', 'rules_version': scan['rules_version']})
        behavior = json.loads(cli('--dir', str(projects), script='behavior_check.py').stdout)
        self.assertEqual(behavior['sample_size']['recent_updated_files'], 1)
        self.no_canaries(json.dumps(behavior))
        self.no_canaries(cli('--scan', '--offline', '--card').stdout)
        guard = '''
import runpy, sys
from pathlib import Path

def check(event, args):
    if event.startswith('socket.') and event != 'socket.gethostname':
        print('AUDIT-NETWORK-ATTEMPT', file=sys.stderr)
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
            self.assertNotIn('[y/N]', child.stderr)
            self.assertNotIn('AUDIT-NETWORK-ATTEMPT', child.stderr)
            return json.loads(child.stdout)

        self.assert_contract(offline_cli('--scan', '--offline'), 'scan')
        self.assert_contract(offline_cli('--scan', '--offline', '--profile', 'intrusive'), 'scan')
        self.assert_contract(offline_cli('--scan', '--offline', '--profile', 'shameless', '--claude-dir', str(projects)), 'scan')
        offline_cli('--snapshot', 'audit.json')
        self.assert_contract(offline_cli('--diff', 'audit.json', '--offline'), 'diff')
        # The default profile reaches the network unless --offline is passed: the audit hook must catch it.
        networked = subprocess.run([sys.executable, '-c', guard, str(app / 'scripts/client_check.py'), '--scan'],
                                   cwd=cwd, env=env, capture_output=True, encoding='utf-8', timeout=90)
        self.assertNotEqual(networked.returncode, 0)
        self.assertIn('AUDIT-NETWORK-ATTEMPT', networked.stderr.splitlines())
        self.assertIn('INTERNAL-ERROR: scan:AssertionError', networked.stderr.splitlines())
        self.assertNotIn('unexpected network', networked.stderr)
        self.assertIn('NETWORK-QC', networked.stderr)
        self.assertEqual(cli('--scan', '--offline', '--network', code=2).stderr.strip().splitlines()[-1],
                         'client_check.py: error: argument --network: not allowed with argument --offline')
        self.assertIn('--profile require --scan', cli('--profile', 'intrusive', '--snapshot', 'p.json', code=2).stderr)
        (cwd / 'audit.json').unlink()
        self.assertEqual(set(self.root.rglob('*')), baseline)
        self.assertEqual(json.loads(cli('--scan', '--offline', '--profile', 'intrusive', '--include-digests').stdout)['local_digests']['claude_json_user_id']['digest'], DIGEST)
        self.assertNotIn('claude_json_user_id', json.loads(cli('--scan', '--offline', '--include-digests').stdout)['local_digests'])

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
        report_path = cwd / 'report.html'
        self.assertIn(f'REPORT-HTML-PATH: {report_path.resolve()}', child.stderr)
        report = json.loads(child.stdout)
        self.assert_contract(report, 'diff')
        document = report_path.read_text(encoding='utf-8')
        self.no_canaries(document)
        self.assertEqual(json.loads(re.search(r'id="cloudmirror-report-data" type="application/json">(.*?)</script>',
                                               document, re.S)[1]), report)
        self.assertIn('INVALID-SNAPSHOT-ANCHOR', cli('--diff', 'v2.json', '--card').stderr)
        self.no_canaries(cli('--diff', 'v2.json', '--card').stdout)
        cli('--scan', '--offline', '--profile', 'intrusive', '--report-html', 'local.html', '--include-digests')
        local_path = cwd / 'local.html'
        local = local_path.read_text(encoding='utf-8')
        self.assertIn('禁止对外转发', local)
        self.assertIn(DIGEST, local)
        self.assertEqual(set(self.root.rglob('*')) - baseline, {snapshot_path, legacy_path, report_path, local_path})

        (app / 'docs/app.js').unlink()
        child = cli('--report-html', 'missing.html', code=2)
        self.assertIn('HTML-ASSET-UNREADABLE: app.js', child.stderr)
        self.assertFalse((cwd / 'missing.html').exists())

    def test_sync_validator_rejects_invalid_receipt_quotes(self):
        import sync_docs_data
        from copy import deepcopy
        base = json.loads((ROOT / 'rules/anthropic.json').read_text(encoding='utf-8'))
        for mutate in (
            lambda d: d.pop('receipt_quotes'),
            lambda d: d['receipt_quotes'].pop('prospect'),
            lambda d: d['receipt_quotes'].pop('scan_only_steady'),
            lambda d: d['receipt_quotes']['lv2_steady'].pop(),
            lambda d: d['receipt_quotes']['lv0'].__setitem__(0, '  '),
            lambda d: d['model_pricing'].pop('ignored_models'),
            lambda d: d['model_pricing'].update(ignored_models=[]),
            lambda d: d['model_pricing'].update(ignored_models=['  ']),
            lambda d: d['semantic_audit']['categories'][0]['patterns'].append('a{99999999999999999999}'),
        ):
            copy_dir = self.root / 'bad-rules'
            if copy_dir.exists():
                shutil.rmtree(copy_dir)
            shutil.copytree(ROOT / 'rules', copy_dir)
            bad = deepcopy(base)
            mutate(bad)
            (copy_dir / 'anthropic.json').write_text(json.dumps(bad, ensure_ascii=False), encoding='utf-8')
            with self.assertRaises(SystemExit) as ctx:
                sync_docs_data.load_rules(copy_dir)
            self.assertIn('RULES-INVALID', str(ctx.exception))

    def test_token_bill_projection_and_card_handle_partial_and_synthetic(self):
        import sync_docs_data
        spec = self.rules['vendors']['anthropic']['model_pricing']
        legacy = dict(checked=True, plan_usd=200, estimated_api_usd=100, total_tokens_m=10,
                      deduped_responses=5, unpriced_responses=0, read_errors=0, by_family={'opus': 100})
        proj = sync_docs_data.project_token_bill(legacy, spec)
        self.assertEqual((proj['truncated_files'], proj['synthetic_ignored'], proj['roi_band']), (0, 0, 'under_plan'))
        for field in ('read_errors', 'unpriced_responses', 'truncated_files'):
            with self.subTest(field=field):
                partial = sync_docs_data.project_token_bill({**legacy, field: 1}, spec)
                self.assertEqual(partial['roi_band'], 'partial')
        no_usage = sync_docs_data.project_token_bill({**legacy, 'estimated_api_usd': 0, 'total_tokens_m': 0,
                                                      'deduped_responses': 0, 'synthetic_ignored': 3}, spec)
        self.assertEqual((no_usage['roi_band'], no_usage['synthetic_ignored']), ('no_usage', 3))
        report = dict(self.examples['scan'], token_bill=sync_docs_data.project_token_bill({**legacy, 'truncated_files': 4}, spec))
        card = output.render_redacted_card(report, self.rules)
        self.assertIn('truncated: 4', card)
        self.assertTrue(card.isascii())
        self.assertNotIn('truncated:', output.render_redacted_card(dict(self.examples['scan'], token_bill=proj), self.rules))
        # Real CLI run with only <synthetic> zero-usage record produces no_usage and no degradation.
        projects = self.root / 'syn-projects' / 'proj'
        projects.mkdir(parents=True)
        (projects / 'syn.jsonl').write_text(json.dumps(dict(type='assistant', message=dict(
            model='<synthetic>', usage=dict(input_tokens=0, output_tokens=0)))) + '\n', encoding='utf-8')
        child = subprocess.run([sys.executable, str(ROOT / 'scripts/client_check.py'), '--scan', '--offline',
                                '--no-star-prompt', '--claude-dir', str(projects.parent), '--token-bill'],
                               capture_output=True, encoding='utf-8', timeout=90)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertNotIn('TOKEN-BILL-DEGRADED', child.stderr)
        bill = json.loads(child.stdout)['token_bill']
        self.assertEqual((bill['synthetic_ignored'], bill['unpriced_responses'], bill['read_errors'], bill['truncated_files'], bill['roi_band']),
                         (1, 0, 0, 0, 'no_usage'))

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
                                    json.dumps(canaries), '--scan', '--network', *args], capture_output=True, encoding='utf-8', timeout=90,
                                   env=dict(os.environ, HOME=str(self.root), CLAUDE_CONFIG_DIR=str(self.root / '.claude')))
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertIn('NETWORK-QC-DEGRADED', child.stderr)
            self.assertNotIn('[y/N]', child.stderr)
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


def user(text):
    return {'type': 'user', 'message': {'role': 'user', 'content': text}}


class ProfileTests(unittest.TestCase):
    """Three-tier boundaries: what each profile may touch, and that transcripts never leak."""

    @classmethod
    def setUpClass(cls):
        cls.rules = engine.load_rules(ROOT / 'rules')
        cls.vendor = cls.rules['vendors']['anthropic']

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.projects = self.home / '.claude/projects'
        project = self.projects / PROJECT_DIR
        project.mkdir(parents=True)
        records = [
            user(f'帮我在上海部署阿里云服务器，用支付宝付款 {SECRET_PROMPT} </script> 203.0.113.9'),
            {'type': 'assistant', 'message': {'role': 'assistant', 'content': '上海 阿里云 梯子'}},
            {'type': 'user', 'message': {'role': 'user', 'content': [
                {'type': 'tool_result', 'content': '上海 梯子'}, {'type': 'text', 'text': '// 这是中文注释\nprint(1)'}]}},
            user('Plain English message without any listed topic'),
            user('996 加班太狠，老板要周报；机场订阅的节点到期了'),
            {'type': 'summary', 'summary': '北京 梯子'},
            'not json at all',
        ]
        transcript = '\n'.join(record if isinstance(record, str) else json.dumps(record, ensure_ascii=False) for record in records) + '\n'
        (project / TRANSCRIPT).write_text(transcript, encoding='utf-8')
        (project / 'broken.jsonl').write_bytes(b'\xff\xfe\x00binary')
        (project / 'nested').mkdir()
        (project / 'nested' / TRANSCRIPT).write_text(transcript, encoding='utf-8')
        stale = project / 'stale.jsonl'
        stale.write_text(transcript, encoding='utf-8')
        old = time.time() - 90 * 86400
        os.utime(stale, (old, old))
        (project / 'link.jsonl').symlink_to(project / TRANSCRIPT)
        for mock in (patch.object(Path, 'home', return_value=self.home),
                     patch.object(engine.platform, 'system', return_value='Linux'),
                     patch.dict(os.environ, {'CLAUDE_CONFIG_DIR': str(self.home / '.claude')})):
            mock.start()
            self.addCleanup(mock.stop)

    def assert_no_transcript_canaries(self, text):
        for value in SEMANTIC_CANARIES:
            self.assertNotIn(value, text, value)

    def guarded(self):
        """Forbid every body read of a .jsonl file while leaving other reads untouched."""
        real_open, real_path_open, real_read_text = open, Path.open, Path.read_text

        def check(path):
            self.assertFalse(str(path).endswith('.jsonl'), 'this profile opened a transcript body')

        return [patch('builtins.open', side_effect=lambda path, *a, **kw: (check(path), real_open(path, *a, **kw))[1]),
                patch.object(Path, 'open', autospec=True, side_effect=lambda path, *a, **kw: (check(path), real_path_open(path, *a, **kw))[1]),
                patch.object(Path, 'read_text', autospec=True, side_effect=lambda path, *a, **kw: (check(path), real_read_text(path, *a, **kw))[1])]

    def test_friendly_touches_only_environment_and_rhythm_and_skips_probes(self):
        blocked = AssertionError('intrusive collector reached under --profile friendly')
        names = ('_processes', '_ports', '_hosts', '_roots', '_dns', '_virtualization', '_battery_linux', '_machine_linux',
                 '_dmi_linux', '_route_linux', '_arp_linux', '_platform_ioreg', 'semantic_exposure', '_network_request')
        mocks = {name: Mock(side_effect=blocked) for name in names}
        with (patch.object(engine.subprocess, 'check_output', side_effect=blocked), patch.multiple(engine, **mocks)):
            scan = engine.run_scan(self.rules, profile='friendly', offline=True)
        self.assertEqual(set(scan['anchors']), {'timezone_and_locale'})
        self.assertEqual(set(scan['probes']), {'telemetry_flags'})
        self.assertNotIn('semantic_exposure', scan)
        self.assertNotIn('network_quality', scan)
        self.assertEqual(scan['profile'], 'friendly')
        rhythm = scan['behavior_rhythm']
        self.assertEqual((rhythm['found'], rhythm['sample_size']['recent_updated_files']), (True, 2))
        for name in names:
            mocks[name].assert_not_called()
        report = output.redact_scan(scan, self.rules)
        self.assertEqual([a['anchor_id'] for a in report['anchor_observations'] if a['state'] != 'missing'],
                         ['timezone_and_locale'])
        self.assertEqual([d['collector_id'] for d in report['collector_diagnostics']], ['timezone_and_locale'])

    def test_friendly_runs_network_checks_unless_offline(self):
        with (patch.object(engine.subprocess, 'check_output', return_value=''),
              patch.object(engine, '_network', return_value={'checked': True}) as network):
            online = engine.run_scan(self.rules, profile='friendly', offline=False)
            self.assertEqual(network.call_count, 1)
            self.assertEqual(network.call_args.args[:2], (self.vendor['network_qc'], 'linux'))
            network.reset_mock()
            offline = engine.run_scan(self.rules, profile='friendly', offline=True)
        network.assert_not_called()
        self.assertEqual(online['network_quality'], {'checked': True})
        self.assertNotIn('network_quality', offline)

    def test_intrusive_collects_every_probe_but_never_opens_transcripts(self):
        blocked = AssertionError('intrusive profile reached the semantic scanner')
        with (patch.object(engine.subprocess, 'check_output', return_value=''),
              patch.object(engine, 'semantic_exposure', side_effect=blocked) as semantic):
            for guard in self.guarded():
                guard.start()
                self.addCleanup(guard.stop)
            scan = engine.run_scan(self.rules, profile='intrusive', offline=True)
        semantic.assert_not_called()
        self.assertEqual(set(scan['anchors']), {a['id'] for a in self.vendor['anchors']})
        self.assertEqual(set(scan['probes']), {'ssh_environment', 'process_patterns', 'ports', 'hosts', 'telemetry_flags',
                                               'virtualization', 'dns_resolvers', 'root_certificates', 'macos_region_info', 'battery'})
        self.assertNotIn('semantic_exposure', scan)
        self.assertTrue(scan['behavior_rhythm']['found'])

    def test_shameless_counts_whitelisted_categories_without_leaking_text(self):
        with patch.object(engine.subprocess, 'check_output', return_value=''):
            scan = engine.run_scan(self.rules, profile='shameless', offline=True, claude_dir=self.projects)
        exposure = output.redact_scan(scan, self.rules)['semantic_exposure']
        self.assertEqual(exposure, dict(
            checked=True, window_days=30, sampled_files=2, sampled_user_messages=4, skipped_files=0, read_errors=2,
            cjk_message_ratio=0.75, cjk_ratio_band='medium',
            category_hits={'cn_region_city_refs': 1, 'cn_currency_payment_refs': 1, 'cn_dev_cloud_ecosystem': 1,
                           'cn_remote_proxy_terms': 1, 'cn_work_culture_refs': 1, 'cjk_code_comments': 1},
            exposure_level_hint='strong'))
        self.assertIn(engine._diag(engine.SEMANTIC_DIAGNOSTIC, 'read_error', 'io_error'), scan['collector_diagnostics'])
        self.assert_no_transcript_canaries(repr(scan))
        self.assert_no_transcript_canaries(json.dumps(exposure, ensure_ascii=False))

    def test_shameless_bands_hints_and_read_errors_are_honest(self):
        spec = self.vendor['semantic_audit']
        cases = [
            ([user('Nothing to see here, all English')], 0.0, 'none', 'minimal'),
            ([user('你好 world'), user('hello again'), user('third message in English')], 0.33, 'low', 'minimal'),
            ([user('你好'), user('hello')], 0.5, 'medium', 'moderate'),
            ([user('北京'), user('上海'), user('深圳'), user('广州')], 1.0, 'high', 'moderate'),
            ([], 0.0, 'none', 'no_samples'),
        ]
        for records, ratio, band, hint in cases:
            with self.subTest(records=len(records)):
                with tempfile.TemporaryDirectory() as scratch:
                    folder = Path(scratch) / 'project'
                    folder.mkdir()
                    (folder / TRANSCRIPT).write_text(
                        '\n'.join(json.dumps(r, ensure_ascii=False) for r in records) + '\n', encoding='utf-8')
                    diagnostics = []
                    result = engine.semantic_exposure(Path(scratch), spec, diagnostics)
                self.assertEqual((result['cjk_message_ratio'], result['cjk_ratio_band'], result['exposure_level_hint']), (ratio, band, hint))
                self.assertEqual(diagnostics, [])
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch) / 'project'
            folder.mkdir()
            (folder / TRANSCRIPT).write_bytes(b'\xff\xfe\x00binary')
            diagnostics = []
            result = engine.semantic_exposure(Path(scratch), spec, diagnostics)
            self.assertEqual((result['read_errors'], result['sampled_user_messages'], result['exposure_level_hint']), (1, 0, 'no_samples'))
            self.assertEqual(diagnostics, [engine._diag(engine.SEMANTIC_DIAGNOSTIC, 'read_error', 'io_error')])
            self.assertEqual(engine.semantic_exposure(Path(scratch) / 'missing', spec, []), dict(
                checked=True, window_days=30, sampled_files=0, sampled_user_messages=0, skipped_files=0, read_errors=0,
                category_hits=result['category_hits'], cjk_message_ratio=0.0, cjk_ratio_band='none', exposure_level_hint='no_samples'))

    def test_shameless_real_cli_outputs_never_contain_transcript_text(self):
        app = self.home / 'app'
        shutil.copytree(ROOT / 'scripts', app / 'scripts', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copytree(ROOT / 'rules', app / 'rules')
        shutil.copytree(ROOT / 'docs', app / 'docs')
        env = dict(os.environ, HOME=str(self.home), CLAUDE_CONFIG_DIR=str(self.home / '.claude'), CLOUDMIRROR_NO_STAR_PROMPT='1')
        report_path = self.home / 'shameless.html'
        child = subprocess.run([sys.executable, str(app / 'scripts/client_check.py'), '--scan', '--profile', 'shameless', '--offline',
                                '--claude-dir', str(self.projects), '--card', '--report-html', str(report_path)],
                               cwd=self.home, env=env, capture_output=True, encoding='utf-8', timeout=90)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('SEMANTIC-AUDIT-DEGRADED', child.stderr)
        self.assertNotIn('NETWORK-QC', child.stderr)
        document = report_path.read_text(encoding='utf-8')
        for text in (child.stdout, child.stderr):
            self.assert_no_transcript_canaries(text)
            self.assertFalse(re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text))
        # The offline HTML embeds the public keyword list itself, so only transcript-specific canaries apply.
        for value in (SECRET_PROMPT, PROJECT_DIR, TRANSCRIPT, 'broken.jsonl', '</script> 203', '203.0.113.9', '这是中文注释'):
            self.assertNotIn(value, document)
        self.assertIn('Profile: shameless', child.stdout)
        self.assertTrue(child.stdout.isascii(), 'the shareable ASCII card must stay pure ASCII')
        self.assertIn('Semantic exposure (local counts only): strong', child.stdout)
        self.assertEqual(json.loads(re.search(r'id="cloudmirror-report-data" type="application/json">(.*?)</script>',
                                              report_path.read_text(encoding='utf-8'), re.S)[1])['semantic_exposure']['read_errors'], 2)


class ConsoleEncodingTests(unittest.TestCase):
    def test_card_survives_a_cp1252_console_and_keeps_ascii(self):
        env = dict(os.environ, PYTHONIOENCODING='cp1252', CLOUDMIRROR_NO_STAR_PROMPT='1', CI='',
                   CLAUDE_CONFIG_DIR=str(self.tmp / '.claude'))
        env.pop('PYTHONUTF8', None)
        for extra in (['--card'], ['--profile', 'shameless', '--card']):
            with self.subTest(args=extra):
                child = subprocess.run([sys.executable, str(ROOT / 'scripts/client_check.py'), '--scan', '--offline', '--no-star-prompt', *extra],
                                       env=env, cwd=self.tmp, capture_output=True, timeout=90)
                self.assertEqual(child.returncode, 0, child.stderr.decode('utf-8', 'replace'))
                self.assertNotIn(b'Traceback', child.stderr)
                self.assertNotIn(b'UnicodeEncodeError', child.stderr)
                child.stdout.decode('utf-8')
                self.assertTrue(child.stdout.isascii() if '--card' in extra else True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)


class StarPromptTests(unittest.TestCase):
    def cli(self, answer='\n', *, tty=(True, True, True), argv=('--scan', '--offline'), env=None, gh='fake-gh', gh_result=0):
        stdin, stdout, stderr = io.StringIO(), io.StringIO(), io.StringIO()
        for stream, interactive in zip((stdin, stdout, stderr), tty):
            stream.isatty = lambda interactive=interactive: interactive
        raw = dict(captured_at_utc='2027-01-01T00:00:00Z', anchors={})
        payload = output.redact_scan(raw, engine.load_rules(ROOT / 'rules'))

        def read():
            self.assertEqual(json.loads(stdout.getvalue()), payload, 'stdout must be complete before asking')
            self.assertIn('[y/N]', stderr.getvalue())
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
              patch.object(engine, 'run_scan', return_value=raw) as run_scan,
              patch.object(client_check.shutil, 'which', return_value=gh) as which,
              patch.object(client_check.subprocess, 'run', return_value=Mock(returncode=gh_result), side_effect=error) as run,
              patch.object(client_check.webbrowser, 'open') as browser):
            self.assertEqual(client_check.main(), 0)
        self.assertEqual(json.loads(stdout.getvalue()), payload)
        return stderr.getvalue(), stdin.readline, which, run, browser, run_scan

    def test_star_silent_for_each_non_tty_and_opt_out(self):
        cases = [{'tty': tuple(j != i for j in range(3))} for i in range(3)]
        cases += [{'argv': ('--scan', '--offline', '--no-star-prompt')}, {'env': {'CI': ''}}, {'env': {'CLOUDMIRROR_NO_STAR_PROMPT': '1'}}]
        for case in cases:
            with self.subTest(case=case):
                text, read, which, run, browser, _ = self.cli(**case)
                self.assertEqual(text, '')
                for spy in (read, which, run, browser):
                    spy.assert_not_called()

    def test_default_scan_networks_unless_offline_and_passes_profile_through(self):
        cases = [(['--scan'], False, 'friendly'), (['--scan', '--network'], False, 'friendly'), (['--scan', '--offline'], True, 'friendly'),
                 (['--scan', '--offline', '--profile', 'shameless'], True, 'shameless')]
        for argv, offline, profile in cases:
            with self.subTest(argv=argv):
                text, *_, run = self.cli(argv=argv)
                self.assertEqual('NETWORK-QC' in text, not offline)
                self.assertEqual(run.call_args.kwargs, dict(profile=profile, offline=offline, claude_dir=None,
                                                            token_bill=False, plan_usd=None))

    def test_star_confirm_yes_exact_gh_command_and_no_browser(self):
        text, read, which, run, browser, _ = self.cli('y\n')
        self.assertIn('感谢', text)
        read.assert_called_once_with()
        which.assert_called_once_with('gh')
        run.assert_called_once_with(['fake-gh', 'api', '-X', 'PUT', '/user/starred/zlxlabs/cloud-mirror'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        browser.assert_not_called()

    def test_star_confirm_gh_failure_timeout_or_absence_opens_browser(self):
        for case in ({'gh_result': 1}, {'gh_result': subprocess.TimeoutExpired('gh', 8)}, {'gh': None}):
            with self.subTest(case=case):
                text, _, _, run, browser, _ = self.cli('yes\n', **case)
                browser.assert_called_once_with('https://github.com/zlxlabs/cloud-mirror')
                self.assertIn('https://github.com/zlxlabs/cloud-mirror', text)
                self.assertEqual(run.call_count, int('gh' not in case))

    def test_star_no_eof_or_interrupt_never_calls_external_tools(self):
        for answer in ('n\n', '\n', '', KeyboardInterrupt()):
            with self.subTest(answer=answer):
                text, read, _, run, browser, _ = self.cli(answer)
                self.assertTrue(text.endswith('[y/N] '))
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
