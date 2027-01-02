import copy
import datetime as dt
import errno
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'scripts'))
from cloudmirror import engine
SYNC = ROOT / 'scripts/sync_docs_data.py'
MIRRORS = ('docs/data.js', *(
    f'references/{name}.md' for name in (
        '01-claude-probes', '02-umber-finch-rules', '03-scoring-and-tiers', '04-cleanup-anchors',
    )
))


class TokenBillLimitsTests(unittest.TestCase):
    def test_token_bill_does_not_deserialize_dialogue_values(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        secret = 'BODY_CANARY: "usage":{"output_tokens":999999999}'
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root)
            project = projects / 'local'
            project.mkdir()
            stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
            records = [
                dict(type='user', message=dict(content=secret)),
                dict(type='assistant', timestamp=stamp, requestId='r',
                     message=dict(id='m', model='claude-haiku-4-5', content=[dict(type='text', text=secret)],
                                  usage=dict(output_tokens=1_000_000))),
            ]
            (project / 'envelopes.jsonl').write_text('\n'.join(map(json.dumps, records)), encoding='utf-8')
            decode = json.loads

            def deny_prose(payload, *args, **kwargs):
                self.assertNotIn(b'BODY_CANARY', payload)
                return decode(payload, *args, **kwargs)

            with patch.object(engine.json, 'loads', side_effect=deny_prose):
                bill = engine.estimate_token_bill(projects, spec, 200, [])
            self.assertEqual(bill['estimated_api_usd'], 5.0)
            self.assertEqual(bill['deduped_responses'], 1)

    def test_only_recent_regular_top_level_files_within_budget_are_counted(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'example'
            nested = project / 'subagents'
            nested.mkdir(parents=True)
            stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
            prefix = dict(type='assistant', timestamp=stamp, requestId='req')

            def write(path, id_):
                path.write_text(json.dumps(dict(prefix, message=dict(id=id_, model='claude-haiku-4-5',
                                                                    usage=dict(input_tokens=1)))) + '\n', encoding='utf-8')

            write(nested / 'ignored.jsonl', 'nested')
            if os.name != 'nt':
                outside = Path(root) / 'outside.jsonl'
                write(outside, 'outside')
                (project / 'linked.jsonl').symlink_to(outside)
            oversized = project / 'oversized.jsonl'
            write(oversized, 'oversized')
            with oversized.open('ab') as stream:
                stream.write(b'\n' * (8 * 1024 * 1024))
            for i in range(120):
                path = project / f'{i}.jsonl'
                write(path, str(i))
                os.utime(path, (path.stat().st_atime, oversized.stat().st_mtime - 60))
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 100, diagnostics)
            self.assertEqual(result['deduped_responses'], 121)
            self.assertEqual((result['read_errors'], result['truncated_files']), (0, 0))
            self.assertAlmostEqual(result['estimated_api_usd'], 0.000121)
            self.assertEqual(diagnostics, [])

    def _assistant_line(self, stamp, mid, request_id='r', model='claude-opus-5-6', usage=None, extra=None):
        row = dict(type='assistant', timestamp=stamp, message=dict(
            id=mid, model=model, usage=usage if usage is not None else dict(input_tokens=1_000_000)))
        if request_id is not None:
            row['requestId'] = request_id
        if extra:
            row.update(extra)
        return json.dumps(row)

    def test_token_bill_counts_246_files_without_errors(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'bulk'
            project.mkdir(parents=True)
            for i in range(246):
                line = self._assistant_line(stamp, f'm{i}', f'r{i}', 'claude-haiku-4-5', dict(input_tokens=1_000))
                (project / f'{i:03d}.jsonl').write_text(line + '\n', encoding='utf-8')
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
            self.assertEqual(result['deduped_responses'], 246)
            self.assertEqual((result['read_errors'], result['truncated_files'], result['synthetic_ignored']), (0, 0, 0))
            self.assertAlmostEqual(result['estimated_api_usd'], 0.246)
            self.assertEqual(diagnostics, [])

    def test_token_bill_streams_large_file_start_middle_end(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        pad_line = json.dumps(dict(type='user', message=dict(content='x' * 65_000))) + '\n'
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'large'
            project.mkdir(parents=True)
            target = project / 'big.jsonl'
            with target.open('w', encoding='utf-8') as stream:
                stream.write(self._assistant_line(stamp, 'start', 'r1', 'claude-haiku-4-5', dict(input_tokens=1_000_000)) + '\n')
                for _ in range(75):
                    stream.write(pad_line)
                stream.write(self._assistant_line(stamp, 'mid', 'r2', 'claude-haiku-4-5', dict(input_tokens=1_000_000)) + '\n')
                for _ in range(75):
                    stream.write(pad_line)
                stream.write(self._assistant_line(stamp, 'end', 'r3', 'claude-haiku-4-5', dict(input_tokens=1_000_000)) + '\n')
            self.assertGreater(target.stat().st_size, 9 * 1024 * 1024)
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
            self.assertEqual(result['deduped_responses'], 3)
            self.assertEqual((result['read_errors'], result['truncated_files']), (0, 0))
            self.assertAlmostEqual(result['estimated_api_usd'], 3.0)
            self.assertEqual(diagnostics, [])

    def test_token_bill_ignores_synthetic_zero_usage_and_keeps_nonzero(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'syn'
            project.mkdir(parents=True)
            lines = [
                json.dumps(dict(type='assistant', message=dict(model='<synthetic>', usage=dict(input_tokens=0, output_tokens=0)))),
                self._assistant_line(stamp, 'syn1', 'rs1', '<synthetic>', dict(input_tokens=0, output_tokens=0)),
                self._assistant_line(stamp, 'syn2', 'rs2', '<synthetic>', dict(input_tokens=100, output_tokens=0)),
            ]
            (project / 'mix.jsonl').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
            self.assertEqual(result['synthetic_ignored'], 2)
            self.assertEqual(result['deduped_responses'], 1)
            self.assertEqual(result['unpriced_responses'], 1)
            self.assertEqual(result['read_errors'], 0)
            self.assertEqual(diagnostics, [])

    def test_token_bill_dedupes_missing_request_id_and_skips_zero_fragments(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        later = dt.datetime.now(dt.timezone.utc).isoformat()
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'noreq'
            project.mkdir(parents=True)
            lines = [
                self._assistant_line(stamp, 'm-only', None, 'claude-haiku-4-5', dict(input_tokens=1_000_000)),
                self._assistant_line(later, 'm-only', None, 'claude-haiku-4-5', dict(input_tokens=2_000_000)),
                json.dumps(dict(type='assistant', timestamp=stamp, message=dict(model='claude-haiku-4-5', usage=dict(input_tokens=0)))),
                self._assistant_line(stamp, 'm-ok', 'r-ok', 'claude-haiku-4-5', dict(input_tokens=1_000_000)),
            ]
            (project / 'noreq.jsonl').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
            self.assertEqual(result['deduped_responses'], 2)
            self.assertEqual(result['read_errors'], 0)
            self.assertAlmostEqual(result['estimated_api_usd'], 3.0)
            self.assertEqual(diagnostics, [])

    def test_token_bill_ignores_active_incomplete_tail_line(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'active'
            project.mkdir(parents=True)
            good = self._assistant_line(stamp, 'ok', 'r1', 'claude-haiku-4-5', dict(input_tokens=1_000_000))
            tail = '{"type":"assistant","timestamp":"2027-01-01T00:00:00Z","message":{"id":"wip","usage":{"in'
            (project / 'live.jsonl').write_text(good + '\n' + tail, encoding='utf-8')
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
            self.assertEqual(result['deduped_responses'], 1)
            self.assertEqual((result['read_errors'], result['truncated_files']), (0, 0))
            self.assertEqual(diagnostics, [])

    def test_token_bill_budget_truncation_and_overlong_line_do_not_trigger_degraded(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'cap'
            project.mkdir(parents=True)
            line1 = self._assistant_line(stamp, 'm1', 'r1', 'claude-haiku-4-5', dict(input_tokens=1_000_000)) + '\n'
            line2 = self._assistant_line(stamp, 'm2', 'r2', 'claude-haiku-4-5', dict(input_tokens=1_000_000)) + '\n'
            (project / 'a.jsonl').write_text(line1 + line2, encoding='utf-8')
            (project / 'b.jsonl').write_text(line1, encoding='utf-8')
            now_ts = (dt.datetime.now(dt.timezone.utc)).timestamp()
            os.utime(project / 'b.jsonl', (now_ts - 60, now_ts - 60))
            os.utime(project / 'a.jsonl', (now_ts - 1, now_ts - 1))
            for attr, limit, expected_trunc in (
                ('_BILL_MAX_FILES', 1, 1),
                ('_BILL_MAX_FILE_BYTES', 20, 2),
                ('_BILL_MAX_TOTAL_BYTES', 20, 2),
                ('_BILL_MAX_RESPONSES', 1, 2),
            ):
                with self.subTest(attr=attr), patch.object(engine, attr, limit):
                    diagnostics = []
                    result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
                    self.assertEqual(result['truncated_files'], expected_trunc)
                    self.assertEqual(result['read_errors'], 0)
                    self.assertEqual(diagnostics, [])
            # Overlong line is discarded in chunks without marking read_errors or TOKEN-BILL-DEGRADED.
            huge = json.dumps(dict(type='user', message=dict(content='y' * 2000))) + '\n'
            (project / 'b.jsonl').unlink()
            (project / 'a.jsonl').write_text(huge + line1, encoding='utf-8')
            with patch.object(engine, '_BILL_MAX_LINE_BYTES', 256):
                diagnostics = []
                result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
                self.assertEqual(result['deduped_responses'], 1)
                self.assertEqual(result['read_errors'], 0)
                self.assertEqual(diagnostics, [])

    def test_token_bill_corrupt_json_triggers_degraded(self):
        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['model_pricing']
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        with tempfile.TemporaryDirectory() as root:
            projects = Path(root) / 'projects'
            project = projects / 'bad'
            project.mkdir(parents=True)
            good = self._assistant_line(stamp, 'ok', 'r1', 'claude-haiku-4-5', dict(input_tokens=1_000_000))
            corrupt = '{"type":"assistant","message":{"usage":{"output_tokens":10}}, broken'
            (project / 'corrupt.jsonl').write_text(corrupt + '\n' + good + '\n', encoding='utf-8')
            diagnostics = []
            result = engine.estimate_token_bill(projects, spec, 200, diagnostics)
            self.assertEqual(result['deduped_responses'], 1)
            self.assertEqual(result['read_errors'], 1)
            self.assertEqual(diagnostics, [engine._diag(engine.TOKEN_BILL_DIAGNOSTIC, 'read_error', 'io_error')])


def run_sync(root, *args):
    return subprocess.run([sys.executable, str(SYNC), '--repo-root', str(root), *args], cwd=root,
                          capture_output=True, text=True, encoding='utf-8', timeout=10)


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


class RuleContractTests(unittest.TestCase):
    def test_checked_in_mirrors_and_evidence_catalog(self):
        result = run_sync(ROOT, '--check')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('2026-11-20', (ROOT / MIRRORS[1]).read_text(encoding='utf-8'))
        anthro = read_json(ROOT / 'rules/anthropic.json')
        self.assertEqual([r['id'] for r in anthro['rules']], ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'SIFT'])
        proc = anthro['probes']['process_patterns']
        self.assertEqual(len(proc['reversed_sample']), 54)
        self.assertEqual(sum(map(len, proc['reversed_sample'].values())), 106)
        self.assertIn('clash verge', proc['reversed_sample']['clash'])
        self.assertIn('wireshark', proc['local_extension']['reverse_and_mitm'])
        ports = anthro['probes']['ports']
        self.assertEqual(len(ports['reversed_sample']), 14)
        self.assertEqual({p for group in ports['reversed_sample'].values() for p in group}, {
            22, 1080, 1086, 3128, 3389, 4444, 4723, 5037, 5900, 5901, 6080, 7890, 7891, 7897,
            8317, 9222, 9515, 10808, 10809, 17890, 17891, 18960, 18965, 19198, 47810, 50325, 54345,
        })
        self.assertEqual({p for group in ports['local_extension'].values() for p in group}, {3000, 8080, 8888, 20170})
        self.assertEqual(anthro['probes']['dns_resolvers']['known_addresses']['tailscale'], ['100.100.100.100'])
        openai = read_json(ROOT / 'rules/openai.json')
        self.assertIsNone(openai['probes'])
        self.assertEqual({r['id'] for r in openai['policies']}, {'supported_regions', 'travel', 'payment'})
        self.assertEqual({r['evidence_level'] for r in openai['policies']}, {'A'})

    def test_frozen_redacted_reports(self):
        manifest = read_json(ROOT / 'rules/manifest.json')
        text = (ROOT / 'rules/report-schema.example.json').read_text(encoding='utf-8')
        reports = json.loads(text)
        self.assertEqual(reports.keys(), {'scan', 'diff'})
        for kind, report in reports.items():
            with self.subTest(kind=kind):
                self.assertEqual(report['schema'], f'cloud-mirror.{kind}.v3')
                self.assertEqual(report['redaction_mode'], 'strict_whitelist')
                self.assertEqual(report['tool_version'], '1.0.0')
                self.assertEqual(report['rules_version'], manifest['rules_version'])
                self.assertRegex(report['rules_version'], r'^\d{4}\.\d{2}\.\d+$')
                self.assertTrue(report['collector_diagnostics'])
                self.assertEqual(report['unobservable_server_boundary']['state'], 'not_observable')
                self.assertEqual(report['anchor_summary'].keys(), {'app_soft', 'os_hard', 'hw_hard', 'lan_anchor'})
        self.assertEqual(reports['scan']['scanned_at_utc'], reports['diff']['after_captured_at'])
        self.assertLess(reports['diff']['before_captured_at'], reports['diff']['after_captured_at'])
        self.assertIn({'anchor_id': 'default_gateway_router_mac', 'status': 'INCOMPARABLE', 'substatus': 'not_observed'},
                      reports['diff']['anchor_observations'])
        self.assertNotRegex(text, r'"(?:\w*_)?(?:digest|ip|username|hostname|path|detail|note|source)"\s*:')
        self.assertNotRegex(text, r'"(?:raw_)?summary"\s*:')
        self.assertNotRegex(text, r'(?i)(?:/home/|/Users/|[A-Z]:\\|\b(?:\d{1,3}\.){3}\d{1,3}\b|\bsha256:|\b[0-9a-f]{16,64}\b)')


class SyncProcessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        shutil.copytree(ROOT / 'rules', self.root / 'rules')
        for name in MIRRORS:
            dest = self.root / name
            dest.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, dest)

    def run_ok(self, *args):
        result = run_sync(self.root, *args)
        self.assertEqual(result.returncode, 0, result.stderr)

    def run_red(self, *args, message):
        result = run_sync(self.root, '--check', *args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('RULES-SYNC-DRIFT:', result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def change_json(self, name, change, directory='rules'):
        path = self.root / directory / name
        data = read_json(path)
        change(data)
        path.write_text(json.dumps(data, ensure_ascii=False) + '\n', encoding='utf-8')

    def test_one_byte_of_output_drift_in_each_mirror(self):
        self.run_ok('--check')
        for name in MIRRORS:
            with self.subTest(name=name):
                path = self.root / name
                good = path.read_bytes()
                offset = good.index(b'Generated' if name.endswith('.js') else b'2027.01.1')
                bad = good[:offset] + b'X' + good[offset + 1:]
                path.write_bytes(bad)
                self.run_red(message=path.name)
                self.assertEqual(path.read_bytes(), bad, '--check must not repair drift')
                self.run_ok('--write')
                self.assertEqual(path.read_bytes(), good)
        self.run_ok('--check')

    def test_real_producer_reads_alternate_rules_and_preserves_handwritten_bytes(self):
        alternate = self.root / 'alternate'
        shutil.copytree(self.root / 'rules', alternate)
        reference = self.root / MIRRORS[1]
        handwritten = '\n独立的手写内容。\n'.encode()
        reference.write_bytes(reference.read_bytes() + handwritten)
        probe = '内联 </script><tag>&\u2028\u2029 测试'
        self.change_json('anthropic.json', lambda d: d['surfaces'][0].update(scope_note=probe), directory='alternate')
        args = ('--rules-dir', str(alternate))
        self.run_red(*args, message='RULES-STALE-OUTPUT')
        self.run_ok('--write', *args)
        self.run_ok('--check', *args)
        rendered = {name: (self.root / name).read_bytes() for name in MIRRORS}
        self.assertIn(probe.encode(), rendered[MIRRORS[1]])
        self.assertTrue(rendered[MIRRORS[1]].endswith(handwritten))
        self.assertIn(br'\u003c/script\u003e\u003ctag\u003e\u0026\u2028\u2029', rendered['docs/data.js'])
        for literal in ('</script>', '<tag>', '\u2028', '\u2029'):
            self.assertFalse(literal.encode('utf-8') in rendered['docs/data.js'], f'unsafe literal: {literal!r}')
        self.run_ok('--write', *args)
        self.assertEqual(rendered, {name: (self.root / name).read_bytes() for name in MIRRORS})
        self.run_red(message='RULES-STALE-OUTPUT')

    def test_illegal_evidence_level_and_missing_required_key(self):
        self.change_json('anthropic.json', lambda d: d['rules'][0].update(evidence_level='E'))
        self.run_red(message='R1.evidence_level')
        self.change_json('anthropic.json', lambda d: d['rules'][0].update(evidence_level='B'))
        self.change_json('anthropic.json', lambda d: d['rules'][0].pop('scope_note'))
        self.run_red(message='anthropic.rules.scope_note')

    def test_share_qr_must_be_a_closed_square_module_matrix(self):
        path = self.root / 'rules/anthropic.json'
        original = path.read_bytes()
        good = read_json(path)['share_qr']
        self.assertEqual((good['size'], len(good['rows'])), (29, 29))
        self.assertIn('"size":29,"rows":["' + good['rows'][0] + '"', (self.root / 'docs/data.js').read_text(encoding='utf-8'))
        for name, change, message in (
            ('short_row', lambda d: d['share_qr']['rows'].__setitem__(3, '101'), 'share_qr.rows'),
            ('non_binary', lambda d: d['share_qr']['rows'].__setitem__(0, '2' * 29), 'share_qr.rows'),
            ('missing_rows', lambda d: d['share_qr'].pop('rows'), 'share_qr.rows'),
            ('extra_url', lambda d: d['share_qr'].update(url='https://example.invalid'), 'share_qr: unknown field'),
            ('even_size', lambda d: d['share_qr'].update(size=28), 'share_qr.size'),
        ):
            with self.subTest(name):
                path.write_bytes(original)
                self.change_json('anthropic.json', change)
                self.run_red(message=message)
        path.write_bytes(original)

    def test_invalid_json(self):
        path = self.root / 'rules/openai.json'
        for raw in ('{"not closed":', '{"probes": null, "probes": null}', '{"number": NaN}'):
            with self.subTest(raw=raw):
                path.write_text(raw, encoding='utf-8')
                self.run_red(message='RULES-JSON')

    def test_path_traversal(self):
        shutil.copyfile(self.root / 'rules/anthropic.json', self.root / 'anthropic.json')
        for path in ('../anthropic.json', r'..\anthropic.json', str(self.root / 'anthropic.json')):
            with self.subTest(path=path):
                self.change_json('manifest.json', lambda d: d['vendors'][0].update(path=path))
                self.run_red(message='RULES-PATH')

    def test_openai_probe_and_promotion_of_local_port_rejected(self):
        self.change_json('openai.json', lambda d: d.update(probes={'invented_probe': True}))
        self.run_red(message='openai.probes')
        self.change_json('openai.json', lambda d: d.update(probes=None))
        self.change_json('anthropic.json', lambda d: d['probes']['ports']['reversed_sample']['other'].append(8080))
        self.run_red(message='sample and local extension overlap')

    def test_sensitive_fields_and_sensitive_values_in_example_rejected(self):
        name = 'report-schema.example.json'
        for key, value in {
            'path': '/home/PRIVATE_USER_CANARY/.claude.json', 'username': 'PRIVATE_USER_CANARY',
            'hostname': 'private-host-canary.example', 'ip': '203.0.113.254', 'digest': 'sha256:dd589ac11a528ee1',
        }.items():
            with self.subTest(key=key):
                self.change_json(name, lambda d: d['diff']['anchor_observations'][0].update({key: value}))
                self.run_red(message='anchor_observations: unknown field')
                self.change_json(name, lambda d: d['diff']['anchor_observations'][0].pop(key))
        self.change_json(name, lambda d: d['scan']['collector_diagnostics'][0].update(error_class='private-host-canary.example'))
        self.run_red(message='error_class')

    def test_network_example_rejects_unknown_state_and_sensitive_values(self):
        name = 'report-schema.example.json'
        originals = read_json(self.root / 'rules' / name)
        for field, value in (('egress_country', '198.51.100.42'), ('ipv6_country', '2001:db8::42'),
                             ('network_type_hint', 'RAW_CANARY_ORG</script>'), ('proxy_env_set', 1)):
            with self.subTest(field=field):
                self.change_json(name, lambda d: d['scan']['network_quality'].update({field: value}))
                self.run_red(message='scan.network_quality')
                self.change_json(name, lambda d: d.update(originals))
        self.change_json(name, lambda d: d['diff'].update(network_quality=originals['scan']['network_quality']))
        self.run_red(message='diff: unknown field')

    def test_crlf_checked_out_mirrors_pass_check(self):
        # Windows git checkouts with core.autocrlf=true produce CRLF mirror files.
        for name in MIRRORS:
            path = self.root / name
            path.write_bytes(path.read_bytes().replace(b'\n', b'\r\n'))
        self.run_ok('--check')
        target = self.root / MIRRORS[0]
        target.write_bytes(target.read_bytes() + b'X')
        self.run_red(message='RULES-STALE-OUTPUT')


class NetworkTests(unittest.TestCase):
    spec = read_json(ROOT / 'rules/anthropic.json')['network_qc']
    hosts = spec['domains']
    edge = spec['neutral_edge']
    socket = engine.socket

    def scan(self, reply, env=None, ticks=None):
        diagnostics = []
        with (patch.dict(os.environ, env or {}, clear=True),
              patch.object(engine, '_network_request', side_effect=reply) as request,
              patch.object(engine, '_local_timezone', return_value='Europe/Paris'),
              patch.object(engine.time, 'monotonic', side_effect=ticks or [0, .2] * 4),
              patch.object(engine, 'ZoneInfo', return_value=dt.timezone.utc)):
            quality = engine._network(self.spec, 'linux', diagnostics)
        return quality, diagnostics, request.call_args_list

    def test_domain_matrix_country_mismatch_and_latency(self):
        statuses = [200, 401, 403, 429]
        countries = ['US', 'US', 'JP', 'US']

        def reply(host, path, proxy=None, family=self.socket.AF_UNSPEC, **_):
            if host == 'ipinfo.io':
                return 200, b'{"country":"US","org":"AS16509 Example Org","timezone":"America/New_York"}'
            index = self.hosts.index(host) if host in self.hosts else 0
            if path == '/':
                return statuses[index], b''
            return 200, f'loc={countries[index]}\r\ncolo=SJC\r\nip=198.51.100.42\n'.encode()

        quality, diagnostics, requests = self.scan(reply, ticks=[0, .499, 0, .5, 0, 1.99, 0, 2])
        self.assertEqual(quality['domain_route_consistent'], 'country_mismatch')
        self.assertEqual(quality['region_support'], 'unknown')
        self.assertIsNone(quality['egress_country'])
        self.assertEqual(quality['network_type_hint'], 'hosting_datacenter')
        self.assertEqual([row['http_state'] for row in quality['domains'].values()],
                         ['ok_2xx_3xx', 'auth_401', 'blocked_403', 'rate_limited_429'])
        self.assertEqual([row['latency'] for row in quality['domains'].values()],
                         ['lt_500ms', '500ms_to_2s', '500ms_to_2s', 'gte_2s'])
        self.assertEqual([row['country'] for row in quality['domains'].values()], countries)
        self.assertEqual({row['colo'] for row in quality['domains'].values()}, {'SJC'})
        self.assertEqual(requests[:8], [item for host in self.hosts for item in (
            call(host, '/', None, body=False), call(host, '/cdn-cgi/trace', None, self.socket.AF_UNSPEC))])
        self.assertEqual(requests[8:-1], [call(self.edge, '/cdn-cgi/trace', None, family)
                                          for family in (self.socket.AF_INET, self.socket.AF_INET6, self.socket.AF_UNSPEC)])
        self.assertEqual(requests[-1], call('ipinfo.io', '/json', None))
        self.assertEqual(diagnostics, [])
        # No Claude domain ever receives a forced-family or proxy-bypass request.
        for request in requests:
            if request.args[0] != self.edge:
                self.assertEqual(request.args[3:] or (self.socket.AF_UNSPEC,), (self.socket.AF_UNSPEC,))
        self.assertEqual(self.edge, 'cloudflare.com')
        self.assertNotIn(self.edge, self.hosts)

    def test_region_proxy_split_direct_families_and_metadata_backup(self):
        proxy = 'http://canaryuser:canarypass@proxy.example:8080'

        def reply(host, path, via=None, family=self.socket.AF_UNSPEC, **_):
            if host == 'ipinfo.io':
                return 'timeout', b''
            if host == 'ipwho.is':
                return 200, b'{"country_code":"CN","connection":{"asn":13335,"org":"Canary Org"},"timezone":{"id":"Asia/Shanghai"}}'
            if path == '/':
                return 503, b''
            # Both forced direct families are JP, but the terminal's proxy is in CN.
            return 200, b'loc=CN\ncolo=HKG\n' if via else b'loc=JP\ncolo=NRT\nip=2001:db8::42\n'

        quality, diagnostics, requests = self.scan(reply, {'HTTPS_PROXY': proxy})
        for field, value in dict(domain_route_consistent='consistent', region_support='unsupported',
                                 timezone_alignment='cross_region_diff', ipv4_state='observed', ipv6_state='observed',
                                 dual_stack_consistency='country_mismatch', proxy_route_consistency='proxied_split_country',
                                 proxy_env_set=True, ipv6_country='JP', direct_country='JP', network_type_hint='cdn_or_tunnel').items():
            self.assertEqual(quality[field], value, field)
        self.assertEqual({row['http_state'] for row in quality['domains'].values()}, {'server_5xx'})
        self.assertEqual(requests[-4:-2], [call(self.edge, '/cdn-cgi/trace', proxy, self.socket.AF_UNSPEC),
                                           call(self.edge, '/cdn-cgi/trace', None, self.socket.AF_UNSPEC)])
        self.assertEqual(requests[-2:], [call('ipinfo.io', '/json', proxy), call('ipwho.is', '/', proxy)])
        # With a proxy configured, every request to a Claude domain travels through it.
        self.assertTrue(all(request.args[2] == proxy for request in requests if request.args[0] in self.hosts))
        self.assertEqual([request.args[0] for request in requests if request.args[2] is None and request.args[0] not in self.hosts],
                         [self.edge, self.edge, self.edge])
        self.assertEqual(diagnostics, [])
        bypassed, _, requests = self.scan(reply, {'HTTPS_PROXY': proxy, 'NO_PROXY': '*'})
        self.assertEqual(bypassed['proxy_route_consistency'], 'direct_only')
        self.assertTrue(bypassed['proxy_env_set'])
        self.assertTrue(all(request.args[2] is None for request in requests))

    def test_loss_of_country_timeout_partial_and_single_stack(self):
        def reply(host, path, proxy=None, family=self.socket.AF_UNSPEC, **_):
            if host == self.edge and family == self.socket.AF_INET:
                return 200, b'loc=US\n'
            if host == self.hosts[0] and path == '/cdn-cgi/trace' and proxy:
                return 200, b'loc=US\n'
            if host == self.hosts[1] and path == '/cdn-cgi/trace':
                return 200, b'loc=JP\nloc=US\ncolo=CANARY\n'
            return ('timeout' if host in self.hosts[:2] or host == self.edge else 'network_error'), b''

        quality, diagnostics, _ = self.scan(reply, {'all_proxy': 'http://proxy.example:8080'})
        self.assertEqual(quality['domain_route_consistent'], 'partial')
        self.assertEqual(quality['region_support'], 'supported')
        self.assertEqual(quality['proxy_route_consistency'], 'direct_unreachable')
        self.assertEqual(quality['dual_stack_consistency'], 'ipv4_only')
        self.assertEqual(quality['ipv6_state'], 'timeout')
        self.assertEqual(quality['network_type_hint'], 'unknown')
        self.assertEqual(quality['timezone_alignment'], 'unknown')
        self.assertEqual(quality['domains'][self.hosts[1]], dict(http_state='timeout', latency='lt_500ms', country=None, colo=None))
        self.assertEqual(quality['domains'][self.hosts[2]]['http_state'], 'network_error')
        self.assertEqual(diagnostics, [engine._diag('NETWORK-QC-DEGRADED', 'read_error', 'timeout')])
        offline, diagnostics, _ = self.scan(lambda *_args, **_kwargs: ('network_error', b''))
        self.assertEqual(offline['domain_route_consistent'], 'unavailable')
        self.assertEqual(offline['dual_stack_consistency'], 'unknown')
        self.assertEqual(offline['region_support'], 'unknown')
        self.assertEqual(diagnostics, [engine._diag('NETWORK-QC-DEGRADED', 'read_error', 'io_error')])

    def test_partial_domain_failure_is_not_a_network_degradation(self):
        def reply(host, path, proxy=None, family=self.socket.AF_UNSPEC, **_):
            if host == 'ipinfo.io':
                return 200, b'{"country":"JP","org":"AS64500 Example Broadband"}'
            if host in unavailable:
                return 'timeout', b''
            return 200, b'loc=JP\n'

        unavailable = {self.hosts[0]}
        quality, diagnostics, _ = self.scan(reply)
        self.assertEqual(quality['domain_route_consistent'], 'partial')
        self.assertEqual(diagnostics, [])
        unavailable.update(self.hosts)
        quality, diagnostics, _ = self.scan(reply)
        self.assertEqual(quality['domain_route_consistent'], 'unavailable')
        self.assertEqual(diagnostics, [engine._diag('NETWORK-QC-DEGRADED', 'read_error', 'timeout')])

    def test_ipv6_only_same_country_proxy_and_restricted_subregions_stay_unknown(self):
        def reply(host, path, _via=None, family=self.socket.AF_UNSPEC, **_):
            if host == 'ipinfo.io':
                return 200, b'{"country":"UA","org":"AS64500 Example Broadband","timezone":"Europe/Kyiv"}'
            if family == self.socket.AF_INET:
                return 'network_error', b''
            if path == '/':
                return 302 if host == self.hosts[0] else 404, b''
            return 200, b'loc=UA\ncolo=WAW\n'

        quality, _, _ = self.scan(reply, {'https_proxy': 'http://proxy.example'})
        self.assertEqual(quality['dual_stack_consistency'], 'ipv6_only')
        self.assertEqual(quality['proxy_route_consistency'], 'proxied_same_country')
        self.assertEqual(quality['region_support'], 'unknown')
        self.assertEqual(quality['network_type_hint'], 'isp_or_residential_unverified')
        self.assertEqual(quality['domains'][self.hosts[0]]['http_state'], 'ok_2xx_3xx')
        self.assertEqual(quality['domains'][self.hosts[1]]['http_state'], 'other_http')

    def test_timezone_alignment_uses_offsets_without_claiming_geographic_match(self):
        offset = dt.datetime.now().astimezone().utcoffset()
        other = offset + dt.timedelta(hours=1)
        with (patch.object(engine, '_local_timezone', return_value=None),
              patch.object(engine, 'ZoneInfo', side_effect=[dt.timezone(offset), dt.timezone(other)])):
            self.assertEqual(engine._timezone_alignment('linux', 'Europe/Paris'), 'aligned')
            self.assertEqual(engine._timezone_alignment('linux', 'Europe/Paris'), 'offset_diff')
        with patch.object(engine, 'ZoneInfo', side_effect=engine.ZoneInfoNotFoundError('missing tzdata')):
            self.assertEqual(engine._timezone_alignment('windows', 'Europe/Paris'), 'unknown')

    def test_forced_family_socket_and_tls_sni_at_transport_boundary(self):
        conn, raw, context = MagicMock(), MagicMock(), MagicMock()
        response = conn.getresponse.return_value.__enter__.return_value
        response.status, response.read.return_value = 200, b'loc=JP\n'
        edge = self.edge
        for family, dest in ((self.socket.AF_INET, ('198.51.100.42', 443)),
                             (self.socket.AF_INET6, ('2001:db8::42', 443, 0, 0))):
            with (self.subTest(family=family), patch.object(engine.http.client, 'HTTPSConnection', return_value=conn),
                  patch.object(self.socket, 'getaddrinfo', return_value=[(family, self.socket.SOCK_STREAM, 6, '', dest)]) as dns,
                  patch.object(self.socket, 'socket', return_value=raw) as sock,
                  patch.object(engine.ssl, 'create_default_context', return_value=context)):
                self.assertEqual(engine._edge_trace(edge, family=family), ('observed', 'JP', None))
                dns.assert_called_once_with(edge, 443, family, self.socket.SOCK_STREAM)
                sock.assert_called_once_with(family, self.socket.SOCK_STREAM, 6)
                raw.connect.assert_called_with(dest)
                context.wrap_socket.assert_called_with(raw, server_hostname=edge)
                self.assertIs(conn.sock, context.wrap_socket.return_value)
                conn.request.assert_called_with('GET', '/cdn-cgi/trace', headers={'User-Agent': 'CloudMirror', 'Accept-Encoding': 'identity'})
        with patch.object(engine.http.client, 'HTTPSConnection', return_value=conn) as constructor:
            self.assertEqual(engine._network_request(self.hosts[0], '/', 'socks5://proxy.example'), ('network_error', b''))
            constructor.assert_not_called()
            self.assertEqual(engine._network_request(self.hosts[0], '/', 'http://user:pass@proxy.example:8080', body=False), (200, b''))
            constructor.assert_called_once_with('proxy.example', 8080, timeout=4)
            conn.set_tunnel.assert_called_once_with(self.hosts[0], 443, {'Proxy-Authorization': 'Basic dXNlcjpwYXNz'})
            self.assertNotIn('Proxy-Authorization', conn.request.call_args.kwargs['headers'])


class CollectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = engine.load_rules(ROOT / 'rules')

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        for mock in (patch.object(Path, 'home', return_value=self.home),
                     patch.dict(os.environ, {'CLAUDE_CONFIG_DIR': str(self.home / 'config')})):
            mock.start()
            self.addCleanup(mock.stop)

    def test_linux_arp_permission_is_not_absence_and_route_is_shared(self):
        def cmd(argv, **kwargs):
            self.assertEqual(argv, ['ip', '-4', 'route', 'show', 'default'])
            self.assertEqual(kwargs['timeout'], 3.0)
            return 'default via 192.0.2.1 dev eth0 metric 200\ndefault via 203.0.113.3 dev tun0 metric 10'

        def text(path):
            if str(path) == '/proc/net/arp':
                raise PermissionError(errno.EACCES, 'private')
            if str(path) == '/sys/class/net/tun0/address':
                return '12:34:56:ab:cd:ef'
            return real_text(path)

        real_text = engine._text
        with (patch.object(engine.platform, 'system', return_value='Linux'),
              patch.object(engine, '_text', side_effect=text),
              patch.object(engine.subprocess, 'check_output', side_effect=cmd) as command):
            snapshot = engine.collect_device_anchors(self.rules)
        command.assert_called_once()
        arp = snapshot['anchors'][engine.ARP]
        self.assertEqual((arp['state'], arp['source_id'], arp['digest']),
                         ('read_error', 'linux:default_gateway_arp', None))
        self.assertEqual(snapshot['anchors'][engine.NIC]['state'], 'present')
        self.assertIn({'collector_id': engine.ARP, 'state': 'read_error', 'error_class': 'permission_denied'},
                      snapshot['collector_diagnostics'])

    def test_linux_collects_all_probe_groups_and_distinguishes_sample_ports(self):
        spec = self.rules['vendors']['anthropic']['probes']
        all_ports = {port for partition in ('reversed_sample', 'local_extension')
                     for ports in spec['ports'][partition].values() for port in ports}
        tcp = 'TCP header\n' + '\n'.join(f'1: 7F000001:{p:04X} 00000000:0000 0A' for p in all_ports)
        tcp += '\n2: 7F000001:0016 00000000:0017 01'  # Outbound connection must not count.
        hosts = '\n'.join(f'198.51.100.4 {d[0]}' for d in spec['hosts'].values()) + '\n192.0.2.4 notanthropic.com'
        real_text = engine._text
        config = self.home / 'config'
        config.mkdir()
        (config / 'settings.json').write_text('{"env":{"DO_NOT_TRACK":" YeS ","DISABLE_ERROR_REPORTING":"0"}}')
        (config / '.claude.json').write_text('{"userID":"synthetic-user"}')
        sample = spec['process_patterns']['reversed_sample']
        extended = spec['process_patterns']['local_extension']
        process_names = '\n'.join(patterns[0] for patterns in (*sample.values(), *extended.values()))

        def text(path):
            values = {'/proc/net/tcp': tcp, '/proc/net/tcp6': '', '/proc/net/arp': 'IP address HW type Flags HW address Mask Device',
                      '/etc/hosts': hosts, '/etc/resolv.conf': 'nameserver 100.100.100.100\nnameserver 198.51.100.4\nnameserver 8.8.8.8\n',
                      '/proc/version': 'Linux WSL', '/sys/class/dmi/id/product_name': 'QEMU KVM'}
            if str(path) in values:
                return values[str(path)]
            return real_text(path)

        def cmd(argv, **kwargs):
            self.assertEqual(kwargs['timeout'], 3.0)
            return process_names if argv[0] == 'ps' else ''

        with (patch.object(engine.platform, 'system', return_value='Linux'),
              patch.object(engine, '_text', side_effect=text),
              patch.object(engine.subprocess, 'check_output', side_effect=cmd),
              patch.object(engine.urllib.request, 'urlopen', side_effect=AssertionError('unexpected network')),
              patch.dict(os.environ, {'SSH_CONNECTION': '198.51.100.4 192.0.2.4', 'DO_NOT_TRACK': '0'})):
            scan = engine.run_scan(self.rules, profile='intrusive', offline=True)
        self.assertEqual(scan['anchors'][engine.USER_ID]['source_id'], 'claude_json:config_dir')
        probes = scan['probes']
        ports = probes['ports']['value']
        for partition in ('reversed_sample', 'local_extension'):
            self.assertEqual(ports[partition], {name: sorted(values) for name, values in spec['ports'][partition].items()})
        self.assertEqual(probes['process_patterns']['value']['reversed_sample'].keys(), sample.keys())
        self.assertEqual(probes['process_patterns']['value']['local_extension'].keys(), extended.keys())
        self.assertEqual(probes['hosts']['value'], dict.fromkeys(spec['hosts'], 1))
        self.assertEqual(probes['dns_resolvers']['value'], {'tailscale': 1, 'private_network': 1, 'google': 1})
        self.assertIs(probes['ssh_environment']['value']['SSH_CONNECTION'], True)
        self.assertNotIn('198.51.100.4', repr(probes))
        tel = probes['telemetry_flags']['value']
        self.assertEqual(tel['settings'], {'DO_NOT_TRACK': True, 'DISABLE_ERROR_REPORTING': True})
        self.assertIs(tel['shell']['DO_NOT_TRACK'], False)
        self.assertIn('WSL', probes['virtualization']['value']['containers'])
        self.assertIn('KVM', probes['virtualization']['value']['hypervisor_vendors'])

    def test_linux_uuid_source_does_not_change_when_count_changes(self):
        disk = self.home / 'by-uuid'
        disk.mkdir()
        (disk / 'fs-uuid-one').touch()
        real_scandir = os.scandir

        def scandir(path):
            return real_scandir(disk if str(path) == '/dev/disk/by-uuid' else path)

        with (patch.object(engine.platform, 'system', return_value='Linux'),
              patch.object(engine.os, 'scandir', side_effect=scandir),
              patch.object(engine.subprocess, 'check_output', return_value='')):
            before = engine.collect_device_anchors(self.rules)
            (disk / 'fs-uuid-two').touch()
            after = engine.collect_device_anchors(self.rules)
        uuid = engine.FILESYSTEM
        self.assertEqual(before['anchors'][uuid]['source_id'], 'linux:/dev/disk/by-uuid')
        self.assertEqual(after['anchors'][uuid]['source_id'], 'linux:/dev/disk/by-uuid')
        path = self.home / 'before.json'
        path.write_text(json.dumps(before), encoding='utf-8')
        diff = engine.diff_snapshots(self.rules, path, after=after)
        self.assertEqual(diff['details'][uuid]['status'], 'CHANGED')

    def test_windows_uses_cim_and_netadapter_before_wmic(self):
        def cmd(argv, **kwargs):
            if argv[0] == 'reg':
                self.assertEqual(kwargs['timeout'], 3.0)
                return '\tMachineGuid    REG_SZ    local-guid'
            self.assertEqual(kwargs['timeout'], 8.0)
            self.assertEqual(argv[:4], ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command'])
            ps = argv[-1]
            if 'Win32_BIOS' in ps:
                self.assertIn('Get-CimInstance -ClassName Win32_ComputerSystemProduct', ps)
                return 'bios-value\nuuid-value'
            if 'Get-NetRoute' in ps:
                return '198.51.100.1\n5'
            if 'Get-NetAdapter -InterfaceIndex 5' in ps:
                return '12-34-56-AB-CD-EF'
            if 'Get-NetNeighbor -InterfaceIndex 5' in ps:
                self.assertIn("$_.IPAddress -eq '198.51.100.1'", ps)
                return '23-45-67-AB-CD-EF'
            return '    InstallLanguage    REG_SZ    0409'

        with (patch.object(engine.platform, 'system', return_value='Windows'),
              patch.object(engine.subprocess, 'check_output', side_effect=cmd)):
            records = engine.collect_device_anchors(self.rules)['anchors']
        self.assertEqual(records[engine.HARDWARE]['source_id'], 'windows:cim:bios+csproduct')
        self.assertEqual([records[key]['state'] for key in (engine.ARP, engine.NIC, engine.HARDWARE)], ['present'] * 3)
        self.assertNotEqual(records[engine.ARP]['digest'], records[engine.NIC]['digest'])

    def test_windows_legacy_and_dual_failure(self):
        def cmd(argv, **kwargs):
            if argv[0] == 'powershell.exe' or (argv[0] == 'wmic' and not available):
                raise FileNotFoundError(argv[0])
            if argv[0] == 'arp':
                return ('Interface: 198.51.100.8 --- 0x3\n 198.51.100.1 12-12-12-12-12-12 dynamic\n'
                        'Interface: 198.51.100.9 --- 0x5\n 198.51.100.1 12-34-45-56-78-89 dynamic')
            if argv[0] == 'reg':
                return 'MachineGuid REG_SZ id\nInstallLanguage REG_SZ 0409'
            if argv[2] == 'Win32_IP4RouteTable' and argv[1] == 'path':
                # Match the bytes emitted by WMIC; text mode would split each field into its own block.
                raw = (b'\r\r\n\r\r\nInterfaceIndex=3\r\r\nMetric1=25\r\r\nNextHop=198.51.100.2\r\r\n'
                       b'\r\r\n \r\r\nInterfaceIndex=5\r\r\nMetric1=3\r\r\nNextHop=198.51.100.1\r\r\n\r\r\n')
                return raw.replace(b'\r\r\n', b'\n\n').decode() if kwargs['text'] else raw
            return {'bios': 'SerialNumber=Bios1', 'csproduct': 'UUID=UUID1',
                    'Win32_NetworkAdapter': 'MACAddress=34-56-78-90-ab-cd'}[argv[2] if argv[1] == 'path' else argv[1]]

        with (patch.object(engine.platform, 'system', return_value='Windows'),
              patch.object(engine.subprocess, 'check_output', side_effect=cmd)):
            available = True
            records = engine.collect_device_anchors(self.rules)['anchors']
            self.assertEqual(records[engine.HARDWARE]['source_id'], 'windows:wmic:bios+csproduct')
            router_digest = hashlib.sha256(b'12:34:45:56:78:89').hexdigest()[:16]
            self.assertEqual(records[engine.ARP]['digest'], 'sha256:' + router_digest)
            self.assertEqual(records[engine.NIC]['state'], 'present')
            available = False
            snapshot = engine.collect_device_anchors(self.rules)
        for id_ in (engine.HARDWARE, engine.ARP, engine.NIC):
            self.assertEqual(snapshot['anchors'][id_]['state'], 'read_error')
            self.assertIn({'collector_id': id_, 'state': 'read_error', 'error_class': 'command_missing'},
                          snapshot['collector_diagnostics'])

    def test_windows_tasklist_csv_preferred_and_powershell_on_failure(self):
        tables = {'reversed_sample': {'example': ['example']}}
        tasklist = ['tasklist', '/FO', 'CSV', '/NH']
        task_output = ('"example,helper.exe","10","Console","1","3,000 K"\r\n'
                       '"ExAmPlE.EXE","20","Console","1","4,000 K"\r\n'
                       '"example.exe","30","Console","1","5,000 K"\r\n'
                       '"other.exe","40","example","1","6,000 K"\r\n')
        expected = {'reversed_sample': {'example': 1}}
        with patch.object(engine.subprocess, 'check_output', return_value=task_output) as cmd:
            self.assertEqual(engine._processes('windows', tables), expected)
            self.assertEqual(cmd.call_count, 1)
            self.assertEqual(cmd.call_args.args[0], tasklist)
            self.assertEqual(cmd.call_args.kwargs['timeout'], 3.0)
        for bad_output in (FileNotFoundError(), 'INFO: No tasks are running'):
            with (self.subTest(bad_output=bad_output),
                  patch.object(engine.subprocess, 'check_output', side_effect=[bad_output, 'example\nother']) as cmd):
                self.assertEqual(engine._processes('windows', tables), expected)
                self.assertEqual(cmd.call_count, 2)
                self.assertEqual(cmd.call_args_list[0].args[0], tasklist)
                self.assertEqual(cmd.call_args.args[0][0], 'powershell.exe')
                self.assertIn('Get-Process', cmd.call_args.args[0][-1])
                self.assertEqual(cmd.call_args.kwargs['timeout'], 8.0)

    def test_macos_region_info_battery_absence_and_capacity_loss(self):
        def cmd(argv, **kwargs):
            if argv == ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice']:
                return f'"IOPlatformUUID" = "uuid"\n"IOPlatformSerialNumber" = "serial"\n"region-info" = {region}'
            if argv == ['ioreg', '-a', '-r', '-c', 'AppleSmartBattery']:
                return plistlib.dumps(batteries).decode('ascii')
            return ''

        batteries = []
        region = '<4c4c2f4100>'
        with (patch.object(engine.platform, 'system', return_value='Darwin'),
              patch.object(engine.subprocess, 'check_output', side_effect=cmd),
              patch.object(engine, '_roots', return_value={'custom_trusted_root_count': 0})):
            scan = engine.run_scan(self.rules, profile='intrusive', offline=True)
            self.assertEqual(scan['probes']['macos_region_info']['value'], 'LL/A')
            self.assertEqual(scan['probes']['battery'], {'state': 'absent', 'value': None})
            self.assertEqual(scan['anchors'][engine.HARDWARE]['state'], 'present')
            batteries.append({'CycleCount': 404, 'ExternalConnected': False, 'AppleRawMaxCapacity': 4000, 'DesignCapacity': 5000})
            region = '<"LL/A">'
            second = engine.run_scan(self.rules, profile='intrusive', offline=True)
            self.assertEqual(second['probes']['macos_region_info']['value'], 'LL/A')
            battery = second['probes']['battery']['value'][0]
        self.assertEqual((battery['cycle_count'], battery['capacity_loss_percent'], battery['on_battery']), (404, 20, True))

    def test_custom_root_permission_is_reported(self):
        with (patch.object(engine.platform, 'system', return_value='Linux'),
              patch.object(engine.os, 'walk', side_effect=PermissionError(errno.EACCES, 'private'))):
            scan = engine.run_scan(self.rules, profile='intrusive', offline=True)
        self.assertEqual(scan['probes']['root_certificates']['state'], 'read_error')
        self.assertIn({'collector_id': 'root_certificates', 'state': 'read_error', 'error_class': 'permission_denied'},
                      scan['collector_diagnostics'])


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.rules = engine.load_rules(ROOT / 'rules')
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'snapshot.json'
        self.anchors = {a['id']: a for a in self.rules['vendors']['anthropic']['anchors']}

    def record(self, id_, state, source, digest='ab1234'):
        spec = self.anchors[id_]
        return dict(state=state, digest=digest if state == 'present' else None, source_id=source,
                    tier=spec['tier'], volatility=spec['volatility'])

    def compare(self, id_, before, after, before_schema=engine.SNAPSHOT_V3):
        self.path.write_text(json.dumps(dict(schema=before_schema, captured_at_utc='2027-01-01T00:00:00+00:00',
                                             anchors={id_: before})), encoding='utf-8')
        self.diff = engine.diff_snapshots(self.rules, self.path, after=dict(schema=engine.SNAPSHOT_V3,
                                                captured_at_utc='2027-01-01T00:01:00Z', anchors={id_: after}))
        return self.diff['details'][id_]

    def test_seven_steps_and_symmetric_cache(self):
        arb = engine.ARP
        cases = [
            (engine.NIC, 'read_error', 'present', True, True, 'INCOMPARABLE', None),
            (engine.NIC, 'present', 'unsupported', True, True, 'INCOMPARABLE', None),
            (engine.NIC, 'missing', 'present', True, True, 'INCOMPARABLE', None),
            (engine.NIC, 'absent', 'absent', True, True, 'INCOMPARABLE', None),
            (engine.NIC, 'present', 'absent', False, True, 'INCOMPARABLE', None),
            (engine.NIC, 'absent', 'present', False, True, 'INCOMPARABLE', None),
            (arb, 'present', 'absent', False, True, 'INCOMPARABLE', None),
            (arb, 'present', 'absent', True, True, 'INCOMPARABLE', 'not_observed'),
            (arb, 'absent', 'present', True, True, 'INCOMPARABLE', 'newly_observed_cache'),
            (engine.NIC, 'present', 'absent', True, True, 'CONFIRMED_REMOVED', None),
            (engine.NIC, 'absent', 'present', True, True, 'ADDED', None),
            (engine.NIC, 'present', 'present', False, True, 'INCOMPARABLE', None),
            (engine.NIC, 'present', 'present', True, True, 'UNCHANGED', None),
            (engine.NIC, 'present', 'present', True, False, 'CHANGED', None),
        ]
        for id_, b, a, same_source, same_digest, status, substatus in cases:
            with self.subTest(id_=id_, before=b, after=a, expected=(status, substatus)):
                source = self.anchors[id_]['canonical_sources']['linux'][0]
                other = source if same_source else self.anchors[id_]['canonical_sources']['darwin'][0]
                actual = self.compare(id_, self.record(id_, b, source),
                                      self.record(id_, a, other, 'ab1234' if same_digest else 'ab5678'))
                self.assertEqual((actual['status'], actual['substatus']), (status, substatus))

    def test_legacy_uuid_count_and_unknown_claude_source(self):
        for id_, old_source, source, status in (
            (engine.FILESYSTEM, '/dev/disk/by-uuid(3)', 'linux:/dev/disk/by-uuid', 'UNCHANGED'),
            (engine.USER_ID, 'claude.json:userID', 'claude_json:config_dir', 'INCOMPARABLE'),
        ):
            with self.subTest(id_=id_):
                record = self.compare(id_, dict(state='present', source=old_source, digest='sha256:ab1234'),
                                      self.record(id_, 'present', source), engine.SNAPSHOT_V2)
                self.assertEqual(record['status'], status)
                expected = 'claude_json:legacy_v2' if id_ == engine.USER_ID else source
                self.assertEqual(record['before']['source_id'], expected)
                self.assertEqual(record['before']['tier'], self.anchors[id_]['tier'])
                self.assertEqual(record['before']['volatility'], self.anchors[id_]['volatility'])

    def test_linux_v2_timezone_only_is_not_compared_to_v3_locale(self):
        id_ = 'timezone_and_locale'
        legacy = dict(schema=engine.SNAPSHOT_V2, os='Linux', captured_at_utc='2027-01-01T00:00:00Z', anchors={
                      id_: dict(state='present', source='os:tz+locale', digest='ab1234')})
        self.path.write_text(json.dumps(legacy), encoding='utf-8')
        after = dict(schema=engine.SNAPSHOT_V3, captured_at_utc='2027-01-01T00:01:00Z',
                     anchors={id_: self.record(id_, 'present', 'os:tz+locale')})
        record = engine.diff_snapshots(self.rules, self.path, after=after)['details'][id_]
        self.assertEqual(record['status'], 'INCOMPARABLE')
        self.assertEqual(record['before']['source_id'], 'linux:timezone_only:legacy_v2')

    def test_invalid_records_fail_closed_before_comparing_even_if_other_end_unavailable(self):
        good = self.record(engine.ARP, 'present', 'linux:default_gateway_arp')
        for malformed in (None, [], 'text', {}, dict(good, state='redacted'), dict(good, digest=''),
                          dict(good, digest='not hex'), dict(good, source_id=''),
                          dict(good, state='absent'), dict(good, tier='server'),
                          dict(good, volatility='persistent')):
            with self.subTest(malformed=malformed):
                for b, a in ((malformed, dict(good, state='read_error', digest=None)), (good, malformed)):
                    item = self.compare(engine.ARP, b, a)
                    self.assertEqual((item['status'], item['substatus']), ('INCOMPARABLE', 'invalid_anchor_record'))
                    self.assertEqual(engine.invalid_anchor_error(self.diff), 'INVALID-SNAPSHOT-ANCHOR')


if __name__ == '__main__':
    unittest.main()
