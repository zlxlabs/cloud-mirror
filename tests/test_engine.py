import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYNC = ROOT / 'scripts/sync_docs_data.py'
MIRRORS = ('docs/data.js', *(
    f'references/{name}.md' for name in (
        '01-claude-probes', '02-umber-finch-rules', '03-scoring-and-tiers', '04-cleanup-anchors',
    )
))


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


if __name__ == '__main__':
    unittest.main()
