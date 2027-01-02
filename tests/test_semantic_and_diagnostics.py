import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'scripts'))

import install_skill
from cloudmirror import diagnostics, engine, sampler


CANARY_USER = 'CANARY_USER'
POSIX_CANARY_DIR = '/home/' + CANARY_USER
POSIX_CANARY_ENV = POSIX_CANARY_DIR + '/private/secret.env'
WIN_CANARY_ENV = 'C:' + '\\Users\\' + CANARY_USER + '\\secret.env'


def _user_record(content, *, is_meta=False):
    record = {'type': 'user', 'message': {'role': 'user', 'content': content}}
    if is_meta:
        record['isMeta'] = True
    return record


class RulesAndTruncationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = engine.load_rules(ROOT / 'rules')
        cls.spec = cls.rules['vendors']['anthropic']['semantic_audit']

    def test_byte_term_removed_and_markdown_heading_not_code_comment(self):
        categories = {c['id']: c for c in self.spec['categories']}
        self.assertNotIn('字节', categories['cn_dev_cloud_ecosystem']['terms'])
        comment_patterns = [re.compile(p) for p in categories['cjk_code_comments']['patterns']]
        for heading in ('# 这是一级标题', '## 二级标题', '### 三级标题', '正文\n# 另一段标题'):
            self.assertFalse(any(p.search(heading) for p in comment_patterns), heading)
        for comment in ('// 这是中文注释', '    # 缩进中文注释', 'x = 1 # 行内中文注释', '/* 中文注释 */', '<!-- 中文注释 -->'):
            self.assertTrue(any(p.search(comment) for p in comment_patterns), comment)

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / 'proj'
            project.mkdir()
            (project / 'a.jsonl').write_text(
                json.dumps(_user_record('缓冲区大小 1024 字节\n# 文档一级标题\n正文说明'), ensure_ascii=False) + '\n',
                encoding='utf-8',
            )
            result = engine.semantic_exposure(Path(tmp), self.spec, [])
        self.assertEqual(result['read_errors'], 0)
        self.assertEqual(result['category_hits']['cn_dev_cloud_ecosystem'], 0)
        self.assertEqual(result['category_hits']['cjk_code_comments'], 0)

    def test_semantic_exposure_survives_utf8_cut_across_multibyte_char(self):
        spec = dict(self.spec, max_file_bytes=200)
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / 'proj'
            project.mkdir()
            first = json.dumps(_user_record('第一条有效消息用于统计'), ensure_ascii=False) + '\n'
            # Pad so a 3-byte UTF-8 character straddles byte 200.
            pad_len = max(0, 199 - len((first + '{"type":"user","message":{"role":"user","content":"').encode('utf-8')))
            second = '{"type":"user","message":{"role":"user","content":"' + ('a' * pad_len) + '中文边界截断测试内容"}}\n'
            raw = (first + second).encode('utf-8')
            self.assertGreater(len(raw), 200)
            (project / 'cut.jsonl').write_bytes(raw)
            diagnostics_list = []
            result = engine.semantic_exposure(Path(tmp), spec, diagnostics_list)
        self.assertEqual(result['read_errors'], 0)
        self.assertEqual(result['sampled_user_messages'], 1)
        self.assertEqual(diagnostics_list, [])


class SamplerTests(unittest.TestCase):
    def test_scrub_text_wipes_all_secret_path_and_pii_canaries(self):
        canaries = [
            'sk-ant-api03-CANARYSECRET123456',
            'ghp_CANARYTOKEN1234567890',
            'gho_CANARYTOKEN1234567890',
            'ghu_CANARYTOKEN1234567890',
            'ghs_CANARYTOKEN1234567890',
            'ghr_CANARYTOKEN1234567890',
            'AKIAIOSFODNN7EXAMPLE',
            'AIzaSyCANARYGOOGLEKEY1234567890',
            'xoxb-123456789-CANARYSLACK',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.CANARYSIG12345',
            'supersecret_bearer_token_99',
            'canary_url_user:canary_url_pass',
            'MIIEvgIBADANBgkqhkiG9w0CANARYKEY',
            POSIX_CANARY_ENV,
            WIN_CANARY_ENV,
            '203.0.113.9',
            '2001:db8::1',
            'canary.user@example.com',
            '13812345678',
            'HIDDEN_SYSTEM_REMINDER',
            'HIDDEN_COMMAND_MSG',
            'HIDDEN_LOCAL_CMD',
        ]
        raw = (
            '<system-reminder>HIDDEN_SYSTEM_REMINDER</system-reminder>\n'
            '<command-message>HIDDEN_COMMAND_MSG</command-message>\n'
            '<local-command-stdout>HIDDEN_LOCAL_CMD</local-command-stdout>\n'
            'Check sk-ant-api03-CANARYSECRET123456 ghp_CANARYTOKEN1234567890 '
            'gho_CANARYTOKEN1234567890 ghu_CANARYTOKEN1234567890 '
            'ghs_CANARYTOKEN1234567890 ghr_CANARYTOKEN1234567890 '
            'AKIAIOSFODNN7EXAMPLE AIzaSyCANARYGOOGLEKEY1234567890 xoxb-123456789-CANARYSLACK '
            'Bearer supersecret_bearer_token_99 '
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.CANARYSIG12345 '
            'https://canary_url_user:canary_url_pass@example.com/api '
            '-----BEGIN RSA PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0CANARYKEY\n-----END RSA PRIVATE KEY-----\n'
            f'path1 {POSIX_CANARY_ENV} path2 {WIN_CANARY_ENV} '
            'ipv4 203.0.113.9 ipv6 2001:db8::1 mail canary.user@example.com phone 13812345678'
        )
        cleaned, has_cjk, has_code_cjk = sampler.scrub_text(raw)
        self.assertIsNotNone(cleaned)
        self.assertFalse(has_cjk)
        self.assertFalse(has_code_cjk)
        for canary in canaries:
            self.assertNotIn(canary, cleaned, canary)
        # Re-run on shorter snippets so placeholders aren't truncated past 220 chars.
        s1, _, _ = sampler.scrub_text(f'path {POSIX_CANARY_DIR}/a and ' + 'C:' + '\\Users\\' + CANARY_USER + '\\b')
        self.assertEqual(s1.count('[PATH]'), 2)
        s2, _, _ = sampler.scrub_text('ip 203.0.113.9 and 2001:db8::1 mail a@b.example tel 13812345678')
        self.assertIn('[IP]', s2)
        self.assertIn('[EMAIL]', s2)
        self.assertIn('[PHONE]', s2)
        self.assertEqual(s2.count('[IP]'), 2)
        s3, _, _ = sampler.scrub_text('https://u:p@example.com/x and sk-1234567890abcd')
        self.assertIn('://[SECRET]@', s3)
        self.assertNotIn('u:p', s3)
        self.assertNotIn('sk-1234567890abcd', s3)

    def test_scrub_text_wipes_crlf_unclosed_fences_kv_github_pat_paths_and_phones(self):
        # CRLF closed fence and unclosed ``` / ~~~ fences drop secrets safely.
        crlf_closed = '请帮我看这段：\r\n```python\r\n# 中文注释\r\nsecret = 1\r\n```\r\n收尾说明'
        cleaned, has_cjk, has_code_cjk = sampler.scrub_text(crlf_closed)
        self.assertTrue(has_cjk)
        self.assertTrue(has_code_cjk)
        self.assertIn('[CODE_BLOCK lines=2 has_cjk=1]', cleaned)
        self.assertIn('收尾说明', cleaned)
        self.assertNotIn('secret = 1', cleaned)

        for fence in ('```', '~~~'):
            with self.subTest(fence=fence):
                raw = f'检查一下前面的提示文本\r\n{fence}python\r\napi_key = "LEAK_IN_UNCLOSED"\r\nmore_secret = 42'
                out, _, _ = sampler.scrub_text(raw)
                self.assertIsNotNone(out)
                self.assertIn('检查一下前面的提示文本', out)
                self.assertNotIn('LEAK_IN_UNCLOSED', out)
                self.assertNotIn('more_secret', out)

        # Forward-slash Windows path, spaced Windows path, quoted POSIX spaced path.
        win_slash = 'C:' + '/Work/secret/file.py'
        win_spaced = 'C:' + '\\Program Files\\My App\\config.ini'
        win_spaced_x86 = 'C:' + '\\Program Files (x86)\\My App\\run.exe'
        posix_spaced = '/' + 'Users/' + CANARY_USER + '/My Project/a.txt'
        raw_paths = f'a {win_slash} b {win_spaced} c {win_spaced_x86} d "{posix_spaced}" end'
        out_paths, _, _ = sampler.scrub_text(raw_paths)
        for leak in (win_slash, win_spaced, win_spaced_x86, posix_spaced, CANARY_USER, 'Program Files'):
            self.assertNotIn(leak, out_paths, leak)
        self.assertEqual(out_paths.count('[PATH]'), 4)
        self.assertIn('end', out_paths)

        # Key-value secrets (case-insensitive) and github_pat_ tokens.
        kv_raw = (
            'Password=PASS_CANARY_1 passwd="PASS CANARY 2" PWD=\'PASS_CANARY_3\' '
            'client_secret=SEC_CANARY_4 token=TOK_CANARY_5 API_KEY=KEY_CANARY_6 '
            'github_pat_CANARYPAT1234567890'
        )
        out_kv, _, _ = sampler.scrub_text(kv_raw)
        for leak in (
            'PASS_CANARY_1', 'PASS CANARY 2', 'PASS_CANARY_3',
            'SEC_CANARY_4', 'TOK_CANARY_5', 'KEY_CANARY_6',
            'github_pat_CANARYPAT1234567890',
        ):
            self.assertNotIn(leak, out_kv, leak)
        self.assertEqual(out_kv.count('[SECRET]'), 7)

        # Separated Chinese mobile numbers.
        for phone in ('138 1234 5678', '138-1234-5678', '+86 138-1234-5678'):
            with self.subTest(phone=phone):
                out_phone, _, _ = sampler.scrub_text(f'请联系我 {phone} 谢谢配合')
                self.assertNotIn(phone, out_phone)
                self.assertNotIn('1234', out_phone)
                self.assertIn('[PHONE]', out_phone)

    def test_logical_message_aggregation_is_meta_and_timestamp_filtering(self):
        import datetime as dt

        now = dt.datetime.now(dt.timezone.utc)
        recent_ts = (now - dt.timedelta(days=2)).isoformat().replace('+00:00', 'Z')
        old_ts = (now - dt.timedelta(days=45)).isoformat().replace('+00:00', 'Z')

        spec = engine.load_rules(ROOT / 'rules')['vendors']['anthropic']['semantic_audit']
        with tempfile.TemporaryDirectory() as tmp:
            p_dir = Path(tmp) / 'proj'
            p_dir.mkdir()
            multi_block = {
                'type': 'user',
                'timestamp': recent_ts,
                'message': {
                    'role': 'user',
                    'content': [
                        {'type': 'text', 'text': 'First text block message alpha'},
                        {'type': 'text', 'text': 'Second text block message beta'},
                        {'type': 'text', 'text': 'Third text block message gamma'},
                    ],
                },
            }
            meta_rec = {
                'type': 'user',
                'isMeta': True,
                'timestamp': recent_ts,
                'message': {'role': 'user', 'content': 'META_RECORD_MUST_BE_EXCLUDED'},
            }
            old_rec = {
                'type': 'user',
                'timestamp': old_ts,
                'message': {'role': 'user', 'content': 'OLD_MESSAGE_MUST_BE_FILTERED'},
            }
            no_ts_rec = {
                'type': 'user',
                'message': {'role': 'user', 'content': 'Missing timestamp message kept transparently'},
            }
            (p_dir / 'a.jsonl').write_text(
                '\n'.join(json.dumps(r, ensure_ascii=False) for r in (multi_block, meta_rec, old_rec, no_ts_rec)) + '\n',
                encoding='utf-8',
            )
            sample_res = sampler.collect_semantic_samples(tmp, window_days=30)
            self.assertEqual(sample_res['coverage']['candidate_messages'], 2)
            self.assertEqual(sample_res['coverage']['returned_messages'], 2)
            self.assertEqual(sample_res['coverage']['skipped_old_messages'], 1)
            self.assertEqual(sample_res['coverage']['unknown_timestamp_messages'], 1)
            self.assertEqual(sample_res['coverage']['permission_denied'], 0)
            self.assertFalse(sample_res['coverage']['dir_missing'])
            joined_samples = json.dumps(sample_res, ensure_ascii=False)
            self.assertNotIn('META_RECORD_MUST_BE_EXCLUDED', joined_samples)
            self.assertNotIn('OLD_MESSAGE_MUST_BE_FILTERED', joined_samples)
            # Merged block contains all 3 segments inside a single returned sample.
            self.assertIn('First text block', joined_samples)
            self.assertIn('Second text block', joined_samples)

            # engine.semantic_exposure also excludes isMeta and counts multi-block record as 1 message.
            exp_res = engine.semantic_exposure(Path(tmp), spec, [])
            # multi_block (1) + old_rec (1, engine filters by file mtime) + no_ts_rec (1) = 3; meta_rec excluded!
            self.assertEqual(exp_res['sampled_user_messages'], 3)

            # 1 record with 3 blocks alone counts as 1 logical message (not 3).
            single_dir = Path(tmp) / 'single'
            single_proj = single_dir / 'p'
            single_proj.mkdir(parents=True)
            (single_proj / 'one.jsonl').write_text(
                json.dumps(multi_block, ensure_ascii=False) + '\n',
                encoding='utf-8',
            )
            self.assertEqual(engine.semantic_exposure(single_dir, spec, [])['sampled_user_messages'], 1)
            self.assertEqual(sampler.collect_semantic_samples(single_dir)['coverage']['candidate_messages'], 1)

    def test_scan_error_classification_and_tail_seek_alignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / 'does_not_exist'
            res_missing = sampler.collect_semantic_samples(missing)
            self.assertTrue(res_missing['coverage']['dir_missing'])
            self.assertEqual(res_missing['coverage']['permission_denied'], 0)
            self.assertEqual(res_missing['coverage']['read_errors'], 0)

            with patch.object(sampler.os, 'scandir', side_effect=PermissionError('denied')):
                res_denied = sampler.collect_semantic_samples(tmp)
            self.assertFalse(res_denied['coverage']['dir_missing'])
            self.assertEqual(res_denied['coverage']['permission_denied'], 1)
            self.assertEqual(res_denied['coverage']['read_errors'], 0)

            # Tail seek alignment: craft a file where offset = size - HALF_FILE_BYTES lands right after '\n'.
            proj = Path(tmp) / 'align_proj'
            proj.mkdir()
            half = sampler.HALF_FILE_BYTES
            prefix_line = json.dumps(_user_record('头部边界消息用于对齐测试'), ensure_ascii=False).encode('utf-8') + b'\n'
            # Pad prefix so total bytes before tail == half + 100 and ends with '\n'.
            before_tail_len = half + 100
            filler_len = before_tail_len - len(prefix_line) - 1
            filler = b'#' * filler_len + b'\n'
            # Exact line starting at offset == size - half.
            boundary_line = json.dumps(_user_record('精确行首对齐消息绝不能丢弃'), ensure_ascii=False).encode('utf-8') + b'\n'
            tail_pad = b' ' * (half - len(boundary_line))
            aligned_path = proj / 'aligned.jsonl'
            aligned_path.write_bytes(prefix_line + filler + boundary_line + tail_pad)
            self.assertEqual(aligned_path.stat().st_size - half, len(prefix_line + filler))
            lines = sampler._read_head_tail_lines(aligned_path)
            decoded_boundary = boundary_line.decode('utf-8').rstrip('\n')
            self.assertIn(decoded_boundary, lines)

            # Shift by +1 byte so offset lands mid-line: partial first line must be dropped.
            shifted_path = proj / 'shifted.jsonl'
            shifted_path.write_bytes(prefix_line + filler + boundary_line + tail_pad + b'x')
            shifted_lines = sampler._read_head_tail_lines(shifted_path)
            self.assertNotIn(decoded_boundary, shifted_lines)

    def test_code_block_log_collapse_short_dedup_and_truncation(self):
        fence_msg = '请帮我看下这段代码：\n```python\n# 中文注释\nx = 1\ny = 2\n```'
        cleaned, has_cjk, has_code_cjk = sampler.scrub_text(fence_msg)
        self.assertTrue(has_cjk)
        self.assertTrue(has_code_cjk)
        self.assertIn('[CODE_BLOCK lines=3 has_cjk=1]', cleaned)

        en_fence = 'Please inspect this block:\n```js\nconst a = 1;\n```'
        cleaned_en, _, has_code_cjk_en = sampler.scrub_text(en_fence)
        self.assertFalse(has_code_cjk_en)
        self.assertIn('[CODE_BLOCK lines=1 has_cjk=0]', cleaned_en)

        log_msg = (
            '启动报错了：\n'
            'Traceback (most recent call last):\n'
            '  File "a.py", line 1, in <module>\n'
            '  File "b.py", line 2, in run\n'
            '  File "c.py", line 3, in go\n'
            'RuntimeError: boom\n'
            '怎么修复？'
        )
        cleaned_log, _, _ = sampler.scrub_text(log_msg)
        self.assertIn('[LOG_OMITTED]', cleaned_log)
        self.assertNotIn('RuntimeError: boom', cleaned_log)

        short_cleaned, _, _ = sampler.scrub_text('好的谢谢')
        self.assertIsNone(short_cleaned)

        long_cleaned, _, _ = sampler.scrub_text('Long text message ' + ('x' * 500))
        self.assertEqual(len(long_cleaned), sampler.MAX_TEXT_CHARS)

    def test_round_robin_stratification_limits_and_anonymous_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            now = time.time()
            real_names = []
            # Create 12 projects; only top 10 newest should be sampled.
            for p_idx in range(12):
                p_name = f'SECRET_PROJECT_{p_idx:02d}'
                real_names.append(p_name)
                p_dir = root / p_name
                p_dir.mkdir()
                for f_idx in range(4):
                    f_name = f'SECRET_FILE_{p_idx:02d}_{f_idx}.jsonl'
                    real_names.append(f_name)
                    records = [
                        _user_record([
                            {'type': 'tool_result', 'content': 'SHOULD_SKIP_TOOL_RESULT'},
                            {'type': 'text', 'text': f'Project {p_idx:02d} file {f_idx} unique message alpha {m_idx}'},
                        ])
                        for m_idx in range(5)
                    ]
                    records.append(_user_record('META_SHOULD_BE_SKIPPED', is_meta=True))
                    records.append({'type': 'assistant', 'message': {'role': 'assistant', 'content': 'ASSISTANT_SKIP'}})
                    # Duplicate first-40-char prefix within file must be dropped.
                    records.append(_user_record('Duplicate prefix value for testing check 111111111'))
                    records.append(_user_record('Duplicate prefix value for testing check 222222222'))
                    path = p_dir / f_name
                    path.write_text('\n'.join(json.dumps(r, ensure_ascii=False) for r in records) + '\n', encoding='utf-8')
                    ts = now - p_idx * 3600 - f_idx * 60
                    os.utime(path, (ts, ts))

            # Add symlink and FIFO (POSIX only) to ensure O_NOFOLLOW + S_ISREG skip them safely.
            target = root / 'SECRET_PROJECT_00' / 'SECRET_FILE_00_0.jsonl'
            (root / 'SECRET_PROJECT_00' / 'symlink.jsonl').symlink_to(target)
            if hasattr(os, 'mkfifo'):
                os.mkfifo(root / 'SECRET_PROJECT_00' / 'pipe.jsonl')

            result = sampler.collect_semantic_samples(root)
            serialized = json.dumps(result, ensure_ascii=False)
            self.assertEqual(result['schema'], 'cloud-mirror.semantic-sample.v1')
            self.assertEqual(result['redaction_mode'], 'agent_local_only_do_not_share')
            self.assertIs(result['do_not_share'], True)
            self.assertEqual(result['coverage']['total_recent_projects'], 12)
            self.assertEqual(result['coverage']['sampled_projects'], 10)
            self.assertLessEqual(result['coverage']['returned_messages'], 48)
            self.assertLessEqual(result['coverage']['returned_chars'], 10_000)
            self.assertTrue(result['coverage']['truncated_by_budget'])
            # No real dir or file names, no skipped meta/tool/assistant text.
            for secret in (*real_names, 'SHOULD_SKIP_TOOL_RESULT', 'META_SHOULD_BE_SKIPPED', 'ASSISTANT_SKIP'):
                self.assertNotIn(secret, serialized)
            # Every sampled project uses anonymous P01..P10 and every project is represented.
            seen_projects = {item['project'] for item in result['samples']}
            self.assertEqual(seen_projects, {f'P{i:02d}' for i in range(1, 11)})
            # Each project is capped at <= 6 samples.
            for project_id in seen_projects:
                count = sum(1 for item in result['samples'] if item['project'] == project_id)
                self.assertLessEqual(count, 6)
            # Stratified buckets are all represented.
            seen_buckets = {item['age_bucket'] for item in result['samples']}
            self.assertEqual(seen_buckets, {'newest', 'middle', 'oldest'})
            # Wait: verify FIFO was not read as a regular file and did not hang.

    def test_char_budget_limit_and_head_tail_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_dir = root / 'proj_big'
            p_dir.mkdir()
            # Build a > 600KB file with Chinese lines near head and tail, and noise in middle.
            head_line = json.dumps(_user_record('头部中文采样测试消息第一条需要保留'), ensure_ascii=False) + '\n'
            tail_line = json.dumps(_user_record('尾部中文采样测试消息最后一条也要保留'), ensure_ascii=False) + '\n'
            filler = (json.dumps({'type': 'assistant', 'message': {'role': 'assistant', 'content': '中' * 300}}, ensure_ascii=False) + '\n')
            middle = filler * 600
            big_path = p_dir / 'big.jsonl'
            big_path.write_text(head_line + middle + tail_line, encoding='utf-8')
            self.assertGreater(big_path.stat().st_size, 520_000)
            result = sampler.collect_semantic_samples(root)
            self.assertEqual(result['coverage']['read_errors'], 0)
            texts = [item['text'] for item in result['samples']]
            self.assertTrue(any('头部中文采样测试消息' in t for t in texts))
            self.assertTrue(any('尾部中文采样测试消息' in t for t in texts))

        # Test 10,000 char budget triggers before 48 messages when each message is 220 chars.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for p_idx in range(10):
                p_dir = root / f'p{p_idx}'
                p_dir.mkdir()
                lines = []
                for f_idx in range(3):
                    msgs = [
                        _user_record(f'Unique-{p_idx}-{f_idx}-{m}-' + ('Z' * 230))
                        for m in range(2)
                    ]
                    path = p_dir / f'f{f_idx}.jsonl'
                    path.write_text('\n'.join(json.dumps(r) for r in msgs) + '\n', encoding='utf-8')
            result = sampler.collect_semantic_samples(root)
            self.assertLessEqual(result['coverage']['returned_chars'], 10_000)
            self.assertLess(result['coverage']['returned_messages'], 48)
            self.assertTrue(result['coverage']['truncated_by_budget'])


class DiagnosticsTests(unittest.TestCase):
    def _copy_app(self, dest):
        shutil.copytree(ROOT / 'scripts', dest / 'scripts', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copytree(ROOT / 'rules', dest / 'rules')
        shutil.copytree(ROOT / 'docs', dest / 'docs')
        shutil.copyfile(ROOT / 'VERSION', dest / 'VERSION')

    def test_bug_report_survives_missing_version_and_corrupt_or_missing_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / 'app'
            self._copy_app(app)
            (app / 'VERSION').unlink()
            (app / 'rules' / 'anthropic.json').unlink()
            child = subprocess.run(
                [sys.executable, str(app / 'scripts/client_check.py'), '--bug-report', '--no-star-prompt',
                 '--failed-cmd', '--scan --claude-dir ' + POSIX_CANARY_DIR + '/secret', '--error-code', 'RULES-MISSING'],
                cwd=app, capture_output=True, encoding='utf-8', timeout=30,
            )
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertNotIn('CANARY', child.stdout)
            self.assertIn('tool_version: `missing`', child.stdout)
            self.assertIn('rules_ok: false', child.stdout)
            self.assertIn('--scan --claude-dir <ARG>', child.stdout)
            url = next(line for line in child.stdout.splitlines() if line.startswith('https://'))
            self.assertLessEqual(len(url), 2000)
            self.assertTrue(url.isascii())

            # Corrupt JSON must also return exit 0 with rules_ok: false.
            (app / 'rules' / 'anthropic.json').write_text('{bad json', encoding='utf-8')
            data = diagnostics.collect_diagnostics(app, app / 'rules')
            self.assertFalse(data['assets_ok']['rules'])
            self.assertEqual(data['tool_version'], 'missing')

    def test_proxy_scheme_hostname_exclusion_error_code_and_url_fallback(self):
        cases = [
            ({}, False, 'none', False, False),
            ({'HTTP_PROXY': 'http://u:p@secret-host:8080'}, True, 'http', False, False),
            ({'HTTPS_PROXY': 'https://u:p@secret-host:8443', 'NO_PROXY': 'localhost'}, True, 'https', True, True),
            ({'ALL_PROXY': 'socks5h://u:p@secret-host:1080'}, True, 'socks', True, False),
            ({'HTTPS_PROXY': 'ftp://secret-host:21'}, True, 'other', True, False),
        ]
        for env_map, present, scheme, https_active, no_proxy in cases:
            with self.subTest(scheme=scheme):
                with patch.dict(os.environ, env_map, clear=True), \
                     patch('platform.node', return_value='CANARY-HOSTNAME-XYZ'), \
                     patch('socket.gethostname', side_effect=AssertionError('socket.gethostname must not be called')):
                    report = diagnostics.render_bug_report(ROOT, ROOT / 'rules', error_code='sk-canary-SECRET99999')
                    data = diagnostics.collect_diagnostics(ROOT, ROOT / 'rules', error_code='sk-canary-SECRET99999')
                self.assertNotIn('secret-host', report)
                self.assertNotIn('u:p', report)
                self.assertNotIn('CANARY-HOSTNAME-XYZ', report)
                self.assertNotIn('sk-canary-SECRET99999', report)
                self.assertEqual(data['proxy_env_present'], present)
                self.assertEqual(data['proxy_scheme'], scheme)
                self.assertEqual(data['https_proxy_active'], https_active)
                self.assertEqual(data['no_proxy_set'], no_proxy)
                self.assertEqual(data['error_code'], 'invalid')

        self.assertEqual(diagnostics.sanitize_error_code('RULES-MISSING'), 'RULES-MISSING')
        self.assertEqual(diagnostics.sanitize_error_code('LOCAL-IO-ERROR:write_html:PermissionError'),
                         'LOCAL-IO-ERROR:write_html:PermissionError')
        for error_code in ('HTML-ASSET-UNREADABLE', 'HTML-ASSET-UNSAFE', 'HTML-ASSET-TEMPLATE', 'OUTPUT-SYMLINK',
                           'OUTPUT-NOT-REGULAR', 'OUTPUT-PERMISSIONS', 'INTERNAL-ERROR', 'INTERNAL-ERROR:scan:ValueError'):
            with self.subTest(error_code=error_code):
                self.assertEqual(diagnostics.sanitize_error_code(error_code), error_code)
        self.assertEqual(diagnostics.sanitize_error_code('LOCAL-IO-ERROR: write_html:PermissionError'),
                         'LOCAL-IO-ERROR:write_html:PermissionError')
        self.assertEqual(diagnostics.sanitize_error_code('INTERNAL-ERROR:scan:/private/path'), 'invalid')
        self.assertEqual(diagnostics.sanitize_failed_cmd('--agent --no-open --report-html /private/path'),
                         '--agent --no-open --report-html <ARG>')
        self.assertEqual(diagnostics.sanitize_error_code('sk-ant-api03-LEAK123456'), 'invalid')

        # Long failed command keeps compact prefill URL well under 1500 chars.
        long_cmd = ' '.join(['--scan', '--profile', 'shameless', '--claude-dir', POSIX_CANARY_DIR + '/secret',
                             '--report-html', 'cloudmirror-local-20270102-120000.html', '--token-bill', '--plan-usd', '20',
                             '--no-star-prompt', '--include-digests', '--offline', '--force', '--card'])
        full_data = diagnostics.collect_diagnostics(ROOT, ROOT / 'rules', error_code='OUTPUT-EXISTS', failed_cmd=long_cmd)
        compact_url, truncated = diagnostics.build_issue_url(full_data, diagnostics.format_markdown(full_data))
        self.assertFalse(truncated)
        self.assertLess(len(compact_url), 1500)
        self.assertLessEqual(len(compact_url), 1400)
        self.assertTrue(compact_url.isascii())
        self.assertNotIn('CANARY', compact_url)

        huge_md = 'X' * 3000
        url, truncated = diagnostics.build_issue_url({'error_code': 'E1'}, huge_md)
        self.assertTrue(truncated)
        self.assertEqual(url, 'https://github.com/zlxlabs/cloud-mirror/issues/new?template=bug-report.yml')
        self.assertLessEqual(len(url), 2000)

    def test_assets_ok_always_lists_required_assets_and_marks_missing_false(self):
        required = (
            'rules/anthropic.json',
            'docs/data.js',
            'docs/receipt.js',
            'docs/report.html',
            'docs/app.js',
            'docs/memes/check_under.webp',
            'docs/memes/check_over.webp',
            'docs/memes/steady_under.webp',
            'docs/memes/steady_over.webp',
        )
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / 'app'
            self._copy_app(app)
            ok_data = diagnostics.collect_diagnostics(app, app / 'rules')
            for rel in required:
                self.assertIn(rel, ok_data['assets_ok'])
                self.assertTrue(ok_data['assets_ok'][rel], rel)
            self.assertTrue(ok_data['assets_ok']['memes'])

            (app / 'docs' / 'receipt.js').unlink()
            (app / 'docs' / 'memes' / 'check_over.webp').unlink()
            missing_data = diagnostics.collect_diagnostics(app, app / 'rules')
            for rel in required:
                self.assertIn(rel, missing_data['assets_ok'])
            self.assertFalse(missing_data['assets_ok']['docs/receipt.js'])
            self.assertFalse(missing_data['assets_ok']['docs/memes/check_over.webp'])
            self.assertTrue(missing_data['assets_ok']['docs/memes/check_under.webp'])
            self.assertFalse(missing_data['assets_ok']['memes'])

    def test_windows_branch_avoids_platform_uname_and_socket_gethostname(self):
        from types import SimpleNamespace

        blocked = AssertionError('must not invoke platform uname/release/machine/system/version or socket.gethostname')
        cases = [
            ({'PROCESSOR_ARCHITECTURE': 'AMD64'}, SimpleNamespace(major=10, minor=0, build=26100), '11', 'x86_64'),
            ({'PROCESSOR_ARCHITECTURE': 'x86', 'PROCESSOR_ARCHITEW6432': 'ARM64'}, SimpleNamespace(major=10, minor=0, build=19045), '10', 'arm64'),
            ({'PROCESSOR_ARCHITECTURE': 'x86'}, SimpleNamespace(major=6, minor=3, build=9600), '6', 'x86'),
        ]
        for env_map, fake_ver, expected_rel, expected_arch in cases:
            with self.subTest(expected_rel=expected_rel, expected_arch=expected_arch):
                with patch.object(diagnostics.sys, 'platform', 'win32'), \
                     patch.object(diagnostics.sys, 'getwindowsversion', return_value=fake_ver, create=True), \
                     patch.dict(os.environ, env_map, clear=True), \
                     patch('platform.uname', side_effect=blocked), \
                     patch('platform.release', side_effect=blocked), \
                     patch('platform.machine', side_effect=blocked), \
                     patch('platform.system', side_effect=blocked), \
                     patch('platform.version', side_effect=blocked), \
                     patch('socket.gethostname', side_effect=blocked):
                    data = diagnostics.collect_diagnostics(ROOT, ROOT / 'rules')
                self.assertEqual(data['os'], 'windows')
                self.assertEqual(data['os_release_short'], expected_rel)
                self.assertEqual(data['arch'], expected_arch)

        with patch.object(diagnostics.sys, 'platform', 'win32'), \
             patch.object(diagnostics.sys, 'getwindowsversion', return_value=SimpleNamespace(major=10, minor=0, build=22000), create=True), \
             patch.dict(os.environ, {}, clear=True), \
             patch('platform.uname', side_effect=blocked), \
             patch('platform.release', side_effect=blocked), \
             patch('platform.machine', side_effect=blocked), \
             patch('socket.gethostname', side_effect=blocked):
            data = diagnostics.collect_diagnostics(ROOT, ROOT / 'rules')
        self.assertIn(data['arch'], ('32bit', '64bit'))


class CLIIsolationAndBoundaryTests(unittest.TestCase):
    def _run_with_audit_hook(self, argv, env=None):
        driver = r'''
import os, runpy, sys
violations = []
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
def hook(event, args):
    if event.startswith('socket.'):
        violations.append(('socket', event))
    elif event == 'open':
        mode = args[1] if len(args) > 1 else ''
        flags = args[2] if len(args) > 2 else 0
        if isinstance(mode, str) and any(ch in mode for ch in ('w', 'a', 'x', '+')):
            violations.append(('open_write', mode))
        elif isinstance(flags, int) and (flags & WRITE_FLAGS):
            violations.append(('open_flags', flags))
sys.addaudithook(hook)
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
try:
    runpy.run_path(sys.argv[0], run_name='__main__')
except SystemExit as exc:
    code = exc.code if isinstance(exc.code, int) else 1
else:
    code = 0
if violations:
    sys.stderr.write('AUDIT-VIOLATIONS: ' + repr(violations) + '\n')
    raise SystemExit(99)
raise SystemExit(code)
'''
        merged_env = dict(os.environ, CLOUDMIRROR_NO_STAR_PROMPT='1')
        if env:
            merged_env.update(env)
        return subprocess.run(
            [sys.executable, '-c', driver, str(ROOT / 'scripts/client_check.py'), *argv],
            cwd=ROOT, env=merged_env, capture_output=True, timeout=30,
        )

    def test_semantic_sample_and_bug_report_zero_network_zero_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_dir = Path(tmp) / 'SECRET_PROJ_DIR'
            p_dir.mkdir()
            (p_dir / 'SECRET_FILE.jsonl').write_text(
                json.dumps(_user_record(f'这是用来测试 sk-1234567890abcd 和 {POSIX_CANARY_DIR}/x 的中文消息'), ensure_ascii=False) + '\n',
                encoding='utf-8',
            )
            sample_proc = self._run_with_audit_hook(
                ['--semantic-sample', '--no-star-prompt', '--claude-dir', str(tmp)]
            )
            self.assertEqual(sample_proc.returncode, 0, sample_proc.stderr.decode('utf-8', 'replace'))
            stderr_text = sample_proc.stderr.decode('utf-8')
            stdout_text = sample_proc.stdout.decode('utf-8')
            self.assertIn(sampler.LOCAL_ONLY_WARNING, stderr_text)
            self.assertNotIn('AUDIT-VIOLATIONS', stderr_text)
            for canary in ('SECRET_PROJ_DIR', 'SECRET_FILE', 'sk-1234567890abcd', POSIX_CANARY_DIR + '/x'):
                self.assertNotIn(canary, stdout_text)
            payload = json.loads(stdout_text)
            self.assertEqual(payload['schema'], 'cloud-mirror.semantic-sample.v1')
            self.assertIs(payload['do_not_share'], True)

            # Cross-boundary: docs/app.js validateReportInput MUST reject semantic-sample payload.
            node_check = subprocess.run(
                [
                    'node', '-e',
                    "const app = require('./docs/app.js'); "
                    "const chunks = []; process.stdin.on('data', c => chunks.push(c)); "
                    "process.stdin.on('end', () => { "
                    "  const res = app.validateReportInput(Buffer.concat(chunks).toString('utf8')); "
                    "  console.log(JSON.stringify(res)); "
                    "});",
                ],
                cwd=ROOT, input=stdout_text.encode('utf-8'), capture_output=True, timeout=30,
            )
            self.assertEqual(node_check.returncode, 0, node_check.stderr.decode('utf-8', 'replace'))
            verdict = json.loads(node_check.stdout.decode('utf-8'))
            self.assertFalse(verdict['ok'])
            self.assertEqual(verdict['error']['reason'], 'unsupported_schema')

            bug_proc = self._run_with_audit_hook(
                ['--bug-report', '--no-star-prompt', '--failed-cmd', '--scan --claude-dir ' + POSIX_CANARY_DIR + '/secret']
            )
            self.assertEqual(bug_proc.returncode, 0, bug_proc.stderr.decode('utf-8', 'replace'))
            bug_out = bug_proc.stdout.decode('utf-8')
            self.assertNotIn('CANARY', bug_out)
            self.assertNotIn('AUDIT-VIOLATIONS', bug_proc.stderr.decode('utf-8', 'replace'))

    def test_semantic_sample_mutual_exclusivity(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_invocations = [
                ['--semantic-sample', '--scan'],
                ['--semantic-sample', '--snapshot', str(Path(tmp) / 's.json')],
                ['--semantic-sample', '--diff', str(Path(tmp) / 's.json')],
                ['--semantic-sample', '--report-html', str(Path(tmp) / 'r.html')],
                ['--semantic-sample', '--card'],
                ['--semantic-sample', '--include-digests'],
                ['--semantic-sample', '--network'],
                ['--semantic-sample', '--offline'],
                ['--semantic-sample', '--token-bill'],
                ['--semantic-sample', '--bug-report'],
            ]
            for argv in bad_invocations:
                with self.subTest(argv=argv):
                    child = subprocess.run(
                        [sys.executable, str(ROOT / 'scripts/client_check.py'), *argv],
                        cwd=ROOT, capture_output=True, encoding='utf-8', timeout=30,
                    )
                    self.assertEqual(child.returncode, 2, f'{argv}: {child.stderr}')

    def test_local_io_error_has_safe_subclass_without_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            canary_parent = Path(tmp) / 'CANARY_FILE_PARENT'
            canary_parent.write_text('not a directory', encoding='utf-8')
            child = subprocess.run(
                [sys.executable, str(ROOT / 'scripts/client_check.py'), '--scan', '--offline',
                 '--no-star-prompt', '--report-html', str(canary_parent / 'out.html')],
                cwd=ROOT, capture_output=True, encoding='utf-8', timeout=30,
            )
            self.assertEqual(child.returncode, 2)
            self.assertNotIn('CANARY_FILE_PARENT', child.stderr)
            self.assertRegex(child.stderr, r'LOCAL-IO-ERROR: write_html:[A-Za-z]+')

        import client_check
        import io
        stderr = io.StringIO()
        target_canary = POSIX_CANARY_DIR + '/x.html'
        with patch.object(sys, 'argv', ['client_check.py', '--scan', '--offline', '--no-star-prompt', '--report-html', target_canary]), \
             patch.object(client_check.output, 'write_html_report', side_effect=PermissionError(13, 'denied', target_canary)), \
             patch.object(sys, 'stderr', stderr):
            code = client_check.main()
        self.assertEqual(code, 2)
        self.assertEqual(stderr.getvalue().strip(), 'LOCAL-IO-ERROR: write_html:PermissionError')
        self.assertNotIn('CANARY', stderr.getvalue())

    def test_python_version_guard_before_cloudmirror_import(self):
        source = (ROOT / 'scripts/client_check.py').read_text(encoding='utf-8')
        guard_pos = source.index('sys.version_info < (3, 10)')
        import_pos = source.index('from cloudmirror import')
        self.assertLess(guard_pos, import_pos)
        guard_snippet = (
            "import sys\n"
            "sys.version_info = (3, 9, 18, 'final', 0)\n"
            + source[source.index('if sys.version_info < (3, 10):'):import_pos]
        )
        child = subprocess.run(
            [sys.executable, '-c', guard_snippet],
            capture_output=True, encoding='utf-8', timeout=15,
        )
        self.assertEqual(child.returncode, 2)
        self.assertIn('PYTHON-VERSION-UNSUPPORTED: CloudMirror requires Python 3.10+ (detected 3.9.18)', child.stderr)

    def test_cp1252_console_encoding_safety(self):
        env = dict(os.environ, PYTHONIOENCODING='cp1252', CLOUDMIRROR_NO_STAR_PROMPT='1')
        env.pop('PYTHONUTF8', None)
        with tempfile.TemporaryDirectory() as tmp:
            p_dir = Path(tmp) / 'proj'
            p_dir.mkdir()
            (p_dir / 'a.jsonl').write_text(
                json.dumps(_user_record('中文终端编码安全测试样本'), ensure_ascii=False) + '\n',
                encoding='utf-8',
            )
            for argv in (
                ['--semantic-sample', '--no-star-prompt', '--claude-dir', str(tmp)],
                ['--bug-report', '--no-star-prompt'],
            ):
                with self.subTest(argv=argv):
                    child = subprocess.run(
                        [sys.executable, str(ROOT / 'scripts/client_check.py'), *argv],
                        cwd=ROOT, env=env, capture_output=True, timeout=30,
                    )
                    self.assertEqual(child.returncode, 0, child.stderr.decode('utf-8', 'replace'))
                    self.assertNotIn(b'UnicodeEncodeError', child.stderr)
                    child.stdout.decode('utf-8')

    def test_install_skill_copy_includes_new_modules_and_issue_templates_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'installed'
            install_skill.copy_skill(ROOT, dest)
            self.assertTrue((dest / 'scripts/cloudmirror/sampler.py').is_file())
            self.assertTrue((dest / 'scripts/cloudmirror/diagnostics.py').is_file())
            self.assertTrue((dest / 'scripts/cloudmirror/delivery.py').is_file())
            self.assertTrue((dest / 'SECURITY.md').is_file())

        templates_dir = ROOT / '.github' / 'ISSUE_TEMPLATE'
        for name in ('bug-report.yml', 'feature-request.yml', 'config.yml', 'probe-update.yml'):
            self.assertTrue((templates_dir / name).is_file(), name)
        config_text = (templates_dir / 'config.yml').read_text(encoding='utf-8')
        self.assertIn('blank_issues_enabled: false', config_text)
        self.assertIn('https://github.com/zlxlabs/cloud-mirror/security/advisories/new', config_text)
        self.assertIn('https://cloudmirror.dev/', config_text)
        bug_text = (templates_dir / 'bug-report.yml').read_text(encoding='utf-8')
        self.assertIn('labels: ["bug"]', bug_text)
        feat_text = (templates_dir / 'feature-request.yml').read_text(encoding='utf-8')
        self.assertIn('labels: ["enhancement"]', feat_text)


if __name__ == '__main__':
    unittest.main()
