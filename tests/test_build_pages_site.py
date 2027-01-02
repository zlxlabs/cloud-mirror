#!/usr/bin/env python3
"""Tests for scripts/build_pages_site.py."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / 'scripts' / 'build_pages_site.py'
DOCS_DIR = REPO_ROOT / 'docs'
HEX10_RE = re.compile(r'^[0-9a-f]{10}$')
ATTR_RE = re.compile(r'(?<![\w-])(?:href|src)=(?:"|\')([^"\']+)(?:"|\')', re.IGNORECASE)
STATIC_EXTENSIONS = frozenset({
    '.css',
    '.js',
    '.svg',
    '.png',
    '.webp',
    '.jpg',
    '.jpeg',
    '.woff2',
})


def _sha256_10(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:10]


def _combined_memes_hash(memes_dir: Path) -> str:
    hasher = hashlib.sha256()
    for meme_path in sorted(memes_dir.glob('*.webp'), key=lambda p: p.name):
        hasher.update(meme_path.name.encode('utf-8'))
        hasher.update(b'\0')
        hasher.update(meme_path.read_bytes())
        hasher.update(b'\0')
    return hasher.hexdigest()[:10]


def _run_build(src: Path, out: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), '--src', str(src), '--out', str(out)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob('*'))
        if p.is_file()
    }


def _collect_asset_versions(html_path: Path) -> dict[str, str]:
    text = html_path.read_text(encoding='utf-8')
    versions: dict[str, str] = {}
    for raw_url in ATTR_RE.findall(text):
        if raw_url.lower().startswith(('http://', 'https://', '//', 'data:', 'mailto:', '#')):
            continue
        parts = urlsplit(raw_url)
        if Path(unquote(parts.path)).suffix.lower() not in STATIC_EXTENSIONS:
            continue
        query = parse_qs(parts.query, keep_blank_values=True)
        versions[parts.path] = query.get('v', [''])[0]
    return versions


class BuildPagesSiteTests(unittest.TestCase):
    def test_build_docs_rewrites_local_assets_and_preserves_source(self) -> None:
        docs_before = _snapshot_tree_hashes(DOCS_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / '_site'
            result = _run_build(DOCS_DIR, out_dir)
            self.assertEqual(result.returncode, 0, msg=result.stderr)

            # index.html checks
            index_html = out_dir / 'index.html'
            index_versions = _collect_asset_versions(index_html)
            expected_index_assets = [
                'styles.css',
                'landing.css',
                'data.js',
                'receipt.js',
                'landing.js',
                'favicon.svg',
                'memes/check_under.webp',
            ]
            for asset in expected_index_assets:
                self.assertIn(asset, index_versions)
                version = index_versions[asset]
                self.assertRegex(version, HEX10_RE)
                self.assertEqual(version, _sha256_10(out_dir / asset))

            # guide/index.html checks
            guide_html = out_dir / 'guide' / 'index.html'
            guide_versions = _collect_asset_versions(guide_html)
            self.assertIn('../favicon.svg', guide_versions)
            self.assertIn('../styles.css', guide_versions)
            guide_images = sorted(p.name for p in (out_dir / 'guide' / 'assets').glob('*.webp'))
            self.assertGreater(len(guide_images), 0)
            for name in guide_images:
                self.assertIn(f'assets/{name}', guide_versions)
            for asset, version in guide_versions.items():
                self.assertRegex(version, HEX10_RE)
                target = (guide_html.parent / unquote(asset)).resolve()
                self.assertEqual(version, _sha256_10(target))

            # report.html checks
            report_html = out_dir / 'report.html'
            report_versions = _collect_asset_versions(report_html)
            for asset in ('styles.css', 'data.js', 'receipt.js', 'app.js'):
                self.assertIn(asset, report_versions)
                self.assertRegex(report_versions[asset], HEX10_RE)
                self.assertEqual(report_versions[asset], _sha256_10(out_dir / asset))

            # External URLs must remain untouched
            index_text = index_html.read_text(encoding='utf-8')
            for ext_url in (
                'src="https://a7s.ai/js/a7s-privacy.js"',
                'content="https://cloudmirror.dev/og-card.png"',
                'href="https://github.com/zlxlabs/cloud-mirror"',
            ):
                self.assertIn(ext_url, index_text)

            # Dynamic meme URL in landing.js
            landing_js_text = (out_dir / 'landing.js').read_text(encoding='utf-8')
            expected_meme_hash = _combined_memes_hash(out_dir / 'memes')
            self.assertRegex(expected_meme_hash, HEX10_RE)
            self.assertIn(f'`memes/${{key}}.webp?v={expected_meme_hash}`', landing_js_text)
            self.assertNotIn('`memes/${key}.webp`', landing_js_text)

            # CNAME preserved byte-for-byte
            self.assertEqual((out_dir / 'CNAME').read_bytes(), (DOCS_DIR / 'CNAME').read_bytes())

        # Source docs/ must remain untouched
        docs_after = _snapshot_tree_hashes(DOCS_DIR)
        self.assertEqual(docs_before, docs_after)

    def test_hash_changes_only_for_modified_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_copy = tmp_root / 'src'
            out_dir = tmp_root / '_site'
            shutil.copytree(DOCS_DIR, src_copy)

            res1 = _run_build(src_copy, out_dir)
            self.assertEqual(res1.returncode, 0, msg=res1.stderr)
            versions1 = _collect_asset_versions(out_dir / 'index.html')

            # Modify landing.js by appending 1 byte
            landing_path = src_copy / 'landing.js'
            landing_path.write_bytes(landing_path.read_bytes() + b'\n')

            # Pre-seed an existing stale ?v= param to verify replacement on rebuild
            index_path = src_copy / 'index.html'
            index_text = index_path.read_text(encoding='utf-8')
            index_path.write_text(
                index_text.replace('src="landing.js"', 'src="landing.js?v=0000000000"', 1),
                encoding='utf-8',
            )

            res2 = _run_build(src_copy, out_dir)
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            versions2 = _collect_asset_versions(out_dir / 'index.html')

            self.assertNotEqual(versions1['landing.js'], versions2['landing.js'])
            self.assertRegex(versions2['landing.js'], HEX10_RE)
            self.assertEqual(versions1['styles.css'], versions2['styles.css'])

    def test_fail_fast_on_missing_local_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_copy = tmp_root / 'src'
            out_dir = tmp_root / '_site'
            shutil.copytree(DOCS_DIR, src_copy)

            index_path = src_copy / 'index.html'
            index_path.write_text(
                index_path.read_text(encoding='utf-8').replace(
                    '</head>', '<script src="missing.js"></script>\n</head>', 1
                ),
                encoding='utf-8',
            )

            result = _run_build(src_copy, out_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('missing.js', result.stderr)

    def test_fail_fast_on_missing_dynamic_meme_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_copy = tmp_root / 'src'
            out_dir = tmp_root / '_site'
            shutil.copytree(DOCS_DIR, src_copy)

            landing_path = src_copy / 'landing.js'
            landing_path.write_text(
                landing_path.read_text(encoding='utf-8').replace('`memes/${key}.webp`', '""'),
                encoding='utf-8',
            )

            result = _run_build(src_copy, out_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('memes/${key}.webp', result.stderr)

    def test_fail_fast_on_path_escaping_out_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_copy = tmp_root / 'src'
            out_dir = tmp_root / '_site'
            shutil.copytree(DOCS_DIR, src_copy)

            index_path = src_copy / 'index.html'
            index_path.write_text(
                index_path.read_text(encoding='utf-8').replace(
                    '</head>', '<script src="../outside.js"></script>\n</head>', 1
                ),
                encoding='utf-8',
            )

            result = _run_build(src_copy, out_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('outside.js', result.stderr)


if __name__ == '__main__':
    unittest.main()
