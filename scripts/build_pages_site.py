#!/usr/bin/env python3
"""Build a cache-busted static copy of docs/ for GitHub Pages deployment."""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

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
SKIP_PREFIXES = ('http://', 'https://', '//', 'data:', 'mailto:', '#')
ATTR_PATTERN = re.compile(r'(?<![\w-])(?P<attr>href|src)=(?P<quote>"|\')(?P<url>[^"\']+)(?P=quote)', re.IGNORECASE)
MEME_DYNAMIC_PATTERN = re.compile(r'`memes/\$\{key\}\.webp(?:\?v=[0-9a-fA-F]+)?`')


def _fail(message: str) -> None:
    raise SystemExit(f'build_pages_site: error: {message}')


def _sha256_prefix(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:10]


def _rewrite_query_version(query: str, version: str) -> str:
    pairs = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k != 'v']
    pairs.append(('v', version))
    return urlencode(pairs)


def _rewrite_html_file(html_path: Path, out_root: Path, hash_cache: dict[Path, str]) -> int:
    text = html_path.read_text(encoding='utf-8')
    rewrites = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal rewrites
        attr = match.group('attr')
        quote = match.group('quote')
        raw_url = match.group('url')
        if raw_url.lower().startswith(SKIP_PREFIXES):
            return match.group(0)

        parts = urlsplit(raw_url)
        if parts.scheme or parts.netloc:
            return match.group(0)

        rel_path_str = unquote(parts.path)
        if Path(rel_path_str).suffix.lower() not in STATIC_EXTENSIONS:
            return match.group(0)

        target_path = (html_path.parent / rel_path_str).resolve()
        if not target_path.is_relative_to(out_root):
            _fail(
                f'{html_path.relative_to(out_root)}: asset path escapes output root: {raw_url}'
            )
        if not target_path.is_file():
            _fail(
                f'{html_path.relative_to(out_root)}: missing local asset: {raw_url}'
            )

        digest = hash_cache.get(target_path)
        if digest is None:
            digest = _sha256_prefix(target_path.read_bytes())
            hash_cache[target_path] = digest

        new_query = _rewrite_query_version(parts.query, digest)
        new_url = urlunsplit(('', '', parts.path, new_query, parts.fragment))
        rewrites += 1
        return f'{attr}={quote}{new_url}{quote}'

    updated = ATTR_PATTERN.sub(replace, text)
    if updated != text:
        html_path.write_text(updated, encoding='utf-8')
    return rewrites


def _rewrite_landing_memes(out_root: Path) -> str:
    landing_js = out_root / 'landing.js'
    if not landing_js.is_file():
        _fail(f'missing landing.js in output directory: {landing_js}')

    memes_dir = out_root / 'memes'
    meme_files = sorted(memes_dir.glob('*.webp'), key=lambda p: p.name)
    if not meme_files:
        _fail(f'no .webp files found in {memes_dir}')

    hasher = hashlib.sha256()
    for meme_path in meme_files:
        hasher.update(meme_path.name.encode('utf-8'))
        hasher.update(b'\0')
        hasher.update(meme_path.read_bytes())
        hasher.update(b'\0')
    meme_hash = hasher.hexdigest()[:10]

    text = landing_js.read_text(encoding='utf-8')
    updated, count = MEME_DYNAMIC_PATTERN.subn(f'`memes/${{key}}.webp?v={meme_hash}`', text)
    if count == 0:
        _fail('dynamic meme path pattern `memes/${key}.webp` not found in landing.js')

    landing_js.write_text(updated, encoding='utf-8')
    return meme_hash


def build_site(src_dir: Path, out_dir: Path) -> tuple[int, str]:
    src_root = src_dir.resolve()
    out_root = out_dir.resolve()
    if not src_root.is_dir():
        _fail(f'source directory does not exist: {src_dir}')
    if src_root == out_root:
        _fail(f'output directory must differ from source directory: {out_dir}')
    if out_root.is_relative_to(src_root) or src_root.is_relative_to(out_root):
        _fail(f'source and output directories must not overlap: src={src_dir} out={out_dir}')

    if out_root.exists() or out_root.is_symlink():
        if out_root.is_dir() and not out_root.is_symlink():
            shutil.rmtree(out_root)
        else:
            out_root.unlink()

    shutil.copytree(src_root, out_root)

    # Rewrite dynamic meme URLs in landing.js before hashing HTML refs to landing.js.
    meme_hash = _rewrite_landing_memes(out_root)

    hash_cache: dict[Path, str] = {}
    rewrites = 0
    for html_path in sorted(out_root.rglob('*.html')):
        rewrites += _rewrite_html_file(html_path, out_root, hash_cache)
    return rewrites, meme_hash


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Copy a static site directory and append ?v=<sha256[:10]> cache-busting params.'
    )
    parser.add_argument('--src', default='docs', help='Source directory (default: docs)')
    parser.add_argument('--out', default='_site', help='Output directory (default: _site)')
    args = parser.parse_args(argv)

    build_site(Path(args.src), Path(args.out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
