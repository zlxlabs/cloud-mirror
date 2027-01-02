"""Bounded, scrubbed local-only excerpt sampler for optional Agent review.

Zero network access, zero disk writes, and zero real directory/file names emitted.
Outputs are explicitly marked ``do_not_share: true`` and must never be pasted
into HTML reports, shareable cards, or external channels.
"""

import datetime as dt
import ipaddress
import json
import os
import re
import stat
from pathlib import Path

SCHEMA = 'cloud-mirror.semantic-sample.v1'
REDACTION_MODE = 'agent_local_only_do_not_share'
LOCAL_ONLY_WARNING = (
    'SEMANTIC-SAMPLE-LOCAL-ONLY: scrubbed excerpts for local Agent review only; '
    'do not share or paste into HTML/cards'
)

WINDOW_DAYS = 30
MAX_PROJECTS = 10
MAX_FILES_PER_PROJECT = 3
HALF_FILE_BYTES = 256 * 1024
MAX_MSGS_PER_FILE = 3
MAX_MSGS_PER_PROJECT = 6
MAX_SAMPLES = 48
MAX_TOTAL_CHARS = 10_000
MAX_TEXT_CHARS = 220
MIN_TEXT_CHARS = 8
DEDUP_PREFIX_CHARS = 40
MIN_LOG_RUN = 5

_CJK = re.compile(r'[\u4e00-\u9fff]')
_CJK_CODE_COMMENTS = (
    re.compile(r'(?m)(?:^|\s)//\s*[\u4e00-\u9fff]'),
    re.compile(r'(?m)[ \t]+#\s*[\u4e00-\u9fff]'),
    re.compile(r'[/][*](?![*])\s*[\u4e00-\u9fff]'),
    re.compile(r'<!--\s*[\u4e00-\u9fff]'),
)
_CJK_FENCED_COMMENT = re.compile(r'(?m)^\s*#\s*[\u4e00-\u9fff]')

_META_BLOCKS = (
    re.compile(r'<system-reminder\b[^>]*>.*?</system-reminder>', re.DOTALL | re.IGNORECASE),
    re.compile(r'<command-message\b[^>]*>.*?</command-message>', re.DOTALL | re.IGNORECASE),
    re.compile(r'<local-command-([a-zA-Z0-9_-]+)\b[^>]*>.*?</local-command-\1>', re.DOTALL | re.IGNORECASE),
)

_OPEN_FENCE_RE = re.compile(r'^[ \t]*(```+|~~~+)[^\n]*$')

_LOG_LINE_RE = re.compile(
    r'^(?:'
    r'Traceback \(most recent call last\):'
    r'|[ \t]+File "[^"]+", line \d+'
    r'|[ \t]+at [^\s(]+\s*\(.+\)'
    r'|[ \t]*Caused by:'
    r'|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'
    r'|[ \t]*\[?(?:ERROR|WARN|WARNING|INFO|DEBUG|TRACE|FATAL|CRITICAL)(?:\]|:|\s)'
    r'|[ \t]*(?:ERR|WRN|INF|DBG)\b'
    r'|[ \t]*[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Panic):'
    r'|[ \t]*goroutine \d+'
    r'|[ \t]*\d+:\s+0x[0-9a-fA-F]+'
    r'|[ \t]*thread \'[^\']*\' panicked'
    r'|[ \t]*\.\.\. \d+ more'
    r')'
)
_TRACEBACK_START_RE = re.compile(r'^Traceback \(most recent call last\):')

_PRIVATE_KEY_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)',
    re.DOTALL,
)
_URL_CREDS_RE = re.compile(r'://[^/\s:@]+:[^/\s@]*@')
_JWT_RE = re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?')
_BEARER_RE = re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}')
_SECRET_TOKEN_RE = re.compile(
    r'\b(?:'
    r'sk-[A-Za-z0-9_-]{8,}'
    r'|github_pat_[A-Za-z0-9_]{8,}'
    r'|gh[pousr]_[A-Za-z0-9_]{8,}'
    r'|AKIA[0-9A-Z]{8,}'
    r'|AIza[0-9A-Za-z_-]{8,}'
    r'|xox[bpas]-[A-Za-z0-9-]{8,}'
    r')'
)
_KV_SECRET_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9])(password|passwd|pwd|secret|token|api_key)\s*=\s*'
    r'(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s"\'&,;)}\]\r\n]+)'
)
_EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
_QUOTED_PATH_RE = re.compile(
    r'(["\'])(?:[A-Za-z]:[\\/]|/(?:home|Users|root|tmp|var|etc|opt|srv|mnt|Volumes|private|usr|data|workspace|projects)/)'
    r'[^"\'\r\n]+?\1'
)
_WIN_PATH_RE = re.compile(
    r'(?<![A-Za-z0-9_])[A-Za-z]:[\\/]'
    r'(?:[^\s"\'<>|;,)，。；：！？（）【】「」\\/]+[ \t]+[^\s"\'<>|;,)，。；：！？（）【】「」\\/]+(?:[ \t]+\([^)\s]+\))?[\\/]'
    r'|[^\s"\'<>|;,)，。；：！？（）【】「」\\/]+[\\/])*'
    r'[^\s"\'<>|;,)，。；：！？（）【】「」]+'
)
_POSIX_PATH_RE = re.compile(
    r'(?<![A-Za-z0-9_.:/-])/(?:home|Users|root|tmp|var|etc|opt|srv|mnt|Volumes|private|usr|data|workspace|projects)/'
    r'(?:[^\s"\'<>|;,)，。；：！？（）【】「」/]+[ \t]+[^\s"\'<>|;,)，。；：！？（）【】「」/]+/'
    r'|[^\s"\'<>|;,)，。；：！？（）【】「」/]+/)*'
    r'[^\s"\'<>|;,)，。；：！？（）【】「」]+'
)
_IPV6_RE = re.compile(
    r'(?<![0-9a-zA-Z_:])(?:'
    r'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,7}:'
    r'|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}'
    r'|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}'
    r'|:(?::[0-9a-fA-F]{1,4}){1,7}'
    r'|::(?:[fF]{4}(?::0{1,4})?:)?(?:(?:\d{1,3}\.){3}\d{1,3})'
    r')(?![0-9a-zA-Z_:])'
)
_IPV4_RE = re.compile(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)')
_CN_PHONE_RE = re.compile(r'(?<!\d)(?:\+?86[- ]?)?1[3-9]\d[- ]?\d{4}[- ]?\d{4}(?!\d)')


def _replace_ipv6(match):
    token = match.group(0)
    try:
        ipaddress.IPv6Address(token)
    except ValueError:
        return token
    return '[IP]'


def _replace_ipv4(match):
    token = match.group(0)
    try:
        ipaddress.IPv4Address(token)
    except ValueError:
        return token
    return '[IP]'


def _strip_meta_blocks(text):
    for pattern in _META_BLOCKS:
        text = pattern.sub(' ', text)
    return text


def _process_fences(text):
    """Replace closed fenced blocks with placeholders and drop unclosed fences to EOF.

    Returns ``(processed_text, has_cjk_comment_in_fence)``.
    """
    lines = text.split('\n')
    out = []
    has_cjk_comment = False
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        match = _OPEN_FENCE_RE.match(line)
        if not match:
            out.append(line)
            i += 1
            continue
        fence = match.group(1)
        close_re = re.compile(r'^[ \t]*' + re.escape(fence[0]) + '{' + str(len(fence)) + r',}[ \t]*$')
        j = i + 1
        closed = False
        while j < total:
            if close_re.match(lines[j]):
                closed = True
                break
            j += 1
        if not closed:
            # Drop everything from the opening fence line to the end of the message.
            break
        body_lines = lines[i + 1:j]
        body = '\n'.join(body_lines)
        if _CJK_FENCED_COMMENT.search(body):
            has_cjk_comment = True
        has_cjk = 1 if _CJK.search(body) else 0
        out.append(f'[CODE_BLOCK lines={len(body_lines)} has_cjk={has_cjk}]')
        i = j + 1
    return '\n'.join(out), has_cjk_comment


def _has_cjk_code_comment(text_without_fences, fenced_cjk_comment):
    return fenced_cjk_comment or any(pattern.search(text_without_fences) for pattern in _CJK_CODE_COMMENTS)


def _collapse_log_runs(text):
    lines = text.splitlines()
    out = []
    run = []
    in_traceback = False

    def flush():
        if len(run) >= MIN_LOG_RUN:
            out.append('[LOG_OMITTED]')
        else:
            out.extend(run)
        run.clear()

    for line in lines:
        if _TRACEBACK_START_RE.match(line):
            in_traceback = True
            run.append(line)
            continue
        is_log = bool(_LOG_LINE_RE.match(line)) or (in_traceback and bool(line) and line[0] in (' ', '\t'))
        if is_log:
            run.append(line)
        else:
            in_traceback = False
            flush()
            out.append(line)
    flush()
    return '\n'.join(out)


def scrub_text(raw):
    """Scrub meta blocks, code fences, logs, secrets, paths and PII before truncation.

    Returns ``(scrubbed_text_or_none, has_cjk, has_code_cjk)``.
    """
    text = raw.replace('\r\n', '\n').replace('\r', '\n')
    text = _strip_meta_blocks(text)
    text, fenced_cjk_comment = _process_fences(text)
    has_code_cjk = _has_cjk_code_comment(text, fenced_cjk_comment)
    text = _collapse_log_runs(text)
    # Secrets and URL credentials run before email/path rules so compound tokens are fully wiped.
    text = _PRIVATE_KEY_RE.sub('[SECRET]', text)
    text = _URL_CREDS_RE.sub('://[SECRET]@', text)
    text = _JWT_RE.sub('[SECRET]', text)
    text = _BEARER_RE.sub('[SECRET]', text)
    text = _SECRET_TOKEN_RE.sub('[SECRET]', text)
    text = _KV_SECRET_RE.sub(r'\1=[SECRET]', text)
    text = _EMAIL_RE.sub('[EMAIL]', text)
    text = _QUOTED_PATH_RE.sub(lambda m: f'{m.group(1)}[PATH]{m.group(1)}', text)
    text = _WIN_PATH_RE.sub('[PATH]', text)
    text = _POSIX_PATH_RE.sub('[PATH]', text)
    text = _IPV6_RE.sub(_replace_ipv6, text)
    text = _IPV4_RE.sub(_replace_ipv4, text)
    text = _CN_PHONE_RE.sub('[PHONE]', text)
    text = re.sub(r'[ \t]+', ' ', text)
    text = re.sub(r'\n{2,}', '\n', text).strip()
    if len(text) < MIN_TEXT_CHARS:
        return None, False, False
    has_cjk = bool(_CJK.search(text))
    return text[:MAX_TEXT_CHARS], has_cjk, has_code_cjk


def _user_texts(record):
    """Yield one merged logical user message per JSONL record; exclude assistant, tool_result, and isMeta."""
    if not isinstance(record, dict) or record.get('type') != 'user' or record.get('isMeta'):
        return
    message = record.get('message')
    if not isinstance(message, dict) or message.get('role') != 'user':
        return
    content = message.get('content')
    if isinstance(content, str):
        yield content
    elif isinstance(content, list):
        parts = [
            block['text']
            for block in content
            if isinstance(block, dict) and block.get('type') == 'text' and isinstance(block.get('text'), str)
        ]
        if parts:
            yield '\n'.join(parts)


def _parse_record_timestamp(record):
    """Parse an ISO-8601 record timestamp into epoch seconds, or return None if missing/invalid."""
    raw = record.get('timestamp') if isinstance(record, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def _read_head_tail_lines(path):
    """Read up to 256KB head + 256KB tail safely via O_NOFOLLOW + S_ISREG, dropping partial cut lines."""
    p = Path(path)
    if p.is_symlink() or p.parent.is_symlink():
        raise OSError('symlink rejected')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(p, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError('not a regular file')
        size = info.st_size
        full_limit = 2 * HALF_FILE_BYTES
        if size <= full_limit:
            raw = stream.read(full_limit + 1)
            if len(raw) > full_limit:
                raw = raw[:full_limit]
                last_nl = raw.rfind(b'\n')
                raw = raw[:last_nl] if last_nl != -1 else b''
            return raw.decode('utf-8', errors='replace').splitlines()
        head = stream.read(HALF_FILE_BYTES)
        last_nl = head.rfind(b'\n')
        head = head[:last_nl] if last_nl != -1 else b''
        offset = size - HALF_FILE_BYTES
        if offset > 0:
            stream.seek(offset - 1, os.SEEK_SET)
            prev_byte = stream.read(1)
            tail = stream.read(HALF_FILE_BYTES)
            if prev_byte != b'\n':
                first_nl = tail.find(b'\n')
                tail = tail[first_nl + 1:] if first_nl != -1 else b''
        else:
            stream.seek(0, os.SEEK_SET)
            tail = stream.read(HALF_FILE_BYTES)
        return (
            head.decode('utf-8', errors='replace').splitlines()
            + tail.decode('utf-8', errors='replace').splitlines()
        )


def _select_stratified(files):
    """Select up to 3 files (newest/middle/oldest) from a list sorted descending by mtime."""
    count = len(files)
    if count == 0:
        return []
    if count == 1:
        return [('newest', files[0][1])]
    if count == 2:
        return [('newest', files[0][1]), ('oldest', files[1][1])]
    return [
        ('newest', files[0][1]),
        ('middle', files[count // 2][1]),
        ('oldest', files[-1][1]),
    ]


def _scan_recent_projects(projects_dir, cutoff):
    """Group top-level recent .jsonl files by project directory, distinguishing missing/denied/errors."""
    projects = []
    dir_missing = False
    permission_denied = 0
    read_errors = 0
    total_files = 0
    root = Path(projects_dir)
    try:
        if root.is_symlink():
            return [], 0, False, 0, 1
        with os.scandir(root) as entries:
            for entry in entries:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                files = []
                try:
                    with os.scandir(entry.path) as items:
                        for item in items:
                            if not item.name.endswith('.jsonl') or not item.is_file(follow_symlinks=False):
                                continue
                            mtime = item.stat(follow_symlinks=False).st_mtime
                            if mtime >= cutoff:
                                files.append((mtime, item.path))
                except PermissionError:
                    permission_denied += 1
                    continue
                except OSError:
                    read_errors += 1
                    continue
                if files:
                    files.sort(reverse=True)
                    total_files += len(files)
                    projects.append((files[0][0], files))
    except FileNotFoundError:
        return [], 0, True, 0, 0
    except PermissionError:
        return [], 0, False, 1, 0
    except OSError:
        return [], 0, False, 0, 1
    projects.sort(key=lambda pair: pair[0], reverse=True)
    return projects, total_files, dir_missing, permission_denied, read_errors


def collect_semantic_samples(projects_dir, *, window_days=WINDOW_DAYS):
    """Collect balanced, scrubbed, anonymous excerpts strictly for local Agent review."""
    cutoff = (dt.datetime.now().astimezone() - dt.timedelta(days=window_days)).timestamp()
    recent_projects, total_recent_files, dir_missing, permission_denied, read_errors = _scan_recent_projects(
        projects_dir, cutoff
    )
    selected_projects = recent_projects[:MAX_PROJECTS]

    coverage = {
        'total_recent_projects': len(recent_projects),
        'sampled_projects': len(selected_projects),
        'total_recent_files': total_recent_files,
        'sampled_files': 0,
        'candidate_messages': 0,
        'returned_messages': 0,
        'returned_chars': 0,
        'dropped_short_or_meta': 0,
        'dropped_duplicate': 0,
        'skipped_old_messages': 0,
        'unknown_timestamp_messages': 0,
        'dir_missing': dir_missing,
        'permission_denied': permission_denied,
        'read_errors': read_errors,
        'truncated_by_budget': False,
    }

    global_seen = set()
    project_queues = []

    for index, (_, files) in enumerate(selected_projects, start=1):
        label = f'P{index:02d}'
        per_file_buckets = []
        for age_bucket, path in _select_stratified(files[:len(files)]):
            coverage['sampled_files'] += 1
            try:
                lines = _read_head_tail_lines(path)
            except PermissionError:
                coverage['permission_denied'] += 1
                continue
            except OSError:
                coverage['read_errors'] += 1
                continue
            broken = False
            bucket_items = []
            for line in lines:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    broken = True
                    continue
                for raw in _user_texts(record):
                    ts = _parse_record_timestamp(record)
                    if ts is None:
                        coverage['unknown_timestamp_messages'] += 1
                    elif ts < cutoff:
                        coverage['skipped_old_messages'] += 1
                        continue
                    coverage['candidate_messages'] += 1
                    cleaned, has_cjk, has_code_cjk = scrub_text(raw)
                    if cleaned is None:
                        coverage['dropped_short_or_meta'] += 1
                        continue
                    dedup_key = cleaned[:DEDUP_PREFIX_CHARS]
                    if dedup_key in global_seen:
                        coverage['dropped_duplicate'] += 1
                        continue
                    global_seen.add(dedup_key)
                    bucket_items.append({
                        'project': label,
                        'age_bucket': age_bucket,
                        'has_cjk': has_cjk,
                        'has_code_cjk': has_code_cjk,
                        'text': cleaned,
                    })
                    if len(bucket_items) >= MAX_MSGS_PER_FILE:
                        break
                if len(bucket_items) >= MAX_MSGS_PER_FILE:
                    break
            if broken:
                coverage['read_errors'] += 1
            if bucket_items:
                per_file_buckets.append(bucket_items)

        # Round-robin across this project's age buckets so newest/middle/oldest stay balanced.
        queue = []
        cursor = 0
        while len(queue) < MAX_MSGS_PER_PROJECT and per_file_buckets:
            bucket = per_file_buckets[cursor % len(per_file_buckets)]
            if bucket:
                queue.append(bucket.pop(0))
                cursor += 1
            else:
                per_file_buckets.pop(cursor % len(per_file_buckets))
        if queue:
            project_queues.append(queue)

    # Cross-project round-robin prevents any single busy project from dominating the budget.
    samples = []
    total_chars = 0
    truncated = False
    active = [q for q in project_queues if q]
    while active:
        next_round = []
        for queue in active:
            if len(samples) >= MAX_SAMPLES:
                truncated = True
                break
            item = queue[0]
            if total_chars + len(item['text']) > MAX_TOTAL_CHARS:
                truncated = True
                break
            queue.pop(0)
            samples.append(item)
            total_chars += len(item['text'])
            if queue:
                next_round.append(queue)
        if truncated:
            break
        active = next_round

    coverage['returned_messages'] = len(samples)
    coverage['returned_chars'] = total_chars
    coverage['truncated_by_budget'] = truncated

    return {
        'schema': SCHEMA,
        'redaction_mode': REDACTION_MODE,
        'do_not_share': True,
        'window_days': window_days,
        'coverage': coverage,
        'samples': samples,
    }
