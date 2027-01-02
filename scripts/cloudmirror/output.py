"""The only publication boundary for CloudMirror reports and local artifacts."""

import base64
import json
import os
import platform
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from sync_docs_data import (NETWORK_DIAGNOSTIC, PROFILES, SEMANTIC_DIAGNOSTIC, TOKEN_BILL_DIAGNOSTIC,
                            project_behavior_rhythm, project_network_quality, project_semantic_exposure, project_token_bill)

from . import delivery
from .engine import ARP, ERRORS, STATES, TIERS, InputError, capture_time

STATUSES = ('UNCHANGED', 'CHANGED', 'CONFIRMED_REMOVED', 'ADDED', 'INCOMPARABLE')
CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:; base-uri 'none'; form-action 'none'"
_TEMPLATE_CSP = "default-src 'none'; style-src 'self' file:; script-src 'self' file:; img-src 'self' file: data: blob:; base-uri 'none'; form-action 'none'"
_INLINE_ESCAPES = str.maketrans({c: f'\\u{ord(c):04x}' for c in '<>&\u2028\u2029'})
_MEMES = ('steady_under', 'steady_over', 'check_under', 'check_over')


def _report(raw, rules, kind, include_digests):
    manifest = rules['manifest']
    vendor = rules['vendors']['anthropic']
    anchors = {anchor['id']: anchor for anchor in vendor['anchors']}
    allowed = anchors.keys() | {'process_patterns'}
    if kind == 'scan' and isinstance(raw.get('network_quality'), dict) and raw['network_quality'].get('checked') is True:
        allowed |= {NETWORK_DIAGNOSTIC}
    if kind == 'scan' and raw.get('profile') == 'shameless':
        allowed |= {SEMANTIC_DIAGNOSTIC}
    if kind == 'scan' and isinstance(raw.get('token_bill'), dict) and raw['token_bill'].get('checked') is True:
        allowed |= {TOKEN_BILL_DIAGNOSTIC}
    diagnostics = []
    for item in raw.get('collector_diagnostics', []):
        id_, state, error = (item.get(key) for key in ('collector_id', 'state', 'error_class'))
        if isinstance(id_, str) and id_ in allowed and state in ('ok', 'read_error', 'unsupported'):
            if state == 'read_error':
                error = error if error in ERRORS else 'io_error'
            else:
                error = None
            diagnostics.append(dict(collector_id=id_, state=state, error_class=error))
    result = dict(schema=f'cloud-mirror.{kind}.v3', tool_version=manifest['tool_min_version'],
                  rules_version=manifest['rules_version'], redaction_mode='strict_whitelist',
                  collector_diagnostics=diagnostics,
                  unobservable_server_boundary=dict(state='not_observable', blindspot_ids=[
                      item['id'] for item in vendor['out_of_band_blindspots']]),
                  anchor_summary={tier: {} for tier in TIERS}, anchor_observations=[], observations=[])
    for id_, anchor in anchors.items():
        if kind == 'scan':
            record = raw['anchors'].get(id_, {})
            status = record.get('state')
            status = status if status in STATES else 'missing'
            observed = dict(anchor_id=id_, state=status)
            digests = {'digest': record.get('digest')} if status == 'present' else {}
        else:
            detail = raw['details'].get(id_, {})
            status, substatus = detail.get('status'), detail.get('substatus')
            status = status if status in STATUSES else 'INCOMPARABLE'
            allowed_substatus = ('invalid_anchor_record', 'not_observed', 'newly_observed_cache') if id_ == ARP else ('invalid_anchor_record',)
            observed = dict(anchor_id=id_, status=status, substatus=substatus if status == 'INCOMPARABLE' and
                            substatus in allowed_substatus else None)
            digests = {f'{side}_digest': record.get('digest') for side in ('before', 'after')
                       if (record := detail.get(side)) and record.get('state') == 'present'}
        if include_digests:
            for key, digest in digests.items():
                if isinstance(digest, str) and re.fullmatch(r'(?:sha256:)?[0-9a-fA-F]{16,64}', digest):
                    result.setdefault('local_digests', {}).setdefault(id_, {})[key] = digest.removeprefix('sha256:')[:16].lower()
        result['anchor_observations'].append(observed)
        counts = result['anchor_summary'][anchor['tier']]
        counts[status] = counts.get(status, 0) + 1
    if include_digests:
        result['redaction_mode'] = 'local_digests'
        result.setdefault('local_digests', {})
    return result


def redact_scan(scan, rules, *, include_digests=False):
    report = _report(scan, rules, 'scan', include_digests)
    report['scanned_at_utc'] = capture_time(scan['captured_at_utc'])
    vendor = rules['vendors']['anthropic']
    profile = scan.get('profile')
    report['profile'] = profile if profile in PROFILES else 'friendly'
    report['behavior_rhythm'] = project_behavior_rhythm(scan.get('behavior_rhythm'), vendor['behavior_rhythm'])
    if report['profile'] == 'shameless':
        report['semantic_exposure'] = project_semantic_exposure(scan.get('semantic_exposure'), vendor['semantic_audit'])
    if quality := project_network_quality(scan.get('network_quality'), vendor['network_qc']):
        report['network_quality'] = quality
    if bill := project_token_bill(scan.get('token_bill'), vendor['model_pricing']):
        report['token_bill'] = bill
    evidence = next(rule['evidence_level'] for rule in vendor['rules'] if rule['id'] == 'R1')
    categories = vendor['probes']['process_patterns']['reversed_sample']
    processes = scan.get('probes', {}).get('process_patterns', {}).get('value') or {}
    for category in categories:
        count = processes.get('reversed_sample', {}).get(category, 0)
        if type(count) is int and count > 0:
            report['observations'].append(dict(rule_id='R1', kind='process_pattern', category=category,
                                               count=count, evidence_level=evidence))
    return report


def redact_diff(diff, rules, *, include_digests=False):
    report = _report(diff, rules, 'diff', include_digests)
    report.update(before_captured_at=capture_time(diff['before_captured_at']),
                  after_captured_at=capture_time(diff['after_captured_at']))
    return report


def render_redacted_card(report, rules):
    """Render the public projection, never the scan/snapshot's raw text."""
    counts = {status: sum(tier.get(status, 0) for tier in report['anchor_summary'].values())
              for status in (*STATES, *STATUSES)}
    border = '+' + '-' * 70 + '+'
    is_diff = report['schema'] == 'cloud-mirror.diff.v3'
    lines = [f'CloudMirror | {"Snapshot comparison" if is_diff else "Local observation"}',
             *(f'{status}: {counts[status]}' for status in (STATUSES if is_diff else STATES)),
             f'Sample process categories: {len(report["observations"])}',
             'Server-side linkage and decisions are not observable.']
    if (profile := report.get('profile')) in PROFILES:
        lines.append(f'Profile: {profile}')
    if rhythm := report.get('behavior_rhythm'):
        lines.extend((f"Session rhythm (mtime only): {rhythm['recent_updated_files']} files / {rhythm['active_days_with_mtime']} days"
                      if rhythm['found'] else 'Session rhythm (mtime only): projects directory not found',
                      f"Night 01-05 share: {rhythm['night_share']:.0%} | top-3 project share: {rhythm['top3_project_file_share']:.0%}"))
    if exposure := report.get('semantic_exposure'):
        lines.append(f"Semantic exposure (local counts only): {exposure['exposure_level_hint']} | CJK band {exposure['cjk_ratio_band']}")
        lines.append('Category hits: ' + ', '.join(f'{key} {count}' for key, count in exposure['category_hits'].items()))
        lines.append(f"Sampled {exposure['sampled_files']} files / {exposure['sampled_user_messages']} messages | read errors {exposure['read_errors']}")
    if network := report.get('network_quality'):
        lines.append('Network quality (no reputation score)')
        for host, row in network['domains'].items():
            lines.append(f"{host} {row['http_state']} {row['latency']} {row['country'] or '-'} {row['colo'] or '-'}")
        lines.extend((f"Domain route: {network['domain_route_consistent']}",
                      f"Region: {network['region_support']} ({network['egress_country'] or '-'})",
                      f"Timezone: {network['timezone_alignment']}",
                      f"IPv4: {network['ipv4_state']} ({network['ipv4_country'] or '-'}) / "
                      f"IPv6: {network['ipv6_state']} ({network['ipv6_country'] or '-'})",
                      f"Dual stack: {network['dual_stack_consistency']}",
                      f"Proxy route: {network['proxy_route_consistency']}",
                      f"Network type (public hint): {network['network_type_hint']}"))
    if bill := report.get('token_bill'):
        lines.append(f"{bill['window_days']}-day estimated API cost: ${bill['estimated_api_usd']:.2f} / ${bill['plan_usd']:g} plan")
        note = f" | truncated: {bill['truncated_files']}" if bill.get('truncated_files') else ''
        lines.append(f"Unpriced responses: {bill['unpriced_responses']} | incomplete files: {bill['read_errors']}{note}")
    if report['redaction_mode'] == 'local_digests':
        lines.append('LOCAL DIGESTS REQUESTED - DO NOT SHARE THIS REPORT')
    return '\n'.join([border, *(f'| {line:<68} |' for line in lines), border])


def _asset(directory, name, tag=None):
    try:
        content = (Path(directory) / name).read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        raise InputError('HTML-ASSET-UNREADABLE: ' + name) from None
    if tag and (re.search(r'</' + tag, content, re.IGNORECASE) or (tag == 'script' and '<!--' in content)):
        raise InputError('HTML-ASSET-UNSAFE: ' + name)
    return content


def _memes_payload(directory):
    memes = {}
    for key in _MEMES:
        name = f'memes/{key}.webp'
        try:
            raw = (Path(directory) / name).read_bytes()
        except OSError:
            raise InputError('HTML-ASSET-UNREADABLE: ' + name) from None
        memes[key] = 'data:image/webp;base64,' + base64.b64encode(raw).decode('ascii')
    return json.dumps(memes, ensure_ascii=True, allow_nan=False).translate(_INLINE_ESCAPES)


def render_offline_html(report, assets_dir):
    """Inline the trusted site template and a script-safe redacted report."""
    template = _asset(assets_dir, 'report.html')
    style = _asset(assets_dir, 'styles.css', 'style')
    data = _asset(assets_dir, 'data.js', 'script')
    receipt = _asset(assets_dir, 'receipt.js', 'script')
    app = _asset(assets_dir, 'app.js', 'script')
    memes = _memes_payload(assets_dir)
    payload = json.dumps(report, ensure_ascii=False, allow_nan=False).translate(_INLINE_ESCAPES)
    mount = '<script id="cloudmirror-report-data" type="application/json">'
    meme_mount = '<script id="cloudmirror-memes" type="application/json">'
    slots = {
        f'<meta http-equiv="Content-Security-Policy" content="{_TEMPLATE_CSP}">':
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<link rel="stylesheet" href="styles.css">': f'<style>\n{style}\n</style>',
        mount + '</script>': mount + payload + '</script>',
        meme_mount + '</script>': meme_mount + memes + '</script>',
        '<script src="data.js"></script>': f'<script>\n{data}\n</script>',
        '<script src="receipt.js"></script>': f'<script>\n{receipt}\n</script>',
        '<script src="app.js"></script>': f'<script>\n{app}\n</script>',
    }
    if any(template.count(slot) != 1 for slot in slots):
        raise InputError('HTML-ASSET-TEMPLATE: report.html')
    return re.sub('|'.join(map(re.escape, slots)), lambda match: slots[match[0]], template)


def _windows_permissions(path):
    permissions = dict(platform='windows', enforced=False, note='Windows ACL could not be verified as applied.')
    try:
        sid_result = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                                    check=True, timeout=3.0)
        sid = re.search(r'"(S-1-(?:\d+-)*\d+)"', sid_result.stdout)
        if not sid:
            return permissions
        subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r', f'*{sid[1]}:(F)'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=3.0)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return permissions
    return dict(platform='windows', enforced=True, note='icacls removed inherited ACEs and granted the current SID access.')


def _check_target(path, force):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if stat.S_ISLNK(mode):
        raise InputError('OUTPUT-SYMLINK')
    if not stat.S_ISREG(mode):
        raise InputError('OUTPUT-NOT-REGULAR')
    if not force:
        raise InputError('OUTPUT-EXISTS')


def _check_mode(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
        raise InputError('OUTPUT-PERMISSIONS')


def _write(path, data, force):
    path = Path(path).expanduser()
    _check_target(path, force)
    windows = os.name == 'nt'
    fd, name = tempfile.mkstemp(prefix='.cloudmirror-', dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            if windows:
                permissions = _windows_permissions(temp)
            else:
                os.fchmod(stream.fileno(), 0o600)
                _check_mode(temp)
                permissions = dict(platform=platform.system().lower(), enforced=True, note='POSIX mode verified.', mode='0600')
            stream.write(data.encode('utf-8'))
            stream.flush()
            os.fsync(stream.fileno())
        _check_target(path, force)
        if force:
            os.replace(temp, path)
        else:
            # replace has no no-clobber flag; publishing the prepared inode reserves the name atomically.
            try:
                os.link(temp, path)
            except FileExistsError:
                raise InputError('OUTPUT-EXISTS') from None
        if not windows:
            _check_mode(path)
    finally:
        temp.unlink(missing_ok=True)
    return permissions


def publish_auto(kind, writer, *args):
    # A timestamp plus 16 random bits can collide; rely on the writer's atomic no-clobber check.
    for attempt in range(16):
        path = delivery.resolve_auto_path(kind)
        try:
            return path, writer(path, *args)
        except InputError as exc:
            if str(exc) != 'OUTPUT-EXISTS' or attempt == 15:
                raise


def write_snapshot(path, snapshot, *, force=False):
    return _write(path, json.dumps(snapshot, ensure_ascii=False, indent=2) + '\n', force)


def write_html_report(path, report, assets_dir, *, force=False):
    return _write(path, render_offline_html(report, assets_dir), force)
