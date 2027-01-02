#!/usr/bin/env python3
"""Validate the rules bundle and synchronize its static browser and Markdown mirrors."""

import argparse
import ipaddress
import json
import math
import re
import sys
from collections import Counter
from datetime import date, datetime
from pathlib import Path

sys.dont_write_bytecode = True

EVIDENCE = set('ABCD')
PROBE_STATUSES = {'removed_in_20.3155.2', 'active_policy', 'server_blackbox'}
PROFILES = ('friendly', 'intrusive', 'shameless')
PROFILE_LABELS = ('隐私友好型', '隐私侵入型', '臭不要脸型')
SEMANTIC_CATEGORIES = ('cn_region_city_refs', 'cn_currency_payment_refs', 'cn_dev_cloud_ecosystem',
                       'cn_remote_proxy_terms', 'cn_work_culture_refs', 'cjk_code_comments')
TIERS = {'app_soft', 'os_hard', 'hw_hard', 'lan_anchor'}
VOLATILITY = {'persistent', 'ephemeral_cache'}
PLATFORMS = ('linux', 'darwin', 'windows')
SCAN_STATES = {'present', 'absent', 'read_error', 'unsupported', 'missing'}
DIFF_STATES = {'UNCHANGED', 'CHANGED', 'CONFIRMED_REMOVED', 'ADDED', 'INCOMPARABLE'}
SEMVER = r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}'
INLINE_ESCAPES = str.maketrans({c: f'\\u{ord(c):04x}' for c in '<>&\u2028\u2029'})


def _require(condition, where, code='RULES-INVALID'):
    if not condition:
        raise SystemExit(f'RULES-SYNC-DRIFT: {code}: {where}')


def _unique_object(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), 'duplicate JSON object key', 'RULES-JSON')
    return result


def _reject_constant(_):
    _require(False, 'non-finite JSON constant', 'RULES-JSON')


def _finite_float(literal):
    value = float(literal)
    _require(math.isfinite(value), 'non-finite JSON number', 'RULES-JSON')
    return value


def _read_json(root, name):
    path = root / name
    _require(path.resolve().is_relative_to(root), name, 'RULES-PATH')
    _require(path.is_file(), name, 'RULES-MISSING')
    try:
        return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant, parse_float=_finite_float)
    except (ValueError, RecursionError):
        _require(False, name, 'RULES-JSON')


def _shape(value, where, **fields):
    _require(isinstance(value, dict), f'{where}: expected object')
    for key, kinds in fields.items():
        allowed = kinds if isinstance(kinds, tuple) else (kinds,)
        _require(key in value and type(value[key]) in allowed, f'{where}.{key}: missing or invalid type')


def _closed(value, where, **fields):
    _shape(value, where, **fields)
    _require(value.keys() == fields.keys(), f'{where}: unknown field')


def _member(value, allowed, where):
    _require(isinstance(value, str) and value in allowed, where)


def _strings(values, where, allow_empty=False):
    _require(isinstance(values, list) and (values or allow_empty), where)
    _require(all(isinstance(v, str) and v.strip() for v in values), where)
    _require(len(values) == len(set(values)), f'{where}: duplicate')


def _by_id(records, where, **fields):
    result = {}
    for record in records:
        _shape(record, where, id=str, **fields)
        id_ = record['id']
        _require(re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_]*', id_) and id_ not in result, f'{where}.id: invalid or duplicate')
        result[id_] = record
    _require(result, f'{where}: empty')
    return result


def _group_values(groups, where, item_type=str):
    _require(bool(groups), where)
    flat = []
    for key, values in groups.items():
        _require(re.fullmatch(r'[a-z][a-z0-9_]*', key), f'{where}: invalid group id')
        if item_type is str:
            _strings(values, where)
        else:
            _require(isinstance(values, list) and values and all(type(p) is int and 1 <= p <= 65535 for p in values), where)
        flat.extend(values)
    _require(len(flat) == len(set(flat)), f'{where}: overlapping entries')
    return set(flat)


def _validate_probes(probes):
    _shape(probes, 'probes', sample_source=str, process_patterns=dict, ports=dict, hosts=dict, telemetry_flags_source=str,
           telemetry_flags=dict, virtualization=dict, ssh_environment=list, dns_resolvers=dict, macos_region_info=dict,
           battery=dict, root_certificates=dict)
    for key, item_type in (('process_patterns', str), ('ports', int)):
        tables = probes[key]
        _shape(tables, key, reversed_sample=dict, local_extension=dict)
        sample = _group_values(tables['reversed_sample'], f'{key}.reversed_sample', item_type)
        extension = _group_values(tables['local_extension'], f'{key}.local_extension', item_type)
        _require(sample.isdisjoint(extension), f'{key}: sample and local extension overlap')
        if key == 'ports':
            _shape(tables, key, protocol=str, sample_platforms=list)
            _strings(tables['sample_platforms'], 'ports.sample_platforms')
            _require(tables['protocol'] == 'tcp' and set(tables['sample_platforms']) == {'windows', 'linux'}
                     and len(sample) == 27, 'ports: expected 27 Windows/Linux sample TCP ports')
    _require(probes['hosts'].keys() == {'ours', 'captcha', 'telemetry', 'payments'}, 'hosts: expected four domain groups')
    _group_values(probes['hosts'], 'hosts')
    flags = probes['telemetry_flags']
    _require(flags, 'telemetry_flags: empty')
    for key, entry in flags.items():
        if key == 'DO_NOT_TRACK':
            _closed(entry, key, category=str, truthy_values=list)
            _require(entry['truthy_values'] == ['1', 'true', 'yes'], f'{key}: invalid truthy values')
        else:
            _closed(entry, key, category=str, non_empty_enables=bool)
            _require(entry['non_empty_enables'], f'{key}: non-empty flag must enable')
    _require('DO_NOT_TRACK' in flags, 'telemetry_flags.DO_NOT_TRACK: missing')
    virt = probes['virtualization']
    _shape(virt, 'virtualization', hypervisor_vendors=list, container_categories=list, windows_kms_provider_labels=list,
           macos_launch_daemon_patterns=dict, local_cloud_or_virt_hints=list)
    for key in ('hypervisor_vendors', 'container_categories', 'windows_kms_provider_labels', 'local_cloud_or_virt_hints'):
        _strings(virt[key], key)
    _group_values(virt['macos_launch_daemon_patterns'], 'macos_launch_daemon_patterns')
    _strings(probes['ssh_environment'], 'ssh_environment')
    dns = probes['dns_resolvers']
    _shape(dns, 'dns_resolvers', known_addresses=dict, categories=list, scope_note=str)
    _strings(dns['categories'], 'dns_resolvers.categories')
    addresses = _group_values(dns['known_addresses'], 'dns_resolvers.known_addresses')
    _require(dns['known_addresses'].keys() <= set(dns['categories']) and
             dns['known_addresses'].get('tailscale') == ['100.100.100.100'], 'dns_resolvers: invalid categories or Tailscale address')
    for addr in addresses:
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            _require(False, 'dns_resolvers: invalid IP literal')
    _shape(probes['macos_region_info'], 'macos_region_info', property=str, source_id=str, scope_note=str)
    for key in ('battery', 'root_certificates'):
        _shape(probes[key], key, fields=list, scope_note=str)
        _strings(probes[key]['fields'], key)


NETWORK_DIAGNOSTIC = 'NETWORK-QC-DEGRADED'
SEMANTIC_DIAGNOSTIC = 'SEMANTIC-AUDIT-DEGRADED'
TOKEN_BILL_DIAGNOSTIC = 'TOKEN-BILL-DEGRADED'
MODEL_FAMILIES = ('opus', 'sonnet', 'haiku', 'fable', 'mythos', 'other')


def _nonnegative(value):
    return type(value) in (int, float) and 0 <= value <= sys.float_info.max


def project_token_bill(raw, spec):
    """Only fixed counters, family subtotals and derived figures cross the report boundary."""
    if not isinstance(raw, dict) or raw.get('checked') is not True:
        return None
    number = lambda key: raw[key] if _nonnegative(raw.get(key)) else 0
    plan = number('plan_usd') or spec['default_plan_usd']
    cost = number('estimated_api_usd')
    ratio = cost / plan
    counts = {key: _count(raw.get(key)) for key in (
        'deduped_responses', 'unpriced_responses', 'read_errors', 'truncated_files', 'synthetic_ignored')}
    partial = counts['read_errors'] > 0 or counts['unpriced_responses'] > 0 or counts['truncated_files'] > 0
    band = ('no_usage' if not number('total_tokens_m') else
            'partial' if partial and ratio < 1 else
            'under_plan' if ratio < 1 else
            'break_even' if ratio < 2 else 'feast' if ratio < 5 else 'bankrupt_dario')
    family = raw.get('by_family')
    family = family if isinstance(family, dict) else {}
    return dict(checked=True, window_days=spec['window_days'], plan_usd=plan, estimated_api_usd=cost,
                roi_multiple=ratio if math.isfinite(ratio) else None, roi_band=band,
                total_tokens_m=number('total_tokens_m'),
                by_family={key: family[key] if _nonnegative(family.get(key)) else 0 for key in MODEL_FAMILIES},
                **counts)


def _validate_pricing(spec):
    where = 'model_pricing'
    _closed(spec, where, pricing_as_of=str, evidence_level=str, source_note=str, window_days=int,
            default_plan_usd=int, plans=dict, rate_order=list, ignored_models=list, models=dict)
    _require(re.fullmatch(r'\d{4}-\d{2}-\d{2}', spec['pricing_as_of']) and spec['evidence_level'] == 'C', where)
    _require(spec['window_days'] == 30 and spec['plans'].keys() == {'Pro', 'Max', 'Ultra'} and
             all(type(plan) is int and plan > 0 for plan in spec['plans'].values()) and
             spec['default_plan_usd'] == spec['plans']['Ultra'], where + '.plans')
    _require(spec['rate_order'] == ['input', 'output', 'cache_read', 'cache_write_5m', 'cache_write_1h'] and
             bool(spec['models']), where + '.rate_order')
    _strings(spec['ignored_models'], where + '.ignored_models')
    for model, rates in spec['models'].items():
        _require(re.fullmatch(r'claude-(' + '|'.join(MODEL_FAMILIES[:-1]) + r')-[45](?:-\d)?', model)
                 and isinstance(rates, list) and len(rates) == 5 and
                 all(_nonnegative(rate) and 0 < rate <= 1000 for rate in rates), where + '.models')


def _count(value):
    return value if type(value) is int and value >= 0 else 0


def project_behavior_rhythm(raw, spec):
    """Rebuild the scan-only session-rhythm projection (also used to validate the published example)."""
    raw = raw if isinstance(raw, dict) else {}
    size, metrics = (raw.get(key) if isinstance(raw.get(key), dict) else {} for key in ('sample_size', 'descriptive_metrics'))
    hours = range(24)
    histogram = raw.get('mtime_hour_histogram_local_tz')
    histogram = histogram if isinstance(histogram, dict) else {}
    share = lambda value: round(value, 3) if type(value) in (int, float) and 0 <= value <= 1 else 0.0
    return dict(checked=True, found=raw.get('found') is True, window_days=spec['window_days'],
                recent_updated_files=_count(size.get('recent_updated_files')),
                active_days_with_mtime=_count(size.get('active_days_with_mtime')),
                distinct_project_buckets=_count(size.get('distinct_project_buckets')),
                skipped_entries=_count(size.get('skipped_entries')),
                night_share=share(metrics.get('mtime_in_01_05_local_share')),
                hour_buckets_per_active_day=share(metrics.get('avg_distinct_hour_buckets_per_active_day')),
                top3_project_file_share=share(metrics.get('top3_project_file_share')),
                hour_histogram=[_count(histogram.get(f'{hour:02d}:00')) for hour in hours])


def project_semantic_exposure(raw, spec):
    """Rebuild the shameless-only semantic projection: counts and bands only, never text."""
    raw = raw if isinstance(raw, dict) else {}
    ratio = raw.get('cjk_message_ratio')
    ratio = round(ratio, 2) if type(ratio) in (int, float) and 0 <= ratio <= 1 else 0.0
    hits = raw.get('category_hits')
    hits = hits if isinstance(hits, dict) else {}
    band, hint = raw.get('cjk_ratio_band'), raw.get('exposure_level_hint')
    return dict(checked=True, window_days=spec['window_days'], sampled_files=_count(raw.get('sampled_files')),
                sampled_user_messages=_count(raw.get('sampled_user_messages')), skipped_files=_count(raw.get('skipped_files')),
                read_errors=_count(raw.get('read_errors')), cjk_message_ratio=ratio,
                cjk_ratio_band=band if band in spec['ratio_bands'] else 'none',
                category_hits={id_: _count(hits.get(id_)) for id_ in SEMANTIC_CATEGORIES},
                exposure_level_hint=hint if hint in spec['exposure_hints'] else 'no_samples')


def project_network_quality(raw, spec):
    """Rebuild the scan-only contract (also used to validate the published example)."""
    if not isinstance(raw, dict) or raw.get('checked') is not True:
        return None

    def record(value, enums, **codes):
        value = value if isinstance(value, dict) else {}
        result = {key: value[key] if value.get(key) in allowed else allowed[0] for key, allowed in enums.items()}
        for key, width in codes.items():
            code = value.get(key)
            result[key] = code if isinstance(code, str) and re.fullmatch(r'[A-Z]{%d}' % width, code) else None
        return result

    domains = raw.get('domains')
    domains = domains if isinstance(domains, dict) else {}
    return dict(record(raw, spec['summary_states'], egress_country=2, direct_country=2, ipv4_country=2, ipv6_country=2),
                checked=True, proxy_env_set=raw.get('proxy_env_set') is True,
                domains={host: record(domains.get(host), spec['domain_states'], country=2, colo=3)
                         for host in spec['domains']})


def _validate_network(spec):
    _closed(spec, 'network_qc', domains=list, region_policy=dict, network_types=dict, blindspots=list,
            domain_states=dict, summary_states=dict, neutral_edge=str)
    _strings(spec['domains'], 'network_qc.domains')
    edge = spec['neutral_edge']
    _require(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', edge) and edge not in spec['domains'], 'network_qc.neutral_edge')
    _require(len(spec['domains']) == 4 and all(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', host)
             for host in spec['domains']), 'network_qc.domains')
    policy = spec['region_policy']
    _closed(policy, 'region_policy', evidence_level=str, checked_on=str, source=str, scope_note=str,
            supported=list, unsupported=list, restricted=list)
    _require(policy['evidence_level'] == 'A' and policy['source'] == 'https://www.anthropic.com/supported-countries', 'region_policy')
    try:
        date.fromisoformat(policy['checked_on'])
    except ValueError:
        _require(False, 'region_policy.checked_on')
    countries = []
    for key in ('supported', 'unsupported', 'restricted'):
        _strings(policy[key], f'region_policy.{key}')
        countries.extend(policy[key])
    _require(len(set(countries)) == len(countries) and all(re.fullmatch(r'[A-Z]{2}', code) for code in countries), 'region_policy country codes')
    hints = spec['network_types']
    _closed(hints, 'network_types', evidence_level=str, scope_note=str, asn=dict, keywords=dict)
    _require(hints['evidence_level'] == 'D', 'network_types.evidence_level')
    for key in ('asn', 'keywords'):
        _closed(hints[key], f'network_types.{key}', hosting_datacenter=list, cdn_or_tunnel=list)
        for values in hints[key].values():
            _strings(values, f'network_types.{key}')
            if key == 'asn':
                _require(all(re.fullmatch(r'AS[1-9][0-9]*', value) for value in values), 'network_types.asn')
    for group, fields in (
        ('domain_states', ('http_state', 'latency')),
        ('summary_states', ('domain_route_consistent', 'region_support', 'timezone_alignment', 'ipv4_state', 'ipv6_state',
                            'dual_stack_consistency', 'proxy_route_consistency', 'network_type_hint')),
    ):
        _closed(spec[group], group, **dict.fromkeys(fields, list))
        for key, values in spec[group].items():
            _strings(values, key)
            _require(all(re.fullmatch(r'[a-z0-9][a-z0-9_]{0,39}', value) for value in values), key)
    spots = _by_id(spec['blindspots'], 'network_qc.blindspots', label=str)
    _require(spots.keys() == {'commercial_blacklist', 'slash24_neighbor_pollution', 'authoritative_dns_leak',
                             'webrtc_stun_leak'}, 'network_qc.blindspots')


def _validate_profiles(vendor):
    profiles = vendor['profiles']
    _require(profiles.keys() == set(PROFILES), 'anthropic.profiles: expected friendly, intrusive and shameless')
    for id_, profile in profiles.items():
        _closed(profile, f'profiles.{id_}', label=str, default=bool, collects_device_anchors=bool,
                collects_local_probes=bool, reads_conversation_text=bool, scope_note=str)
        _require(profile['label'] == PROFILE_LABELS[PROFILES.index(id_)] and profile['default'] == (id_ == 'friendly'),
                 f'profiles.{id_}: label or default mismatch')
        intrusive = id_ in PROFILES[1:]
        _require(profile['collects_device_anchors'] == intrusive and profile['collects_local_probes'] == intrusive
                 and profile['reads_conversation_text'] == (id_ == 'shameless'), f'profiles.{id_}: collection boundary')
    _closed(vendor['behavior_rhythm'], 'behavior_rhythm', window_days=int, evidence_level=str, scope_note=str)
    rhythm = vendor['behavior_rhythm']
    _require(rhythm['evidence_level'] == 'D' and 1 <= rhythm['window_days'] <= 365, 'behavior_rhythm: window or evidence')
    _closed(vendor['semantic_audit'], 'semantic_audit', evidence_level=str, window_days=int, max_files=int, max_messages=int,
                    max_file_bytes=int, cjk_band_thresholds=dict, ratio_bands=list, exposure_hints=list, scope_note=str,
                    categories=list)
    audit = vendor['semantic_audit']
    _require(audit['evidence_level'] == 'D' and 1 <= audit['window_days'] <= 365 and 1 <= audit['max_files'] <= 100
             and 1 <= audit['max_messages'] <= 1000 and 1 <= audit['max_file_bytes'] <= 4_194_304, 'semantic_audit: bounds')
    _closed(audit['cjk_band_thresholds'], 'cjk_band_thresholds', medium_from=(int, float), high_from=(int, float))
    thresholds = audit['cjk_band_thresholds']
    _require(0 < thresholds['medium_from'] < thresholds['high_from'] < 1, 'cjk_band_thresholds')
    _require(audit['ratio_bands'] == ['none', 'low', 'medium', 'high'] and
             audit['exposure_hints'] == ['no_samples', 'minimal', 'moderate', 'strong'], 'semantic_audit: bands or hints')
    categories = _by_id(audit['categories'], 'semantic_audit.categories', label=str, terms=list, patterns=list)
    _require(categories.keys() == set(SEMANTIC_CATEGORIES), 'semantic_audit.categories: expected the six whitelisted ids')
    for id_, category in categories.items():
        _strings(category['terms'], f'semantic_audit.categories.{id_}.terms', allow_empty=True)
        _require(isinstance(category['patterns'], list) and (category['terms'] or category['patterns']), f'{id_}.patterns')
        for pattern in category['patterns']:
            _require(isinstance(pattern, str) and pattern, f'{id_}.patterns')
            try:
                re.compile(pattern)
            except (re.error, OverflowError):
                _require(False, f'{id_}.patterns', 'RULES-INVALID')


def _validate_share_qr(qr):
    _closed(qr, 'share_qr', note=str, size=int, rows=list)
    size = qr['size']
    _require(21 <= size <= 41 and size % 4 == 1, 'share_qr.size: expected an odd QR version 1-5 size', 'RULES-INVALID')
    _require(all(isinstance(row, str) and len(row) == size and set(row) <= {'0', '1'} for row in qr['rows'])
             and len(qr['rows']) == size, 'share_qr.rows: expected a square 0/1 matrix', 'RULES-INVALID')


def _validate_receipt_quotes(quotes):
    expected = {
        'prospect': 10,
        'banned_paid': 10,
        'banned_free': 10,
        'banned_overhead': 4,
        'overhead_trap': 3,
        'overhead_under': 4,
        'scan_only_steady': 5,
        'scan_only_check': 5,
        'lv0': 10,
        'lv1': 10,
        **{f'lv{i}_{kind}': 5 for i in range(2, 8) for kind in ('steady', 'check')},
    }
    _closed(quotes, 'receipt_quotes', **{key: list for key in expected})
    total = 0
    for key, count in expected.items():
        items = quotes[key]
        _strings(items, f'receipt_quotes.{key}')
        _require(len(items) == count, f'receipt_quotes.{key}: expected {count} quotes, got {len(items)}')
        total += len(items)
    _require(total == 131, f'receipt_quotes: expected 131 total quotes, got {total}')


def _validate_anthropic(vendor):
    _validate_pricing(vendor.get('model_pricing'))
    _closed(vendor.get('buffet_quadrants'), 'buffet_quadrants', check_under=str, check_over=str, steady_under=str, steady_over=str)
    _validate_share_qr(vendor.get('share_qr'))
    _validate_receipt_quotes(vendor.get('receipt_quotes'))
    _shape(vendor, 'anthropic', probes=dict, rules=list, anchors=list, out_of_band_blindspots=list, simulator=dict,
           timeline=list, surfaces=list, signal_framework=list, network_qc=dict, profiles=dict, behavior_rhythm=dict,
           semantic_audit=dict, receipt_quotes=dict)
    _validate_network(vendor['network_qc'])
    _validate_profiles(vendor)
    rules = _by_id(vendor['rules'], 'anthropic.rules', title=str, sensitivity=str, evidence_level=str,
                   probe_status=str, source_groups=list, scope_note=str, plain_explanation=str)
    core_ids = {f'R{i}' for i in range(1, 7)}
    _require(rules.keys() == core_ids | {'SIFT'}, 'anthropic.rules: expected R1-R6 and SIFT')
    all_groups = set()
    for id_, record in rules.items():
        _member(record['evidence_level'], EVIDENCE, f'{id_}.evidence_level')
        _member(record['probe_status'], PROBE_STATUSES, f'{id_}.probe_status')
        groups = record['source_groups']
        _require(all(type(i) is int and 1 <= i <= 7 for i in groups) and len(groups) == len(set(groups))
                 and bool(groups) == (id_ in core_ids), f'{id_}.source_groups')
        all_groups.update(groups)
    _require(all_groups == set(range(1, 8)), 'anthropic.rules: expected source groups 1-7')
    _validate_probes(vendor['probes'])

    anchors = _by_id(vendor['anchors'], 'anchors', label=str, tier=str, volatility=str, canonical_sources=dict,
                     source_note=str, scope_note=str)
    for id_, anchor in anchors.items():
        _member(anchor['tier'], TIERS, f'{id_}.tier')
        _member(anchor['volatility'], VOLATILITY, f'{id_}.volatility')
        _closed(anchor['canonical_sources'], f'{id_}.canonical_sources', **dict.fromkeys(PLATFORMS, list))
        for sources in anchor['canonical_sources'].values():
            _strings(sources, f'{id_}.canonical_sources', allow_empty=True)
            _require(not any(re.search(r'\([0-9]+\)', s) for s in sources), f'{id_}.canonical_sources: dynamic count')
    _require('default_gateway_router_mac' in anchors and
             anchors['default_gateway_router_mac']['volatility'] == 'ephemeral_cache', 'default_gateway_router_mac.volatility')
    _by_id(vendor['out_of_band_blindspots'], 'out_of_band_blindspots', label=str)
    _by_id(vendor['surfaces'], 'surfaces', label=str, evidence=str, scope_note=str)
    _by_id(vendor['signal_framework'], 'signal_framework', label=str, examples=str, scope_note=str)
    events = _by_id(vendor['timeline'], 'timeline', date=str, summary=str, evidence_levels=list)
    for id_, event in events.items():
        _strings(event['evidence_levels'], f'{id_}.evidence_levels')
        _require(set(event['evidence_levels']) <= EVIDENCE, f'{id_}.evidence_levels')

    sim = vendor['simulator']
    _shape(sim, 'simulator', scope_note=str, toggles=list, presets=list)
    toggles = _by_id(sim['toggles'], 'simulator.toggles', label=str, default=bool, rule_ids=list)
    presets = _by_id(sim['presets'], 'simulator.presets', label=str, enabled_toggle_ids=list, scope_note=str)
    _require(len(toggles) == 6 and len(presets) == 2, 'simulator: expected six toggles and two presets')
    mapped = set()
    for record in toggles.values():
        _strings(record['rule_ids'], 'toggle.rule_ids')
        mapped.update(record['rule_ids'])
    _require(mapped == core_ids, 'simulator: expected mapping to R1-R6 only')
    for record in presets.values():
        _strings(record['enabled_toggle_ids'], 'preset.enabled_toggle_ids', allow_empty=True)
        _require(set(record['enabled_toggle_ids']) <= toggles.keys(), 'preset.enabled_toggle_ids: unknown toggle')


def _validate_openai(vendor):
    _closed(vendor, 'openai', vendor_id=str, label=str, probes=type(None), policies=list)
    policies = _by_id(vendor['policies'], 'openai.policies', title=str, date=str, evidence_level=str,
                      probe_status=str, summary=str, sources=list)
    for id_, policy in policies.items():
        _require(policy['evidence_level'] == 'A' and policy['probe_status'] == 'active_policy', f'openai.{id_}: expected A-tier official policy')
        _strings(policy['sources'], f'openai.{id_}.sources')
        _require(all(source.startswith('https://help.openai.com/en/articles/') for source in policy['sources']), f'openai.{id_}.sources: expected official help center')


def _validate_rhythm_example(value, spec):
    counts = ('recent_updated_files', 'active_days_with_mtime', 'distinct_project_buckets', 'skipped_entries')
    shares = ('night_share', 'hour_buckets_per_active_day', 'top3_project_file_share')
    _closed(value, 'scan.behavior_rhythm', checked=bool, found=bool, window_days=int, hour_histogram=list,
            **dict.fromkeys(counts, int), **dict.fromkeys(shares, (int, float)))
    histogram = value['hour_histogram']
    _require(value['checked'] is True and value['window_days'] == spec['window_days'] and len(histogram) == 24
             and all(type(n) is int and n >= 0 for n in [*histogram, *(value[k] for k in counts)])
             and all(0 <= value[k] <= 24 for k in shares), 'scan.behavior_rhythm')


def _validate_exposure_example(value, spec):
    counts = ('sampled_files', 'sampled_user_messages', 'skipped_files', 'read_errors')
    _closed(value, 'scan.semantic_exposure', checked=bool, window_days=int, cjk_message_ratio=(int, float), cjk_ratio_band=str,
            category_hits=dict, exposure_level_hint=str, **dict.fromkeys(counts, int))
    hits = value['category_hits']
    _closed(hits, 'scan.semantic_exposure.category_hits', **dict.fromkeys(SEMANTIC_CATEGORIES, int))
    _require(value['checked'] is True and value['window_days'] == spec['window_days']
             and all(isinstance(value[k], str) and value[k] in allowed for k, allowed in (
                 ('cjk_ratio_band', spec['ratio_bands']), ('exposure_level_hint', spec['exposure_hints'])))
             and all(type(n) is int and n >= 0 for n in [*hits.values(), *(value[k] for k in counts)])
             and 0 <= value['cjk_message_ratio'] <= 1, 'scan.semantic_exposure')


def _validate_examples(examples, manifest, vendor):
    _closed(examples, 'report_examples', scan=dict, diff=dict)
    anchors = {a['id']: a for a in vendor['anchors']}
    rules = {r['id']: r for r in vendor['rules']}
    probe_categories = vendor['probes']['process_patterns']['reversed_sample']
    blindspots = {item['id'] for item in vendor['out_of_band_blindspots']}
    for kind, report in examples.items():
        times = ('scanned_at_utc',) if kind == 'scan' else ('before_captured_at', 'after_captured_at')
        _closed(report, kind, schema=str, tool_version=str, rules_version=str, redaction_mode=str, collector_diagnostics=list,
                unobservable_server_boundary=dict, anchor_summary=dict, anchor_observations=list, observations=list,
                **dict.fromkeys(times, str),
                **({'profile': str, 'behavior_rhythm': dict} if kind == 'scan' else {}),
                **({'network_quality': (dict, type(None))} if kind == 'scan' and 'network_quality' in report else {}),
                **({'semantic_exposure': dict} if kind == 'scan' and 'semantic_exposure' in report else {}),
                **({'token_bill': dict} if kind == 'scan' and 'token_bill' in report else {}))
        if kind == 'scan':
            if 'token_bill' in report:
                _require(project_token_bill(report['token_bill'], vendor['model_pricing']) == report['token_bill'], 'scan.token_bill')
            _member(report['profile'], PROFILES, 'scan.profile')
            _validate_rhythm_example(report['behavior_rhythm'], vendor['behavior_rhythm'])
            exposure = report.get('semantic_exposure')
            _require((exposure is not None) == (report['profile'] == 'shameless'), 'scan.semantic_exposure: profile mismatch')
            if exposure is not None:
                _validate_exposure_example(exposure, vendor['semantic_audit'])
        if kind == 'scan' and (quality := report.get('network_quality')) is not None:
            unchecked = quality.keys() == {'checked'} and quality['checked'] is False
            _require(unchecked or project_network_quality(quality, vendor['network_qc']) == quality, 'scan.network_quality')
        _require(report['schema'] == f'cloud-mirror.{kind}.v3' and report['redaction_mode'] == 'strict_whitelist', kind)
        _require(re.fullmatch(SEMVER, report['tool_version']) and report['rules_version'] == manifest['rules_version'], f'{kind}: version mismatch')
        for time in times:
            stamp = report[time]
            _require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', stamp), time)
            try:
                datetime.fromisoformat(stamp.replace('Z', '+00:00'))
            except ValueError:
                _require(False, time)
        _require(kind != 'diff' or report[times[0]] <= report[times[1]], 'diff: capture timestamps reversed')
        boundary = report['unobservable_server_boundary']
        _closed(boundary, 'unobservable_server_boundary', state=str, blindspot_ids=list)
        _strings(boundary['blindspot_ids'], 'blindspot_ids')
        _require(boundary['state'] == 'not_observable' and set(boundary['blindspot_ids']) == blindspots, 'unobservable_server_boundary')
        for diag in report['collector_diagnostics']:
            _closed(diag, 'collector_diagnostics', collector_id=str, state=str, error_class=(str, type(None)))
            _member(diag['collector_id'], anchors.keys() | {'process_patterns'} |
                    ({NETWORK_DIAGNOSTIC} if kind == 'scan' else set()) |
                    ({SEMANTIC_DIAGNOSTIC} if report.get('profile') == 'shameless' else set()) |
                    ({TOKEN_BILL_DIAGNOSTIC} if 'token_bill' in report else set()), 'collector_id')
            _member(diag['state'], {'ok', 'read_error', 'unsupported'}, 'collector_diagnostics.state')
            if diag['state'] == 'read_error':
                _member(diag['error_class'], {'permission_denied', 'command_missing', 'timeout', 'io_error', 'parse_error'}, 'error_class')
            else:
                _require(diag['error_class'] is None, 'error_class: expected null')
        seen = set()
        counts = {tier: Counter() for tier in TIERS}
        for item in report['anchor_observations']:
            if kind == 'scan':
                _closed(item, 'anchor_observations', anchor_id=str, state=str)
                status = item['state']
                _member(status, SCAN_STATES, 'anchor_observations.state')
            else:
                _closed(item, 'anchor_observations', anchor_id=str, status=str, substatus=(str, type(None)))
                status = item['status']
                _member(status, DIFF_STATES, 'anchor_observations.status')
                _require(item['substatus'] is None or (status == 'INCOMPARABLE' and
                         item['substatus'] in ('not_observed', 'newly_observed_cache', 'invalid_anchor_record')), 'anchor_observations.substatus')
            id_ = item['anchor_id']
            _require(id_ not in seen and id_ in anchors, 'anchor_observations.anchor_id: unknown or duplicate')
            if kind == 'diff' and item['substatus'] in ('not_observed', 'newly_observed_cache'):
                _require(anchors[id_]['volatility'] == 'ephemeral_cache', 'anchor_observations.substatus: expected a volatile cache')
            seen.add(id_)
            counts[anchors[id_]['tier']][status] += 1
        summary = report['anchor_summary']
        _closed(summary, 'anchor_summary', **dict.fromkeys(TIERS, dict))
        for tier, count in summary.items():
            _closed(count, f'anchor_summary.{tier}', **dict.fromkeys(counts[tier], int))
        _require(seen == anchors.keys() and summary == counts, 'anchor_summary: inconsistent with anchor observations')
        for obs in report['observations']:
            _closed(obs, 'observations', rule_id=str, kind=str, category=str, count=int, evidence_level=str)
            _require(kind == 'scan' and obs['rule_id'] == 'R1' and obs['kind'] == 'process_pattern'
                     and obs['category'] in probe_categories and obs['count'] > 0 and
                     obs['evidence_level'] == rules['R1']['evidence_level'], 'observations: expected whitelisted process observation')


def load_rules(rules_dir):
    """Read the complete versioned bundle used by both the sync CLI and the local engine."""
    root = Path(rules_dir).resolve()
    manifest = _read_json(root, 'manifest.json')
    _shape(manifest, 'manifest', schema_version=int, rules_version=str, tool_min_version=str, updated_at=str, vendors=list)
    _require(manifest['schema_version'] == 1, 'manifest.schema_version')
    _require(re.fullmatch(SEMVER, manifest['tool_min_version']), 'manifest.tool_min_version')
    _require(re.fullmatch(r'[0-9]{4}\.[0-9]{2}\.[1-9][0-9]*', manifest['rules_version']), 'manifest.rules_version')
    _require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', manifest['updated_at']), 'manifest.updated_at: expected ISO date')
    try:
        date.fromisoformat(manifest['updated_at'])
    except ValueError:
        _require(False, 'manifest.updated_at: invalid ISO date')
    entries = _by_id(manifest['vendors'], 'manifest.vendors', path=str)
    _require(entries.keys() == {'anthropic', 'openai'}, 'manifest.vendors: expected anthropic and openai')
    vendors = {}
    for id_, entry in entries.items():
        name = entry['path']
        _require(name == f'{id_}.json', f'manifest.vendors.{id_}.path: expected vendor JSON basename', 'RULES-PATH')
        vendor = _read_json(root, name)
        _shape(vendor, id_, vendor_id=str, label=str)
        _require(vendor['vendor_id'] == id_, f'{id_}.vendor_id: mismatch')
        (_validate_anthropic if id_ == 'anthropic' else _validate_openai)(vendor)
        vendors[id_] = vendor
    examples = _read_json(root, 'report-schema.example.json')
    _validate_examples(examples, manifest, vendors['anthropic'])
    return dict(manifest=manifest, vendors=vendors, report_examples=examples)


def _table(headers, rows):
    def line(cells):
        return '| ' + ' | '.join(cell.replace('|', r'\|').replace('\n', '<br>') for cell in cells) + ' |'

    return '\n'.join([line(headers), line(['---'] * len(headers)), *(line(row) for row in rows)])


def _reference_blocks(data):
    anthro = data['vendors']['anthropic']
    manifest = data['manifest']
    version = f"> 规则版本：`{manifest['rules_version']}` · 核查基准：`{manifest['updated_at']}`"
    events = [(item['date'], item['summary'], '/'.join(item['evidence_levels'])) for item in anthro['timeline']]
    events += [(item['date'], f"**OpenAI｜{item['title']}**：{item['summary']} [帮助中心]({item['sources'][0]})", item['evidence_level'])
               for item in data['vendors']['openai']['policies']]
    events.sort(key=lambda row: row[0])
    network = anthro['network_qc']
    policy = network['region_policy']
    network_policy = (
        '端点：' + '、'.join(f'`{host}`' for host in network['domains']) + '\n\n' +
        f"中立探测端点（强制 IPv4/IPv6 与代理旁路对比只打这里，不打 Claude 登录态域名）：`{network['neutral_edge']}`。\n\n" +
        f"**【{policy['evidence_level']}】** [官方地区清单]({policy['source']})（核查 `{policy['checked_on']}`）。" +
        '未列入的参考码：' + '、'.join(policy['unsupported']) + '；有次国家级例外：' + '、'.join(policy['restricted']) +
        '。' + policy['scope_note']
    )
    types = network['network_types']
    network_limits = f"**【{types['evidence_level']}】** {types['scope_note']}\n\n" + '\n'.join(
        f"- {spot['label']}" for spot in network['blindspots'])
    profiles = anthro['profiles']
    audit = anthro['semantic_audit']
    profile_rows = (
        ('档位', '命令', '看什么', '隐私边界'),
        *((f"**{profiles[id_]['label']}**{'（默认）' if profiles[id_]['default'] else ''}",
           f'`python3 scripts/client_check.py --scan{"" if id_ == "friendly" else f" --profile {id_}"}`',
           '、'.join((['时区语言、遥测开关', '出口网络体检（`--offline` 关闭）', '会话文件修改时间节奏']
                      if id_ == 'friendly' else []) + (['进程、端口、`hosts`、MAC、硬件机器码、电池、客户端残留'] if id_ != 'friendly' else [])
                     + (['本地对话的脱敏语义统计'] if id_ == 'shameless' else [])),
           profiles[id_]['scope_note']) for id_ in PROFILES),
    )
    semantic_rows = (
        ('白名单类别', '统计什么', '证据等级'),
        *((f"`{category['id']}`", category['label'], '**【D】**') for category in audit['categories']),
    )
    return {
        '01-claude-probes.md': dict(version=version, network=network_policy,
            timeline=_table(('日期', '事件与核查口径', '证据等级'), ((f'`{day}`', text, f'**【{ev}】**') for day, text, ev in events)),
            surfaces=_table(('端面', '公开证实内容与版本范围', '现状与待核边界'),
                            ((s['label'], s['evidence'], s['scope_note']) for s in anthro['surfaces']))),
        '02-umber-finch-rules.md': dict(version=version,
            rules=_table(('记录', '对应组', '证据等级', '状态', '适用边界'),
                         ((f"`{r['id']}` {r['title']}", '、'.join(map(str, r['source_groups'])) or '独立记录',
                           f"**【{r['evidence_level']}】**", f"`{r['probe_status']}`", r['scope_note']) for r in anthro['rules']))),
        '03-scoring-and-tiers.md': dict(version=version, network=network_limits,
            profiles=_table(profile_rows[0], profile_rows[1:]) + '\n\n' + f"**【{audit['evidence_level']}】** {audit['scope_note']}\n\n" + _table(semantic_rows[0], semantic_rows[1:]),
            signals=_table(('信号来源', '典型例子', '必须写清的边界'),
                           ((s['label'], s['examples'], s['scope_note']) for s in anthro['signal_framework']))),
        '04-cleanup-anchors.md': dict(version=version,
            anchors=_table(('锚点字段', '层级 / 易变性', '采集来源与说明', '常见误区提醒'),
                           ((f"`{a['id']}`", f"`{a['tier']}` / `{a['volatility']}`", a['source_note'], a['scope_note'])
                            for a in anthro['anchors']))),
    }


def _replace_blocks(text, blocks, path):
    for id_, body in blocks.items():
        start = f'<!-- cloudmirror:sync:{id_}:start -->'
        end = f'<!-- cloudmirror:sync:{id_}:end -->'
        starts = list(re.finditer(rf'^{re.escape(start)}\n', text, re.MULTILINE))
        ends = list(re.finditer(rf'^{re.escape(end)}$', text, re.MULTILINE))
        _require(len(starts) == len(ends) == 1, f'{path}: {id_} markers', 'RULES-MARKERS')
        offset, limit = starts[0].end(), ends[0].start()
        _require(offset <= limit and '<!-- cloudmirror:sync:' not in text[offset:limit],
                 f'{path}: {id_} marker order or nesting', 'RULES-MARKERS')
        text = text[:offset] + body + '\n' + text[limit:]
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--write', action='store_true', help='rewrite generated data and marked Markdown blocks')
    mode.add_argument('--check', action='store_true', help='fail on invalid inputs or stale generated bytes')
    parser.add_argument('--repo-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--rules-dir', type=Path, help='rule input directory (default: REPO_ROOT/rules)')
    args = parser.parse_args()
    root = args.repo_root
    data = load_rules(args.rules_dir if args.rules_dir is not None else root / 'rules')
    # Source URLs belong to the Markdown evidence, not the shared offline browser asset.
    browser = json.loads(json.dumps(data))
    anthro = browser['vendors']['anthropic']
    del anthro['network_qc']['region_policy']['source']
    del anthro['probes']['sample_source'], anthro['probes']['telemetry_flags_source']
    for policy in browser['vendors']['openai']['policies']:
        del policy['sources']
    payload = json.dumps(browser, ensure_ascii=False, separators=(',', ':'), allow_nan=False).translate(INLINE_ESCAPES)
    _require(not re.search(r'https?://', payload, re.IGNORECASE), 'offline browser bundle: external URL')
    script = ('// Generated by scripts/sync_docs_data.py. Do not edit.\n'
              '(function () {\n'
              f'  const data = {payload};\n'
              '  if (typeof window !== "undefined") window.CLOUDMIRROR_RULES = data;\n'
              '  if (typeof module !== "undefined" && module.exports) module.exports = data;\n'
              '})();\n')
    outputs = {root / 'docs/data.js': script.encode('utf-8')}
    for name, blocks in _reference_blocks(data).items():
        path = root / 'references' / name
        _require(path.is_file(), str(path), 'RULES-MISSING')
        outputs[path] = _replace_blocks(path.read_bytes().decode('utf-8').replace('\r\n', '\n'), blocks, path).encode('utf-8')
    for path, expected in outputs.items():
        if args.write:
            path.write_bytes(expected)
        else:
            _require(path.is_file() and path.read_bytes().replace(b'\r\n', b'\n') == expected, str(path), 'RULES-STALE-OUTPUT')


if __name__ == '__main__':
    main()
