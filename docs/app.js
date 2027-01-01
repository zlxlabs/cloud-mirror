/* CloudMirror (云镜) three-view front end.
 * Classic browser script on purpose: `<script type="module">` is blocked by CORS on file://.
 * The same file is loaded by tests/test_web_redaction.mjs through the conditional CommonJS export.
 * Every string that originates from a report JSON is rendered with DOM constructors / textContent only.
 */
(function (global) {
  'use strict';

  var MAX_REPORT_BYTES = 2 * 1024 * 1024;
  var SCAN_SCHEMA = 'cloud-mirror.scan.v3';
  var DIFF_SCHEMA = 'cloud-mirror.diff.v3';
  var ERROR_INVALID_REPORT = 'INVALID-REPORT-PAYLOAD';
  var REPO_LABEL = 'github.com/zlxlabs/cloud-mirror';
  var VIEWS = ['simulator', 'framework', 'report'];

  var TIERS = ['app_soft', 'os_hard', 'hw_hard', 'lan_anchor'];
  var TIER_LABEL = { app_soft: '应用软标', os_hard: '系统硬标', hw_hard: '硬件硬标', lan_anchor: '局域网标' };
  var TIER_HINT = {
    app_soft: '清应用缓存就可能变化的一层',
    os_hard: '重装应用不变，通常要重装系统才变',
    hw_hard: '重装系统也不变的物理标识',
    lan_anchor: '取决于所连网络，不是设备本身',
  };
  var DIFF_STATUSES = ['UNCHANGED', 'CHANGED', 'CONFIRMED_REMOVED', 'ADDED', 'INCOMPARABLE'];
  var DIFF_STATUS_LABEL = { UNCHANGED: '未变化', CHANGED: '已变化', CONFIRMED_REMOVED: '确认已清除', ADDED: '新增', INCOMPARABLE: '不可比' };
  var DIFF_STATUS_HINT = {
    UNCHANGED: '两次采集来源一致且本地摘要完全相同。',
    CHANGED: '两次采集来源一致且本地摘要已变化。',
    CONFIRMED_REMOVED: '旧快照存在，本次确认已不存在。',
    ADDED: '旧快照不存在，本次新增存在。',
    INCOMPARABLE: '任一次读取失败或不支持、两次均不存在或采集来源变化——绝不当作「已清除」或「已变化」。',
  };
  var SUBSTATUS_HINT = {
    not_observed: '本次未观察到（邻居缓存缺失不等于已清除）',
    newly_observed_cache: '本次新观察到（缓存出现不等于新增设备）',
    invalid_anchor_record: '锚点记录无效，无法对比',
  };
  var SCAN_STATES = ['present', 'absent', 'read_error', 'unsupported', 'missing'];
  var SCAN_STATE_LABEL = { present: '存在', absent: '不存在', read_error: '读取失败', unsupported: '不支持', missing: '缺失' };
  var PROBE_STATUS_LABEL = { removed: '历史已移除', active_policy: '现行政策', server_blackbox: '服务端黑盒' };
  var PROBE_STATUS_CLASS = { removed: 'status-removed', active: 'status-active', blackbox: 'status-blackbox' };
  var KIND_LABEL = { scan: '本机体检单', diff: '清理验身单' };
  var DIGEST_WARNING = '含本地截断哈希，禁止直接对外转发';
  var EVIDENCE_LEVELS = ['A', 'B', 'C', 'D'];
  var PROFILE_IDS = ['friendly', 'intrusive', 'shameless'];
  var CJK_BANDS = ['none', 'low', 'medium', 'high'];
  var EXPOSURE_HINTS = ['no_samples', 'minimal', 'moderate', 'strong'];
  var CJK_BAND_LABEL = { none: '无中文消息', low: '中文占比低', medium: '中文占比中等', high: '中文占比高' };
  var EXPOSURE_LABEL = { no_samples: '无样本', minimal: '暴露面很小', moderate: '暴露面中等', strong: '暴露面较强' };

  // ---------------------------------------------------------------- helpers

  function plain(text) {
    return String(text === null || text === undefined ? '' : text)
      .replace(/\*\*(.+?)\*\*/g, '$1')
      .replace(/`([^`]+)`/g, '$1');
  }

  function isPlainObject(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }

  function byteLengthOf(value) {
    if (typeof value === 'string') return new TextEncoder().encode(value).length;
    if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) return value.byteLength;
    if (ArrayBuffer.isView(value)) return value.byteLength;
    return -1;
  }

  function decodeBytes(value) {
    if (typeof value === 'string') return value;
    return new TextDecoder('utf-8').decode(value instanceof ArrayBuffer ? value : value.buffer);
  }

  function invalid(reason, message) {
    return { ok: false, error: { code: ERROR_INVALID_REPORT, reason: reason, message: message } };
  }

  function tooLargeError(bytes) {
    return invalid('too_large', '文件约 ' + (bytes / 1048576).toFixed(1) + ' MB，超过 2 MB 上限，已在读取前拒绝。请改用 --scan / --diff 输出的脱敏 JSON。');
  }

  function probeStatusOf(raw) {
    if (raw === 'server_blackbox') return { raw: raw, label: PROBE_STATUS_LABEL.server_blackbox, className: PROBE_STATUS_CLASS.blackbox };
    if (raw === 'active_policy') return { raw: raw, label: PROBE_STATUS_LABEL.active_policy, className: PROBE_STATUS_CLASS.active };
    var removed = /^removed_in_(.+)$/.exec(String(raw || ''));
    if (removed) return { raw: raw, label: PROBE_STATUS_LABEL.removed + ' · ' + removed[1], className: PROBE_STATUS_CLASS.removed };
    return { raw: String(raw || ''), label: plain(raw) || '状态未知', className: 'status-unknown' };
  }

  // ---------------------------------------------------------------- simulator

  function describeRule(rule) {
    return {
      id: rule.id,
      title: rule.title,
      sensitivity: rule.sensitivity,
      evidenceLevel: rule.evidence_level,
      probeStatus: probeStatusOf(rule.probe_status),
      plainExplanation: plain(rule.plain_explanation),
      scopeNote: plain(rule.scope_note),
    };
  }

  function evaluateSimulator(rules, state) {
    var anthro = rules.vendors.anthropic;
    var simulator = anthro.simulator;
    var enabled = new Set((state && state.enabled) || []);
    var toggles = simulator.toggles.map(function (toggle) {
      return { id: toggle.id, label: toggle.label, enabled: enabled.has(toggle.id), ruleIds: toggle.rule_ids.slice() };
    });
    var clientRules = anthro.rules.filter(function (rule) { return rule.id !== 'SIFT'; }).map(function (rule) {
      var hitBy = toggles.filter(function (toggle) { return toggle.enabled && toggle.ruleIds.indexOf(rule.id) !== -1; });
      var described = describeRule(rule);
      described.hit = hitBy.length > 0;
      described.hitByToggleIds = hitBy.map(function (toggle) { return toggle.id; });
      return described;
    });
    var sameSet = function (a, b) { return a.size === b.length && b.every(function (id) { return a.has(id); }); };
    var presets = simulator.presets.map(function (preset) {
      return { id: preset.id, label: preset.label, scopeNote: plain(preset.scope_note), active: sameSet(enabled, preset.enabled_toggle_ids) };
    });
    return {
      toggles: toggles,
      rules: clientRules,
      sift: describeRule(anthro.rules.filter(function (rule) { return rule.id === 'SIFT'; })[0]),
      boundary: { title: '客户端全绿 ≠ 服务端免封', probeStatus: probeStatusOf('server_blackbox'), text: plain(simulator.scope_note) },
      presets: presets,
    };
  }

  function simulatorShareModel(result) {
    var hit = result.rules.filter(function (rule) { return rule.hit; });
    var lines = result.toggles.map(function (toggle) { return (toggle.enabled ? '☑ ' : '☐ ') + toggle.label; });
    var sections = [{ heading: '我勾选的环境', lines: lines }];
    sections.push({
      heading: hit.length ? '点亮的规则（仅证据说明）' : '没有点亮任何规则',
      lines: hit.length
        ? hit.map(function (rule) { return rule.id + ' ' + rule.title + '〔证据 ' + rule.evidenceLevel + ' · ' + rule.probeStatus.label + '〕'; })
        : ['未点亮不能推出免封，只表示这些开关未勾选。'],
    });
    sections.push({
      heading: '独立说明',
      lines: [result.sift.id + ' ' + result.sift.title + '〔证据 ' + result.sift.evidenceLevel + ' · ' + result.sift.probeStatus.label + '〕'],
    });
    return {
      title: 'CloudMirror 云镜 · 沙盘结论卡',
      subtitle: '互动沙盘（脱敏）',
      warning: null,
      sections: sections,
      footer: [result.boundary.title + '：' + result.boundary.text, '边界声明：仅点亮公开证据说明，不模拟评分、关联或封禁。', '免费开源自查与规则图解：' + REPO_LABEL],
    };
  }

  // ---------------------------------------------------------------- report validation

  function checkShape(report, kind) {
    var observations = report.anchor_observations;
    if (!Array.isArray(observations) || !isPlainObject(report.anchor_summary)) return '缺少 anchor_observations / anchor_summary 结构。';
    var stateKey = kind === 'diff' ? 'status' : 'state';
    var allowed = kind === 'diff' ? DIFF_STATUSES : SCAN_STATES;
    var anchorIds = new Set();
    for (var i = 0; i < observations.length; i += 1) {
      var item = observations[i];
      if (!isPlainObject(item) || typeof item.anchor_id !== 'string' || allowed.indexOf(item[stateKey]) === -1) {
        return 'anchor_observations 第 ' + (i + 1) + ' 项缺少合法的 anchor_id / ' + stateKey + '。';
      }
      if (anchorIds.has(item.anchor_id)) return 'anchor_observations 含重复锚点 ' + item.anchor_id.slice(0, 40) + '。';
      anchorIds.add(item.anchor_id);
    }
    if (kind === 'diff' && observations.some(function (item) { return item.substatus !== null && item.substatus !== undefined && !(item.status === 'INCOMPARABLE' && SUBSTATUS_HINT[item.substatus]); })) {
      return 'anchor_observations 的 substatus 只能伴随 INCOMPARABLE 出现。';
    }
    if (report.observations !== undefined && !Array.isArray(report.observations)) return 'observations 必须是数组。';
    if (report.collector_diagnostics !== undefined && !Array.isArray(report.collector_diagnostics)) return 'collector_diagnostics 必须是数组。';
    return null;
  }

  function reportHasDigests(report) {
    return report.redaction_mode === 'local_digests' || report.redaction_mode === 'include_digests' || report.include_digests === true;
  }

  function validateOne(report) {
    if (!isPlainObject(report)) return invalid('not_object', '报告内容不是 JSON 对象，无法解析。');
    var kind = report.schema === DIFF_SCHEMA ? 'diff' : report.schema === SCAN_SCHEMA ? 'scan' : null;
    if (!kind) {
      return invalid('unsupported_schema', '暂不支持的报告格式（schema）或旧版本输出。请用当前版本的 CloudMirror 重新生成 --scan / --diff 报告。');
    }
    var problem = checkShape(report, kind);
    if (problem) return invalid('malformed', '报告结构不完整：' + problem);
    var digests = reportHasDigests(report);
    return { ok: true, kind: kind, report: report, hasDigests: digests };
  }

  function validateReportInput(raw) {
    var bytes = byteLengthOf(raw);
    if (bytes < 0) return invalid('unsupported_type', '无法识别的输入类型，请提供 JSON 文本或文件。');
    if (bytes > MAX_REPORT_BYTES) return tooLargeError(bytes);
    var text = decodeBytes(raw).trim();
    if (!text) return invalid('empty', '文件是空的，没有可解析的报告内容。');
    var parsed;
    try {
      parsed = JSON.parse(text);
    } catch (error) {
      return invalid('bad_json', '文件不是合法 JSON（' + error.message.slice(0, 80) + '）。请确认拖入的是 --scan / --diff 输出的 .json 文件。');
    }
    if (!isPlainObject(parsed)) return invalid('not_object', '报告内容不是 JSON 对象，无法解析。');
    if (parsed.schema === undefined && (isPlainObject(parsed.diff) || isPlainObject(parsed.scan))) {
      // Bundled sample layout: { "scan": {...}, "diff": {...} } — take the first usable member.
      var members = ['diff', 'scan'].filter(function (key) { return isPlainObject(parsed[key]); });
      var outcome = null;
      for (var i = 0; i < members.length && !outcome; i += 1) {
        var attempt = validateOne(parsed[members[i]]);
        if (attempt.ok || attempt.error.reason !== 'unsupported_schema') outcome = attempt;
      }
      return outcome || invalid('unsupported_schema', '暂不支持的报告格式（schema）或旧版本输出。请用当前版本的 CloudMirror 重新生成 --scan / --diff 报告。');
    }
    return validateOne(parsed);
  }

  // ---------------------------------------------------------------- share sanitising

  function safeVersion(value) {
    return typeof value === 'string' && /^\d+(\.\d+){0,3}[A-Za-z0-9.\-]*$/.test(value) ? value : null;
  }

  function safeDate(value) {
    var match = typeof value === 'string' ? /^(\d{4}-\d{2}-\d{2})T/.exec(value) : null;
    return match ? match[1] : null;
  }

  function safeCount(value) {
    return typeof value === 'number' && isFinite(value) && value >= 0 ? Math.min(Math.floor(value), 9999) : 0;
  }

  function sanitizeNetwork(raw, spec) {
    if (!isPlainObject(raw) || raw.checked !== true) return null;
    var project = function (row, enums, codes) {
      row = isPlainObject(row) ? row : {};
      var safe = {};
      Object.keys(enums).forEach(function (key) {
        safe[key] = enums[key].includes(row[key]) ? row[key] : enums[key][0];
      });
      Object.keys(codes).forEach(function (key) {
        var value = row[key];
        safe[key] = typeof value === 'string' && value.length === codes[key] && !/[^A-Z]/.test(value) ? value : null;
      });
      return safe;
    };
    var safe = project(raw, spec.summary_states, { egress_country: 2, direct_country: 2, ipv4_country: 2, ipv6_country: 2 });
    safe.checked = true;
    safe.proxy_env_set = raw.proxy_env_set === true;
    var domains = isPlainObject(raw.domains) ? raw.domains : {};
    safe.domains = {};
    spec.domains.forEach(function (host) {
      safe.domains[host] = project(domains[host], spec.domain_states, { country: 2, colo: 3 });
    });
    return safe;
  }

  function safeRatio(value) {
    return typeof value === 'number' && isFinite(value) && value >= 0 && value <= 1 ? Math.round(value * 100) / 100 : 0;
  }

  function safeUnit(value, max) {
    return typeof value === 'number' && isFinite(value) && value >= 0 ? Math.min(value, max) : 0;
  }

  function sanitizeRhythm(raw) {
    if (!isPlainObject(raw) || raw.checked !== true) return null;
    var histogram = Array.isArray(raw.hour_histogram) ? raw.hour_histogram.slice(0, 24).map(safeCount) : [];
    while (histogram.length < 24) histogram.push(0);
    return {
      found: raw.found === true,
      windowDays: safeCount(raw.window_days),
      recentFiles: safeCount(raw.recent_updated_files),
      activeDays: safeCount(raw.active_days_with_mtime),
      projects: safeCount(raw.distinct_project_buckets),
      skipped: safeCount(raw.skipped_entries),
      nightShare: safeRatio(raw.night_share),
      bucketsPerDay: safeUnit(raw.hour_buckets_per_active_day, 24),
      top3Share: safeRatio(raw.top3_project_file_share),
      histogram: histogram,
    };
  }

  function sanitizeExposure(raw, categories) {
    if (!isPlainObject(raw) || raw.checked !== true) return null;
    var hits = isPlainObject(raw.category_hits) ? raw.category_hits : {};
    return {
      windowDays: safeCount(raw.window_days),
      files: safeCount(raw.sampled_files),
      messages: safeCount(raw.sampled_user_messages),
      skipped: safeCount(raw.skipped_files),
      readErrors: safeCount(raw.read_errors),
      cjkRatio: safeRatio(raw.cjk_message_ratio),
      cjkBand: CJK_BANDS.indexOf(raw.cjk_ratio_band) !== -1 ? raw.cjk_ratio_band : 'none',
      hits: categories.map(function (category) { return { label: category.label, count: safeCount(hits[category.id]) }; }),
      hint: EXPOSURE_HINTS.indexOf(raw.exposure_level_hint) !== -1 ? raw.exposure_level_hint : 'no_samples',
    };
  }

  function sanitizeReportForShare(report, kind, rules) {
    var anthro = rules.vendors.anthropic;
    var profile = kind === 'scan' && PROFILE_IDS.indexOf(report.profile) !== -1 ? report.profile : null;
    var profileDef = profile && isPlainObject(anthro.profiles) && isPlainObject(anthro.profiles[profile]) ? anthro.profiles[profile] : null;
    var anchorsById = new Map(anthro.anchors.map(function (anchor) { return [anchor.id, anchor]; }));
    var observations = report.anchor_observations;
    var stateKey = kind === 'diff' ? 'status' : 'state';
    var anchors = [];
    var unknownAnchors = 0;
    var summary = {};
    TIERS.forEach(function (tier) { summary[tier] = {}; });
    observations.forEach(function (item) {
      var anchor = anchorsById.get(item.anchor_id);
      if (!anchor) { unknownAnchors += 1; return; }
      var entry = {
        id: anchor.id,
        label: anchor.label,
        tier: anchor.tier,
        status: item[stateKey],
        substatus: kind === 'diff' && item.status === 'INCOMPARABLE' && SUBSTATUS_HINT[item.substatus] ? item.substatus : null,
      };
      anchors.push(entry);
      summary[anchor.tier][entry.status] = (summary[anchor.tier][entry.status] || 0) + 1;
    });
    anchors.sort(function (a, b) { return TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier); });

    var ruleById = new Map(anthro.rules.map(function (rule) { return [rule.id, rule]; }));
    var categories = new Set();
    ['reversed_sample', 'local_extension'].forEach(function (group) {
      Object.keys((anthro.probes.process_patterns || {})[group] || {}).forEach(function (key) { categories.add(key); });
    });
    var hits = [];
    (Array.isArray(report.observations) ? report.observations : []).forEach(function (item) {
      var rule = isPlainObject(item) ? ruleById.get(item.rule_id) : null;
      if (!rule) return;
      hits.push({
        ruleId: rule.id,
        title: rule.title,
        evidenceLevel: EVIDENCE_LEVELS.indexOf(item.evidence_level) !== -1 ? item.evidence_level : null,
        category: categories.has(item.category) ? item.category : null,
        count: safeCount(item.count),
      });
    });

    var blindspots = anthro.out_of_band_blindspots;
    var boundary = report.unobservable_server_boundary;
    var blindspotIds = isPlainObject(boundary) && Array.isArray(boundary.blindspot_ids)
      ? boundary.blindspot_ids.filter(function (id) { return blindspots.some(function (spot) { return spot.id === id; }); })
      : blindspots.map(function (spot) { return spot.id; });

    return {
      schema: kind === 'diff' ? DIFF_SCHEMA : SCAN_SCHEMA,
      kind: kind,
      toolVersion: safeVersion(report.tool_version),
      rulesVersion: safeVersion(report.rules_version),
      includesDigests: reportHasDigests(report),
      date: safeDate(kind === 'diff' ? report.after_captured_at : report.scanned_at_utc),
      anchors: anchors,
      unknownAnchors: unknownAnchors,
      summary: summary,
      hits: hits,
      blindspotIds: blindspotIds,
      networkQuality: kind === 'scan' ? sanitizeNetwork(report.network_quality, anthro.network_qc) : null,
      profile: profile,
      profileLabel: profileDef ? String(profileDef.label) : null,
      behaviorRhythm: kind === 'scan' ? sanitizeRhythm(report.behavior_rhythm) : null,
      semanticExposure: profile === 'shameless' ? sanitizeExposure(report.semantic_exposure, (anthro.semantic_audit || {}).categories || []) : null,
      uncollected: kind === 'scan' && profile !== 'shameless' && !!profileDef && profileDef.collects_local_probes !== true,
      readErrors: observations.filter(function (item) { return item[stateKey] === 'read_error'; }).length,
    };
  }

  function describeCounts(counts) {
    return DIFF_STATUSES.concat(SCAN_STATES).filter(function (key) { return counts[key]; })
      .map(function (key) { return (DIFF_STATUS_LABEL[key] || SCAN_STATE_LABEL[key]) + ' ' + counts[key] + ' 项'; })
      .join('，');
  }

  var NETWORK_TITLE = '网络出口体检（显式联网实测）';
  var NETWORK_BOUNDARY = '本地不可测网络边界';
  var NETWORK_CROSSCHECK = '可自行在 ipqc.cc/claude 交叉核验；该站会看到访问出口。';
  var NETWORK_STATES = {
    ok_2xx_3xx: '2xx / 3xx', auth_401: '401 需认证', blocked_403: '403 拒绝', rate_limited_429: '429 限流',
    server_5xx: '5xx 服务端错误', other_http: '其他 HTTP 响应', timeout: '超时', network_error: '网络错误',
    lt_500ms: '< 500 ms', '500ms_to_2s': '500 ms – < 2 s', gte_2s: '≥ 2 s',
    unavailable: '无国家码', consistent: '国家码一致', country_mismatch: '跨国分裂', partial: '仅部分可比',
    supported: '在支持地区清单', unsupported: '不在支持地区清单', unknown: '未知',
    aligned: '当前 UTC 偏移一致', offset_diff: '当前 UTC 偏移不同', cross_region_diff: 'IANA 时区大区不同',
    observed: '已测到', no_country: '未获国家码', ipv4_only: '仅观测到 IPv4', ipv6_only: '仅观测到 IPv6',
    direct_only: '本次未经终端 HTTP 代理', proxied_same_country: '代理与直连同国',
    proxied_split_country: '代理与直连跨国', direct_unreachable: '直连失败',
    hosting_datacenter: '云商 / 机房特征', cdn_or_tunnel: 'CDN / 隧道特征', isp_or_residential_unverified: '未匹配机房特征（未验证家宽）',
  };

  var RHYTHM_TITLE = '本地会话时间节奏（只看修改时间）';
  var SEMANTIC_TITLE = '脱敏语义暴露面（仅计数）';
  var RHYTHM_NOTE = '只读 .jsonl 文件的最后修改时间，不打开正文；受同步、复制与恢复影响，不等于真实工作时长或服务端评分。';
  var SEMANTIC_NOTE = '纯本地抽样统计，绝不含原句、关键词、文件名或项目名；命中只说明话题出现过，不证明身份、所在地或违规。';

  function percent(value) { return Math.round(value * 100) + '%'; }

  function rhythmLines(r) {
    if (!r.found) return ['未找到本地 projects 目录，未统计。'];
    return ['近 ' + r.windowDays + ' 天有修改的会话文件 ' + r.recentFiles + ' 个 · 活跃 ' + r.activeDays + ' 天 · 项目目录 ' + r.projects + ' 个',
      '凌晨 01–05 点修改占比 ' + percent(r.nightShare) + ' · 每个活跃日平均 ' + r.bucketsPerDay + ' 个不同小时段 · 前三个项目占 ' + percent(r.top3Share)];
  }

  function exposureLines(x) {
    return ['抽样 ' + x.files + ' 个文件 / ' + x.messages + ' 条用户消息 · 跳过 ' + x.skipped + ' · 读取失败 ' + x.readErrors,
      '中文消息占比 ' + percent(x.cjkRatio) + '（' + CJK_BAND_LABEL[x.cjkBand] + '）· 暴露面提示：' + EXPOSURE_LABEL[x.hint]]
      .concat(x.hits.map(function (hit) { return hit.label + ' ×' + hit.count; }));
  }

  function networkSummary(q) {
    var name = function (value) { return NETWORK_STATES[value] || value; };
    var withCountry = function (state, code) { return name(state) + (code ? '（' + code + '）' : ''); };
    return [
      '域名出口：' + name(q.domain_route_consistent),
      '出口地区：' + withCountry(q.region_support, q.egress_country) + ' · 时区：' + name(q.timezone_alignment),
      'IPv4 ' + withCountry(q.ipv4_state, q.ipv4_country) + ' · IPv6 ' + withCountry(q.ipv6_state, q.ipv6_country) + ' · ' + name(q.dual_stack_consistency),
      '代理变量：' + (q.proxy_env_set ? '已设置' : '未设置') + ' · ' + name(q.proxy_route_consistency) + (q.direct_country ? '（直连 ' + q.direct_country + '）' : ''),
      '网络类型（公开粗参考）：' + name(q.network_type_hint),
    ];
  }

  function networkRows(q) {
    return Object.keys(q.domains).map(function (host) {
      var row = q.domains[host];
      return [host, NETWORK_STATES[row.http_state] || row.http_state, NETWORK_STATES[row.latency] || row.latency, row.country || '—', row.colo || '—'];
    });
  }

  function reportShareModel(clean, rules) {
    var anthro = rules.vendors.anthropic;
    var labels = new Map(anthro.out_of_band_blindspots.map(function (spot) { return [spot.id, spot.label]; }));
    var sections = [];
    var head = [];
    if (clean.date) head.push('采集日期 ' + clean.date);
    if (clean.toolVersion) head.push('工具 ' + clean.toolVersion);
    if (clean.unknownAnchors) head.push('另有 ' + clean.unknownAnchors + ' 项未知锚点未展示');
    if (clean.profileLabel) head.push('档位 ' + clean.profileLabel);
    if (head.length) sections.push({ heading: '概要', lines: [head.join(' · ')] });

    sections.push({
      heading: clean.kind === 'diff' ? '清理验身（前后对比）' : '本机持久锚点',
      lines: TIERS.filter(function (tier) { return Object.keys(clean.summary[tier]).length; })
        .map(function (tier) { return TIER_LABEL[tier] + '：' + describeCounts(clean.summary[tier]); }),
    });
    if (clean.kind === 'diff') {
      var notable = clean.anchors.filter(function (anchor) { return anchor.status !== 'UNCHANGED'; });
      if (notable.length) {
        sections.push({
          heading: '未变化之外的项',
          lines: notable.map(function (anchor) {
            var extra = anchor.substatus ? '（' + SUBSTATUS_HINT[anchor.substatus] + '）' : '';
            return anchor.label + '〔' + TIER_LABEL[anchor.tier] + '〕：' + DIFF_STATUS_LABEL[anchor.status] + extra;
          }),
        });
      }
    }
    sections.push({
      heading: '规则核对',
      lines: clean.hits.length
        ? clean.hits.map(function (hit) { return hit.ruleId + ' ' + hit.title + (hit.category ? '（' + hit.category + '）' : '') + ' ×' + hit.count; })
        : ['未命中任何已记录规则'],
    });
    if (clean.behaviorRhythm) sections.push({ heading: RHYTHM_TITLE, lines: rhythmLines(clean.behaviorRhythm).concat(RHYTHM_NOTE) });
    if (clean.semanticExposure) sections.push({ heading: SEMANTIC_TITLE, lines: exposureLines(clean.semanticExposure).concat(SEMANTIC_NOTE) });
    if (clean.networkQuality) {
      sections.push({ heading: NETWORK_TITLE, lines: networkRows(clean.networkQuality).map(function (row) { return row.join(' · '); })
        .concat(networkSummary(clean.networkQuality)) });
      sections.push({ heading: NETWORK_BOUNDARY, lines: anthro.network_qc.blindspots.map(function (spot) { return spot.label; })
        .concat(anthro.network_qc.network_types.scope_note, NETWORK_CROSSCHECK) });
    }
    if (clean.blindspotIds.length) {
      sections.push({
        heading: '端外盲区（本机不可见）',
        lines: clean.blindspotIds.map(function (id) { return labels.get(id); }),
      });
    }
    return {
      title: 'CloudMirror 云镜 · 脱敏自查卡',
      subtitle: KIND_LABEL[clean.kind] + (clean.rulesVersion ? ' · 规则库 v' + clean.rulesVersion : ''),
      warning: clean.includesDigests ? DIGEST_WARNING : null,
      sections: sections,
      footer: ['边界声明：仅反映本机观察，不代表服务端判定或免封。', '免费开源自查与规则图解：' + REPO_LABEL],
    };
  }

  function buildShareCardModel(input, rules) {
    if (!input || !rules) throw new Error('buildShareCardModel requires input and rules');
    if (input.type === 'simulator') return simulatorShareModel(evaluateSimulator(rules, input.state));
    if (input.type === 'report' && (input.kind === 'scan' || input.kind === 'diff') && isPlainObject(input.report)) {
      return reportShareModel(sanitizeReportForShare(input.report, input.kind, rules), rules);
    }
    throw new Error('buildShareCardModel: unsupported input type');
  }

  function renderShareMarkdown(model) {
    var out = ['# ' + model.title, '', model.subtitle, ''];
    if (model.warning) out.push('> **' + model.warning + '**', '');
    model.sections.forEach(function (section) {
      out.push('**' + section.heading + '**', '');
      section.lines.forEach(function (line) { out.push('- ' + line); });
      out.push('');
    });
    model.footer.forEach(function (line) { out.push('> ' + line); });
    return out.join('\n');
  }

  // ---------------------------------------------------------------- canvas

  var CARD_WIDTH = 720;
  var CARD_PAD = 36;
  var CARD_LINE = 24;
  var CARD_SCALE = 2;

  function wrapText(context, text, maxWidth) {
    var lines = [];
    var current = '';
    for (var i = 0; i < text.length; i += 1) {
      var ch = text[i];
      if (ch === '\n') { lines.push(current); current = ''; continue; }
      if (current && context.measureText(current + ch).width > maxWidth) { lines.push(current); current = ch; } else { current += ch; }
    }
    lines.push(current);
    return lines;
  }

  function layoutCard(model) {
    var canvas = document.createElement('canvas');
    var context = canvas.getContext('2d');
    var inner = CARD_WIDTH - CARD_PAD * 2;
    var blocks = [];
    var font = function (size, weight) { return (weight || 400) + ' ' + size + 'px "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif'; };
    var push = function (text, style) {
      context.font = font(style.size, style.weight);
      wrapText(context, text, inner).forEach(function (line) { blocks.push({ text: line, style: style }); });
    };
    push(model.title, { size: 24, weight: 700, gapBefore: 0 });
    push(model.subtitle, { size: 14, weight: 400, color: '#595959', gapBefore: 6 });
    if (model.warning) push('⚠ ' + model.warning, { size: 16, weight: 700, color: '#b42318', gapBefore: 14 });
    model.sections.forEach(function (section) {
      push(section.heading, { size: 15, weight: 700, gapBefore: 22 });
      section.lines.forEach(function (line) { push(line, { size: 15, weight: 400, color: '#262626', gapBefore: 4 }); });
    });
    model.footer.forEach(function (line, index) {
      push(line, { size: 13, weight: 400, color: '#737373', gapBefore: index === 0 ? 26 : 6, rule: index === 0 });
    });
    var height = CARD_PAD;
    blocks.forEach(function (block) { height += (block.style.gapBefore || 0) + CARD_LINE; });
    height += CARD_PAD;
    return { canvas: canvas, context: context, blocks: blocks, height: Math.ceil(height), font: font };
  }

  function drawShareCard(model) {
    var layout = layoutCard(model);
    var canvas = layout.canvas;
    var context = layout.context;
    canvas.width = CARD_WIDTH * CARD_SCALE;
    canvas.height = layout.height * CARD_SCALE;
    context.scale(CARD_SCALE, CARD_SCALE);
    context.fillStyle = '#ffffff';
    context.fillRect(0, 0, CARD_WIDTH, layout.height);
    context.strokeStyle = '#1f1f1f';
    context.lineWidth = 2;
    context.strokeRect(1, 1, CARD_WIDTH - 2, layout.height - 2);
    var y = CARD_PAD;
    layout.blocks.forEach(function (block) {
      y += block.style.gapBefore || 0;
      if (block.style.rule) {
        context.strokeStyle = '#a3a3a3';
        context.lineWidth = 1;
        context.beginPath();
        context.moveTo(CARD_PAD, y - 8);
        context.lineTo(CARD_WIDTH - CARD_PAD, y - 8);
        context.stroke();
      }
      context.font = layout.font(block.style.size, block.style.weight);
      context.fillStyle = block.style.color || '#1a1a1a';
      context.textBaseline = 'top';
      context.fillText(block.text, CARD_PAD, y);
      y += CARD_LINE;
    });
    return canvas.toDataURL('image/png');
  }

  // ---------------------------------------------------------------- DOM

  function el(doc, tag, attrs, children) {
    var node = doc.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'className') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key.slice(0, 2) === 'on') node.addEventListener(key.slice(2).toLowerCase(), value);
      else node.setAttribute(key, value === true ? '' : value);
    });
    var append = function (child) {
      if (Array.isArray(child)) { child.forEach(append); return; }
      if (child !== null && child !== undefined && child !== false) node.appendChild(typeof child === 'string' ? doc.createTextNode(child) : child);
    };
    (children || []).forEach(append);
    return node;
  }

  // Renders the `**bold**` / `` `code` `` subset used by the rule pack; never touches innerHTML.
  function rich(doc, text) {
    var fragment = doc.createDocumentFragment();
    var pattern = /\*\*(.+?)\*\*|`([^`]+)`/g;
    var last = 0;
    var match;
    while ((match = pattern.exec(text)) !== null) {
      if (match.index > last) fragment.appendChild(doc.createTextNode(text.slice(last, match.index)));
      fragment.appendChild(el(doc, match[1] !== undefined ? 'strong' : 'code', { text: match[1] !== undefined ? match[1] : match[2] }));
      last = pattern.lastIndex;
    }
    fragment.appendChild(doc.createTextNode(text.slice(last)));
    return fragment;
  }

  function badge(doc, className, text) { return el(doc, 'span', { className: 'badge ' + className, text: text }); }
  function evidenceBadge(doc, level) { return badge(doc, 'badge-ev ev-' + (EVIDENCE_LEVELS.indexOf(level) !== -1 ? level : 'none'), '证据 ' + plain(level)); }
  function statusBadge(doc, probeStatus) { return badge(doc, 'badge-status ' + probeStatus.className, probeStatus.label); }

  function renderSimulator(doc, root, result, actions) {
    var togglesBox = root.querySelector('[data-slot="toggles"]');
    var presetsBox = root.querySelector('[data-slot="presets"]');
    var rulesBox = root.querySelector('[data-slot="rules"]');
    togglesBox.textContent = '';
    presetsBox.textContent = '';
    rulesBox.textContent = '';
    result.toggles.forEach(function (toggle) {
      var input = el(doc, 'input', { type: 'checkbox', className: 'toggle-input', id: 'toggle-' + toggle.id });
      if (toggle.enabled) input.checked = true;
      input.addEventListener('change', function () { actions.setToggle(toggle.id, input.checked); });
      togglesBox.appendChild(el(doc, 'label', { className: 'toggle' }, [
        input,
        el(doc, 'span', { className: 'toggle-mark', 'aria-hidden': 'true' }),
        el(doc, 'span', { className: 'toggle-label', text: toggle.label }),
        el(doc, 'span', { className: 'toggle-hint', text: toggle.ruleIds.join(' / ') }),
      ]));
    });
    result.presets.forEach(function (preset) {
      presetsBox.appendChild(el(doc, 'button', {
        type: 'button', className: 'btn btn-preset' + (preset.active ? ' is-active' : ''), 'aria-pressed': preset.active ? 'true' : 'false',
        text: '套用预设：' + preset.label,
        onClick: function () { actions.applyPreset(preset.id); },
      }));
    });
    var activePreset = result.presets.filter(function (preset) { return preset.active; })[0];
    if (activePreset) presetsBox.appendChild(el(doc, 'p', { className: 'muted preset-note', text: '预设说明：' + activePreset.scopeNote }));

    result.rules.forEach(function (rule) {
      rulesBox.appendChild(el(doc, 'article', { className: 'rule' + (rule.hit ? ' is-hit' : ' is-idle'), 'data-rule': rule.id }, [
        el(doc, 'div', { className: 'rule-head' }, [
          el(doc, 'span', { className: 'rule-flag', text: rule.hit ? '命中 · ' + (rule.sensitivity === 'high' ? '高敏' : '中敏') : '未点亮' }),
          el(doc, 'h3', { className: 'rule-title', text: rule.id + ' ' + rule.title }),
        ]),
        el(doc, 'div', { className: 'badges' }, [evidenceBadge(doc, rule.evidenceLevel), statusBadge(doc, rule.probeStatus)]),
        el(doc, 'p', { className: 'rule-plain', text: rule.plainExplanation }),
        el(doc, 'p', { className: 'muted' }, [rich(doc, '适用边界：' + rule.scopeNote)]),
      ]));
    });
    var sift = result.sift;
    rulesBox.appendChild(el(doc, 'article', { className: 'rule rule-sift' }, [
      el(doc, 'div', { className: 'rule-head' }, [
        el(doc, 'span', { className: 'rule-flag', text: '独立说明' }),
        el(doc, 'h3', { className: 'rule-title', text: sift.id + ' ' + sift.title }),
      ]),
      el(doc, 'div', { className: 'badges' }, [evidenceBadge(doc, sift.evidenceLevel), statusBadge(doc, sift.probeStatus)]),
      el(doc, 'p', { className: 'rule-plain', text: sift.plainExplanation }),
      el(doc, 'p', { className: 'muted' }, [rich(doc, '适用边界：' + sift.scopeNote)]),
    ]));
    rulesBox.appendChild(el(doc, 'aside', { className: 'boundary' }, [
      el(doc, 'div', { className: 'rule-head' }, [
        el(doc, 'strong', { className: 'boundary-title', text: '提醒 · ' + result.boundary.title }),
        statusBadge(doc, result.boundary.probeStatus),
      ]),
      el(doc, 'p', { className: 'muted', text: result.boundary.text }),
    ]));
  }

  function renderFramework(doc, root, rules) {
    var anthro = rules.vendors.anthropic;
    var openai = rules.vendors.openai;
    root.textContent = '';
    var section = function (id, kicker, title, lead, body) {
      root.appendChild(el(doc, 'section', { className: 'chapter', id: id }, [
        el(doc, 'p', { className: 'kicker', text: kicker }),
        el(doc, 'h2', { text: title }),
        lead ? el(doc, 'p', { className: 'lead' }, [rich(doc, lead)]) : null,
        body,
      ]));
    };

    var tradeoffs = anthro.rules.map(function (rule) {
      return el(doc, 'article', { className: 'rule' }, [
        el(doc, 'h3', { className: 'rule-title', text: rule.id + ' ' + rule.title }),
        el(doc, 'div', { className: 'badges' }, [evidenceBadge(doc, rule.evidence_level), statusBadge(doc, probeStatusOf(rule.probe_status))]),
        el(doc, 'p', { className: 'rule-plain' }, [rich(doc, rule.plain_explanation)]),
        el(doc, 'p', { className: 'muted' }, [rich(doc, '适用边界：' + rule.scope_note)]),
      ]);
    });
    section('fw-tradeoff', '01', '攻防取舍：样本能看到的，不等于你会被封的',
      '每一条都同时写着「样本能力」和「正当用途」——把两边一起看，才不会自己吓自己，也不会误以为全绿就安全。', el(doc, 'div', { className: 'rule-grid' }, tradeoffs));

    var tierCards = TIERS.map(function (tier) {
      var items = anthro.anchors.filter(function (anchor) { return anchor.tier === tier; });
      return el(doc, 'div', { className: 'tier' }, [
        el(doc, 'div', { className: 'tier-head' }, [el(doc, 'h3', { text: TIER_LABEL[tier] }), el(doc, 'span', { className: 'muted', text: TIER_HINT[tier] })]),
        el(doc, 'ul', { className: 'tier-list' }, items.map(function (anchor) {
          return el(doc, 'li', {}, [
            el(doc, 'div', { className: 'tier-item-head' }, [el(doc, 'strong', { text: anchor.label }), el(doc, 'code', { text: anchor.id })]),
            el(doc, 'p', { className: 'muted' }, [rich(doc, anchor.source_note)]),
            el(doc, 'p', { className: 'muted small' }, [rich(doc, anchor.scope_note)]),
          ]);
        })),
      ]);
    });
    section('fw-escalation', '02', '阻力三阶递进：清缓存到底动了哪一层',
      '应用软标 → 系统硬标 → 硬件硬标，越往下越难改变；局域网标则取决于你连的是哪台路由器。清掉第一层，不等于换了设备。', el(doc, 'div', { className: 'tier-grid' }, tierCards));

    section('fw-signals', '03', '端云两层、三类信号：代码在哪运行，决定谁能看到什么',
      null, el(doc, 'ol', { className: 'signal-list' }, anthro.signal_framework.map(function (signal) {
        return el(doc, 'li', { className: 'signal' }, [
          el(doc, 'h3', {}, [rich(doc, signal.label)]),
          el(doc, 'p', {}, [rich(doc, '典型例子：' + signal.examples)]),
          el(doc, 'p', { className: 'muted' }, [rich(doc, '必须写清的边界：' + signal.scope_note)]),
        ]);
      })));

    var table = el(doc, 'table', { className: 'surface-table' }, [
      el(doc, 'thead', {}, [el(doc, 'tr', {}, [el(doc, 'th', { text: '端面' }), el(doc, 'th', { text: '公开证实内容与版本范围' }), el(doc, 'th', { text: '现状与待核边界' })])]),
      el(doc, 'tbody', {}, anthro.surfaces.map(function (surface) {
        return el(doc, 'tr', {}, [
          el(doc, 'td', { 'data-label': '端面' }, [rich(doc, surface.label)]),
          el(doc, 'td', { 'data-label': '公开证实内容与版本范围' }, [rich(doc, surface.evidence)]),
          el(doc, 'td', { 'data-label': '现状与待核边界' }, [rich(doc, surface.scope_note)]),
        ]);
      })),
    ]);
    section('fw-surfaces', '04', '端面证据对照表：同一件事，不同客户端差很多',
      '标记为【待核】的内容在补齐样本前不作实锤断言。', el(doc, 'div', { className: 'table-scroll' }, [table]));

    section('fw-timeline', '05', '核心事件时间线',
      null, el(doc, 'ol', { className: 'timeline' }, anthro.timeline.map(function (event) {
        return el(doc, 'li', { className: 'event' }, [
          el(doc, 'div', { className: 'event-head' }, [
            el(doc, 'time', { text: event.date }),
            el(doc, 'span', { className: 'badges' }, event.evidence_levels.map(function (level) { return evidenceBadge(doc, level); })),
          ]),
          el(doc, 'p', {}, [rich(doc, event.summary)]),
        ]);
      })));

    section('fw-openai', '06', '同期参照：OpenAI 官方政策（' + openai.policies[0].date + '）',
      '与厂商本地探针不同，这三条是写在帮助中心里的明文政策。', el(doc, 'div', { className: 'rule-grid' }, openai.policies.map(function (policy) {
        return el(doc, 'article', { className: 'rule' }, [
          el(doc, 'h3', { className: 'rule-title', text: 'OpenAI · ' + policy.title }),
          el(doc, 'div', { className: 'badges' }, [evidenceBadge(doc, policy.evidence_level), statusBadge(doc, probeStatusOf(policy.probe_status)), badge(doc, 'badge-date', policy.date)]),
          el(doc, 'p', { className: 'rule-plain', text: policy.summary }),
        ]);
      })));
  }

  function renderAnchors(doc, result, rules) {
    var anthro = rules.vendors.anthropic;
    var clean = sanitizeReportForShare(result.report, result.kind, rules);
    var isDiff = result.kind === 'diff';
    var wrap = el(doc, 'div', { className: 'anchor-layers' });
    TIERS.forEach(function (tier) {
      var items = clean.anchors.filter(function (anchor) { return anchor.tier === tier; });
      if (!items.length) return;
      wrap.appendChild(el(doc, 'section', { className: 'layer' }, [
        el(doc, 'div', { className: 'layer-head' }, [
          el(doc, 'h3', { text: TIER_LABEL[tier] }),
          el(doc, 'span', { className: 'muted', text: TIER_HINT[tier] }),
          el(doc, 'span', { className: 'layer-counts', text: describeCounts(clean.summary[tier]) }),
        ]),
        el(doc, 'ul', { className: 'anchor-list' }, items.map(function (anchor) {
          var statusLabel = isDiff ? DIFF_STATUS_LABEL[anchor.status] : SCAN_STATE_LABEL[anchor.status];
          var uncollected = !isDiff && anchor.status === 'missing';
          var hint = isDiff ? DIFF_STATUS_HINT[anchor.status] : (uncollected ? '本档未采集：换用 --profile intrusive 可采集。' : SCAN_STATE_LABEL[anchor.status] + '：仅描述本地可读取状态。');
          var statusBadgeNode = uncollected ? badge(doc, 'badge-state state-missing', '本档未采集') : badge(doc, 'badge-state state-' + anchor.status.toLowerCase(), statusLabel);
          return el(doc, 'li', { className: 'anchor status-' + anchor.status.toLowerCase() + (uncollected ? ' is-uncollected' : '') }, [
            el(doc, 'div', { className: 'anchor-head' }, [
              el(doc, 'span', { className: 'anchor-name', text: anchor.label }),
              statusBadgeNode,
            ]),
            el(doc, 'code', { className: 'anchor-id', text: anchor.id }),
            anchor.substatus ? el(doc, 'p', { className: 'substatus', text: SUBSTATUS_HINT[anchor.substatus] }) : null,
            el(doc, 'p', { className: 'muted small', text: hint }),
            el(doc, 'p', { className: 'muted small' }, [rich(doc, anthro.anchors.filter(function (a) { return a.id === anchor.id; })[0].scope_note)]),
          ]);
        })),
      ]));
    });
    return wrap;
  }

  function renderRhythm(doc, rhythm) {
    if (!rhythm) return null;
    var peak = Math.max.apply(null, rhythm.histogram.concat([1]));
    var bars = rhythm.histogram.map(function (count, hour) {
      return el(doc, 'span', { className: 'bar' + (count ? '' : ' is-empty') + (hour >= 1 && hour <= 5 ? ' is-night' : ''),
        title: String(hour).padStart(2, '0') + ':00 ×' + count, style: 'height:' + Math.round(count / peak * 100) + '%' });
    });
    return el(doc, 'section', { className: 'panel rhythm' }, [
      el(doc, 'h3', { text: RHYTHM_TITLE }),
      el(doc, 'ul', { className: 'network-summary' }, rhythmLines(rhythm).map(function (line) { return el(doc, 'li', {}, [badge(doc, 'badge-status', line)]); })),
      rhythm.found ? el(doc, 'div', { className: 'bars', role: 'img', 'aria-label': '24 小时修改时间分布' }, bars) : null,
      el(doc, 'p', { className: 'muted small', text: RHYTHM_NOTE }),
    ]);
  }

  function renderExposure(doc, exposure) {
    if (!exposure) return null;
    return el(doc, 'section', { className: 'panel semantic' }, [
      el(doc, 'h3', { text: SEMANTIC_TITLE }),
      el(doc, 'ul', { className: 'network-summary' }, exposureLines(exposure).slice(0, 2).map(function (line) { return el(doc, 'li', {}, [badge(doc, 'badge-status', line)]); })),
      el(doc, 'table', { className: 'net-matrix' }, [
        el(doc, 'thead', {}, [el(doc, 'tr', {}, [el(doc, 'th', { scope: 'col', text: '白名单类别' }), el(doc, 'th', { scope: 'col', text: '命中消息数' })])]),
        el(doc, 'tbody', {}, exposure.hits.map(function (hit) {
          return el(doc, 'tr', {}, [el(doc, 'th', { scope: 'row', text: hit.label }), el(doc, 'td', { text: '×' + hit.count })]);
        })),
      ]),
      el(doc, 'p', { className: 'muted small', text: SEMANTIC_NOTE }),
    ]);
  }

  function renderNetwork(doc, quality, spec) {
    return el(doc, 'section', { className: 'panel network-qc' }, [
      el(doc, 'h3', { text: NETWORK_TITLE }),
      el(doc, 'div', { className: 'table-wrap' }, [el(doc, 'table', { className: 'net-matrix' }, [
        el(doc, 'thead', {}, [el(doc, 'tr', {}, ['核心域名', 'HTTP 档位', '耗时', '国家码', '边缘节点'].map(function (label) {
          return el(doc, 'th', { scope: 'col', text: label });
        }))]),
        el(doc, 'tbody', {}, networkRows(quality).map(function (row) {
          return el(doc, 'tr', {}, row.map(function (cell, index) {
            return el(doc, index === 0 ? 'th' : 'td', { scope: index === 0 ? 'row' : null, text: cell });
          }));
        })),
      ])]),
      el(doc, 'ul', { className: 'network-summary' }, networkSummary(quality).map(function (line) {
        return el(doc, 'li', {}, [badge(doc, 'badge-status', line)]);
      })),
      el(doc, 'p', { className: 'muted small', text: spec.region_policy.scope_note + ' 双栈探测绕过终端 HTTP 代理；也会提示代理与直连 IPv6 的跨国差异。' }),
      el(doc, 'aside', { className: 'boundary' }, [
        el(doc, 'h4', { text: NETWORK_BOUNDARY }),
        el(doc, 'p', { className: 'muted', text: spec.network_types.scope_note }),
        el(doc, 'ul', {}, spec.blindspots.map(function (spot) { return el(doc, 'li', { text: spot.label }); })),
        el(doc, 'p', { className: 'muted', text: NETWORK_CROSSCHECK }),
      ]),
    ]);
  }

  function renderReport(doc, view, result, rules, actions) {
    var body = view.querySelector('[data-slot="report-body"]');
    var notices = view.querySelector('[data-slot="report-notices"]');
    body.textContent = '';
    doc.getElementById('report-reset').hidden = !result;
    if (!result) {
      body.appendChild(el(doc, 'div', { className: 'empty' }, [
        el(doc, 'h2', { text: '还没有报告：两种方式把结果带进来' }),
        el(doc, 'div', { className: 'empty-grid' }, [
          el(doc, 'div', { className: 'empty-card' }, [
            el(doc, 'h3', { text: '方式一：离线报告直接内嵌' }),
            el(doc, 'p', { className: 'muted', text: '用 --report-html 生成的单文件报告会在本页内嵌脱敏结果，双击打开即停留在本视角。' }),
          ]),
          el(doc, 'div', { className: 'empty-card' }, [
            el(doc, 'h3', { text: '方式二：拖入本地 JSON（纯内存解析，0 上传）' }),
            el(doc, 'p', { className: 'muted', text: '先在终端生成报告，再把文件拖到下方虚线框，或点击选择文件（上限 2 MB）。' }),
            el(doc, 'pre', { className: 'cli' }, [
              el(doc, 'code', { text: 'python3 scripts/client_check.py --scan > scan.json\npython3 scripts/client_check.py --scan --profile intrusive > scan.json\npython3 scripts/client_check.py --snapshot before.json\npython3 scripts/client_check.py --diff before.json > diff.json' }),
            ]),
          ]),
        ]),
        actions.dropZone(),
        el(doc, 'div', { className: 'demo-row' }, [
          el(doc, 'span', { className: 'muted', text: '没有环境也想先看效果？' }),
          el(doc, 'button', { type: 'button', className: 'btn', text: '载入演示报告：体检单', onClick: function () { actions.loadDemo('scan'); } }),
          el(doc, 'button', { type: 'button', className: 'btn', text: '载入演示报告：清理验身单', onClick: function () { actions.loadDemo('diff'); } }),
        ]),
      ]));
      return;
    }
    var anthro = rules.vendors.anthropic;
    var clean = sanitizeReportForShare(result.report, result.kind, rules);
    var labels = new Map(anthro.out_of_band_blindspots.map(function (spot) { return [spot.id, spot]; }));
    var hits = new Map(clean.hits.map(function (hit) { return [hit.ruleId, hit]; }));
    var shareActions = el(doc, 'div', { className: 'share-actions' });
    var model = reportShareModel(clean, rules);
    var exportButton = function (label, handler) {
      return el(doc, 'button', {
        type: 'button', className: 'btn btn-primary', text: label,
        onClick: function (event) {
          var button = event.currentTarget;
          button.disabled = true;
          try { handler(); } finally { setTimeout(function () { button.disabled = false; }, 400); }
        },
      });
    };
    shareActions.appendChild(exportButton('下载 PNG', function () { actions.downloadPng(model, 'cloudmirror-' + result.kind + '-card.png'); }));
    shareActions.appendChild(exportButton('微信预览（长按保存转发）', function () { actions.previewPng(model); }));
    shareActions.appendChild(exportButton('复制 Markdown 脱敏卡', function () { actions.copyMarkdown(model); }));

    body.appendChild(el(doc, 'div', { className: 'report-head' }, [
      el(doc, 'h2', { text: KIND_LABEL[result.kind] }),
      el(doc, 'div', { className: 'badges' }, [
        clean.date ? badge(doc, 'badge-date', '采集 ' + clean.date) : null,
        clean.toolVersion ? badge(doc, 'badge-version', '工具 ' + clean.toolVersion) : null,
        badge(doc, 'badge-version', '规则库 ' + (clean.rulesVersion || '未知')),
        clean.profileLabel ? badge(doc, 'badge-profile profile-' + clean.profile, '档位：' + clean.profileLabel) : null,
        result.hasDigests ? badge(doc, 'badge-status status-blackbox', DIGEST_WARNING) : null,
      ]),
      el(doc, 'p', { className: 'muted', text: '以下内容按结构化字段重新生成；路径、用户名、主机名、IP、对话原文与原始摘要一律不显示。' }),
    ]));
    body.appendChild(el(doc, 'h3', { className: 'block-title', text: result.kind === 'diff' ? '分层锚点对比' : '本机持久锚点' }));
    body.appendChild(renderAnchors(doc, result, rules));
    [renderRhythm(doc, clean.behaviorRhythm), renderExposure(doc, clean.semanticExposure)].forEach(function (panel) { if (panel) body.appendChild(panel); });
    if (clean.networkQuality) body.appendChild(renderNetwork(doc, clean.networkQuality, anthro.network_qc));
    if (result.kind === 'diff') {
      body.appendChild(el(doc, 'details', { className: 'legend' }, [
        el(doc, 'summary', { text: '五态徽章含义（点开）' }),
        el(doc, 'ul', {}, DIFF_STATUSES.map(function (status) {
          return el(doc, 'li', {}, [badge(doc, 'badge-state state-' + status.toLowerCase(), DIFF_STATUS_LABEL[status]), ' ' + DIFF_STATUS_HINT[status]]);
        })),
      ]));
    }
    body.appendChild(el(doc, 'h3', { className: 'block-title', text: '规则核对' }));
    body.appendChild(el(doc, 'ul', { className: 'hit-list' }, anthro.rules.map(function (rule) {
      var hit = hits.get(rule.id);
      return el(doc, 'li', { className: 'hit' + (hit ? ' is-hit' : '') }, [
        el(doc, 'span', { className: 'hit-name', text: rule.id + ' ' + rule.title }),
        hit ? badge(doc, 'badge-state state-changed', (hit.category ? hit.category + ' · ' : '') + '×' + hit.count)
          : badge(doc, 'badge-state state-' + (clean.uncollected ? 'missing' : 'unchanged'), clean.uncollected ? '本档未采集' : '未命中'),
        evidenceBadge(doc, hit && hit.evidenceLevel ? hit.evidenceLevel : rule.evidence_level),
        statusBadge(doc, probeStatusOf(rule.probe_status)),
      ]);
    })));

    var blindspots = el(doc, 'aside', { className: 'boundary' }, [
      el(doc, 'h3', { className: 'boundary-title', text: '端外盲区：本机脚本量不到的部分' }),
      el(doc, 'p', { className: 'muted', text: '以下各项由服务端或其它设备持有，客户端全绿也不能推出免封。' }),
      el(doc, 'ul', {}, clean.blindspotIds.map(function (id) { return el(doc, 'li', { text: labels.get(id).label }); })),
    ]);
    body.appendChild(blindspots);

    body.appendChild(el(doc, 'h3', { className: 'block-title', text: '脱敏晒图卡' }));
    body.appendChild(el(doc, 'div', { className: 'share-grid' }, [
      el(doc, 'div', { className: 'share-card' }, [
        el(doc, 'div', { className: 'share-card-head' }, [
          el(doc, 'strong', { text: model.title }),
          el(doc, 'span', { className: 'muted', text: model.subtitle }),
        ]),
        model.warning ? el(doc, 'p', { className: 'share-warning', text: '⚠ ' + model.warning }) : null,
        model.sections.map(function (section) {
          return el(doc, 'div', { className: 'share-section' }, [
            el(doc, 'strong', { text: section.heading }),
            el(doc, 'ul', {}, section.lines.map(function (line) { return el(doc, 'li', { text: line }); })),
          ]);
        }),
        el(doc, 'div', { className: 'share-footer' }, model.footer.map(function (line) { return el(doc, 'p', { text: line }); })),
      ]),
      el(doc, 'div', { className: 'share-side' }, [
        el(doc, 'p', { className: 'muted', text: '导出前会在浏览器内再套一次白名单脱敏，即使拖入的是未脱敏原始 JSON，图上也不会出现路径、用户名、主机名、IP 或哈希。' }),
        shareActions,
      ]),
    ]));
    notices.textContent = '';
  }

  function dropZone(doc, actions) {
    var input = el(doc, 'input', { type: 'file', accept: '.json,application/json', className: 'file-input', id: 'report-file' });
    input.addEventListener('change', function () {
      if (input.files && input.files[0]) actions.loadFile(input.files[0]);
      input.value = '';
    });
    var zone = el(doc, 'label', { className: 'dropzone', htmlFor: 'report-file' }, [
      input,
      el(doc, 'strong', { text: '把 --scan / --diff 的 JSON 拖到这里，或点击选择文件' }),
      el(doc, 'span', { className: 'muted', text: '只在浏览器内存里解析，不会上传；超过 2 MB 或格式不支持的文件会被直接拒绝。' }),
    ]);
    zone.addEventListener('dragover', function (event) { event.preventDefault(); zone.classList.add('is-dragover'); });
    zone.addEventListener('dragleave', function () { zone.classList.remove('is-dragover'); });
    zone.addEventListener('drop', function (event) {
      event.preventDefault();
      zone.classList.remove('is-dragover');
      if (event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0]) actions.loadFile(event.dataTransfer.files[0]);
    });
    return zone;
  }

  function initDocument(doc) {
    var rules = global.CLOUDMIRROR_RULES;
    if (!rules) throw new Error('CLOUDMIRROR_RULES is missing: data.js must load before app.js');
    var manifest = rules.manifest;
    doc.getElementById('badge-rules').textContent = '规则库 v' + manifest.rules_version;
    doc.getElementById('badge-tool').textContent = '工具 ≥ v' + manifest.tool_min_version;
    var versionNote = doc.querySelectorAll('[data-slot="version-note"]');
    for (var i = 0; i < versionNote.length; i += 1) versionNote[i].textContent = '规则库 v' + manifest.rules_version + ' · 核查基准 ' + manifest.updated_at;

    var simView = doc.getElementById('simulator');
    var simState = { enabled: rules.vendors.anthropic.simulator.toggles.filter(function (toggle) { return toggle.default; }).map(function (toggle) { return toggle.id; }) };
    var simActions = {
      setToggle: function (id, on) {
        if (on) { if (simState.enabled.indexOf(id) === -1) simState.enabled.push(id); } else simState.enabled = simState.enabled.filter(function (item) { return item !== id; });
        renderSimulator(doc, simView, evaluateSimulator(rules, simState), simActions);
      },
      applyPreset: function (id) {
        simState.enabled = rules.vendors.anthropic.simulator.presets.filter(function (preset) { return preset.id === id; })[0].enabled_toggle_ids.slice();
        renderSimulator(doc, simView, evaluateSimulator(rules, simState), simActions);
      },
    };
    renderSimulator(doc, simView, evaluateSimulator(rules, simState), simActions);

    var exportSim = doc.getElementById('sim-export');
    exportSim.addEventListener('click', function () {
      exportSim.disabled = true;
      var model = buildShareCardModel({ type: 'simulator', state: simState }, rules);
      var url = drawShareCard(model);
      var link = el(doc, 'a', { href: url, download: 'cloudmirror-simulator-card.png' });
      doc.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(function () { exportSim.disabled = false; }, 400);
    });

    renderFramework(doc, doc.getElementById('framework'), rules);

    // Report view state
    var reportView = doc.getElementById('report');
    var banner = doc.getElementById('digest-banner');
    var toast = doc.getElementById('toast');
    var reportResult = null;
    var reportActions = {
      dropZone: function () { return dropZone(doc, reportActions); },
      loadDemo: function (kind) { reportResult = validateReportInput(JSON.stringify(rules.report_examples[kind])); showReport(); },
      loadFile: function (file) {
        if (file.size > MAX_REPORT_BYTES) return showError(tooLargeError(file.size).error);
        file.text().then(function (text) { reportResult = validateReportInput(text); showReport(); }, function (error) { showError(invalid('read_failed', '读取文件失败：' + error.message.slice(0, 80)).error); });
      },
      downloadPng: function (model, filename) {
        var link = el(doc, 'a', { href: drawShareCard(model), download: filename });
        doc.body.appendChild(link);
        link.click();
        link.remove();
      },
      previewPng: function (model) {
        doc.getElementById('wechat-image').src = drawShareCard(model);
        doc.getElementById('wechat-overlay').classList.add('is-open');
      },
      copyMarkdown: function (model) {
        var text = renderShareMarkdown(model);
        var notify = function () { toast.textContent = '已复制 Markdown 脱敏卡'; toast.classList.add('is-shown'); setTimeout(function () { toast.classList.remove('is-shown'); }, 2000); };
        if (global.navigator.clipboard && global.navigator.clipboard.writeText) global.navigator.clipboard.writeText(text).then(notify, notify);
        else {
          var area = el(doc, 'textarea', { className: 'sr-only', value: text });
          doc.body.appendChild(area);
          area.select();
          doc.execCommand('copy');
          area.remove();
          notify();
        }
      },
    };
    function showError(error) {
      var notices = reportView.querySelector('[data-slot="report-notices"]');
      notices.textContent = '';
      notices.appendChild(el(doc, 'div', { className: 'notice notice-error', role: 'alert' }, [
        el(doc, 'strong', { text: '无法载入这份文件' }),
        el(doc, 'p', { text: error.message }),
        el(doc, 'code', { className: 'muted small', text: error.code + ' · ' + error.reason }),
      ]));
      activateView('report');
    }
    function showReport() {
      if (!reportResult.ok) return showError(reportResult.error);
      banner.textContent = '⚠ 含本地截断哈希，禁止对外转发：请只分享下方自动脱敏的晒图卡。';
      banner.hidden = !reportResult.hasDigests;
      renderReport(doc, reportView, reportResult, rules, reportActions);
      activateView('report');
    }
    doc.getElementById('wechat-close').addEventListener('click', function () { doc.getElementById('wechat-overlay').classList.remove('is-open'); });
    doc.getElementById('wechat-overlay').addEventListener('click', function (event) { if (event.target === event.currentTarget) event.currentTarget.classList.remove('is-open'); });
    doc.getElementById('report-reset').addEventListener('click', function () {
      reportResult = null;
      banner.hidden = true;
      reportView.querySelector('[data-slot="report-notices"]').textContent = '';
      renderReport(doc, reportView, null, rules, reportActions);
    });

    var current = null;
    function activateView(id) {
      var target = VIEWS.indexOf(id) !== -1 ? id : 'simulator';
      if (target === current) return;
      current = target;
      VIEWS.forEach(function (view) {
        doc.getElementById(view).classList.toggle('is-active', view === target);
        var tab = doc.querySelector('.tab[data-view="' + view + '"]');
        if (tab) { tab.classList.toggle('is-active', view === target); tab.setAttribute('aria-current', view === target ? 'page' : 'false'); }
      });
    }
    global.addEventListener('hashchange', function () { activateView(global.location.hash.replace(/^#/, '')); });

    renderReport(doc, reportView, null, rules, reportActions);
    var embedded = doc.getElementById('cloudmirror-report-data');
    var embeddedText = embedded ? embedded.textContent.trim() : '';
    var embeddedObject = isPlainObject(global.CLOUDMIRROR_EMBEDDED_REPORT) ? global.CLOUDMIRROR_EMBEDDED_REPORT : null;
    if (embeddedText || embeddedObject) {
      reportResult = embeddedText ? validateReportInput(embeddedText) : validateOne(embeddedObject);
      if (!global.location.hash) global.history.replaceState(null, '', '#report');
      showReport();
    }
    activateView(global.location.hash.replace(/^#/, ''));
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { initDocument(document); });
    else initDocument(document);
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      evaluateSimulator: evaluateSimulator,
      validateReportInput: validateReportInput,
      sanitizeReportForShare: sanitizeReportForShare,
      buildShareCardModel: buildShareCardModel,
      renderShareMarkdown: renderShareMarkdown,
      MAX_REPORT_BYTES: MAX_REPORT_BYTES,
    };
  }
})(typeof window !== 'undefined' ? window : globalThis);
