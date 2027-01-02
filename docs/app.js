/* CloudMirror (云镜) offline report.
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
  var REPO_LABEL = 'cloudmirror.dev';
  var QUADRANT_ORDER = ['steady_under', 'steady_over', 'check_under', 'check_over'];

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

  const BILL_FAMILIES = ['opus', 'sonnet', 'haiku', 'fable', 'mythos', 'other'];
  const COURAGE = {
    friendly: '隐私友好型 · 只看基本项', intrusive: '隐私侵入型 · 端侧探针全查',
    shameless: '臭不要脸型 · 含本地脱敏计数',
  };

  function sanitizeTokenBill(raw, pricing) {
    if (!isPlainObject(raw) || raw.checked !== true || !Number.isFinite(raw.plan_usd) || raw.plan_usd <= 0 ||
        !Number.isFinite(raw.estimated_api_usd) || raw.estimated_api_usd < 0) return null;
    const family = isPlainObject(raw.by_family) ? raw.by_family : {};
    const nonnegative = (value) => Number.isFinite(value) && value >= 0 ? value : 0;
    return {
      window: pricing.window_days, plan: raw.plan_usd, usd: raw.estimated_api_usd,
      responses: safeCount(raw.deduped_responses), unpriced: safeCount(raw.unpriced_responses),
      errors: safeCount(raw.read_errors), tokens: nonnegative(raw.total_tokens_m),
      family: Object.fromEntries(BILL_FAMILIES.map((key) => [key, nonnegative(family[key])])),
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

    const process = (Array.isArray(report.collector_diagnostics) ? report.collector_diagnostics : []).find((item) =>
      isPlainObject(item) && item.collector_id === 'process_patterns');
    const processState = kind !== 'scan' ? 'uncollected' : hits.some((hit) => hit.ruleId === 'R1' && hit.count > 0) ? 'seen' :
      process?.state === 'ok' ? 'clear' : ['read_error', 'unsupported'].includes(process?.state) ? 'failed' : 'uncollected';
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
      processState,
      tokenBill: kind === 'scan' ? sanitizeTokenBill(report.token_bill, anthro.model_pricing) : null,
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

  function environmentRow(clean) {
    const network = clean.networkQuality;
    const routeFlag = network && (network.region_support === 'unsupported' ||
      network.domain_route_consistent === 'country_mismatch' || network.dual_stack_consistency === 'country_mismatch' ||
      network.proxy_route_consistency === 'proxied_split_country');
    const checked = network && network.region_support === 'supported' && network.domain_route_consistent === 'consistent';
    return clean.processState === 'seen' || routeFlag ? 'check' : clean.processState === 'clear' && checked ? 'steady' : null;
  }

  function cleanExtraUsd(extraUsd) {
    var n = typeof extraUsd === 'number' ? extraUsd : Number(String(extraUsd == null ? '' : extraUsd).trim());
    if (!isFinite(n) || n < 0 || n > 5000) return 0;
    return Math.floor(n);
  }
  function computeMonthlyCost(planKey, baseUsd, appleTax, extraUsd) {
    var personal = planKey === 'Pro' || planKey === 'Max' || planKey === 'Ultra';
    var base = Number(baseUsd);
    var safeBase = isFinite(base) && base > 0 ? base : 0;
    var taxed = !!(appleTax && personal);
    var subscriptionUsd = taxed ? Math.round(safeBase * 1.25) : safeBase;
    var extra = cleanExtraUsd(extraUsd);
    return { planKey: planKey, baseUsd: safeBase, appleTax: taxed, extraUsd: extra, subscriptionUsd: subscriptionUsd, totalUsd: subscriptionUsd + extra };
  }
  var ENV_CLEAN_CLAIM = /干净|一尘不染|拖过地|刚拆封|像圣人/;
  var MINIMAL_FALLBACK_QUOTE = '钱还在自己兜里，先看清楚再决定。';
  var TIER_THRESHOLDS = [0.3, 1, 3, 6, 12, 25, 50];
  var TIER_DEFS = [
    [0.3, 0, 'Lv.0 慈善家'],
    [1, 1, 'Lv.1 续费股东'],
    [3, 2, 'Lv.2 回本新手'],
    [6, 3, 'Lv.3 羊毛老手'],
    [12, 4, 'Lv.4 烧卡大户'],
    [25, 5, 'Lv.5 显卡杀手'],
    [50, 6, 'Lv.6 羊毛王者'],
    [Infinity, 7, 'Lv.7 机房终结者'],
  ];
  function getReceiptQuotes(explicit) {
    if (explicit && typeof explicit === 'object') return explicit;
    var root = typeof globalThis !== 'undefined' ? globalThis : global;
    return root.CLOUDMIRROR_RULES && root.CLOUDMIRROR_RULES.vendors && root.CLOUDMIRROR_RULES.vendors.anthropic
      ? root.CLOUDMIRROR_RULES.vendors.anthropic.receipt_quotes || null
      : null;
  }
  function filterNeutralQuotes(pool) {
    var neutral = pool.filter(function (line) { return !ENV_CLEAN_CLAIM.test(line); });
    return neutral.length ? neutral : pool;
  }
  function formatMoney(n) {
    var v = Math.round(Number(n) * 100) / 100;
    return Number.isInteger(v) ? String(v) : v.toFixed(2);
  }
  function formatQuote(template, usdValue) {
    if (usdValue == null) return String(template || MINIMAL_FALLBACK_QUOTE);
    return String(template || MINIMAL_FALLBACK_QUOTE).replace(/\{usd\}/g, '$' + formatMoney(usdValue));
  }
  function pickQuote(pool, index) {
    var list = Array.isArray(pool) && pool.length ? pool : [MINIMAL_FALLBACK_QUOTE];
    return list[Math.abs(Math.floor(Number(index) || 0)) % list.length];
  }
  function computePowerTier(ratio, explicitQuotes) {
    var n = Number(ratio), r = isFinite(n) && n > 0 ? n : 0;
    var hit = TIER_DEFS.filter(function (row) { return r < row[0]; })[0];
    var level = hit[1];
    var quotes = getReceiptQuotes(explicitQuotes);
    var calm = !quotes ? [MINIMAL_FALLBACK_QUOTE] : level <= 1 ? (quotes['lv' + level] || [MINIMAL_FALLBACK_QUOTE]) : (quotes['lv' + level + '_steady'] || [MINIMAL_FALLBACK_QUOTE]);
    var loud = !quotes ? [MINIMAL_FALLBACK_QUOTE] : level <= 1 ? (quotes['lv' + level] || [MINIMAL_FALLBACK_QUOTE]) : (quotes['lv' + level + '_check'] || [MINIMAL_FALLBACK_QUOTE]);
    return { level: level, name: hit[2], ratio: r, calm: calm, loud: loud };
  }
  function formatRatio(ratio) {
    if (!Number.isFinite(ratio)) return '超出显示范围';
    var rounded = ratio.toFixed(1);
    for (var i = 0; i < TIER_THRESHOLDS.length; i += 1) {
      var t = TIER_THRESHOLDS[i];
      if (ratio < t && Number(rounded) >= t) return '< ' + t.toFixed(1) + '×';
    }
    return rounded + '×';
  }
  var BILL_HONESTY = '本机单设备 Claude Code 估算，不含网页/手机';
  function billView(clean, plan) {
    const bill = clean.tokenBill;
    if (!bill) return null;
    const ratio = bill.usd / plan;
    const row = environmentRow(clean);
    const partial = !!(bill.errors || bill.unpriced);
    const hasUsage = bill.responses > bill.unpriced && bill.tokens > 0;
    const column = hasUsage ? (ratio >= 1 ? 'over' : partial ? null : 'under') : null;
    const displayRatio = !hasUsage ? '尚无可计价样本' : formatRatio(ratio);
    return { ratio: displayRatio, numeric: hasUsage && Number.isFinite(ratio) ? ratio : null, partial, quadrant: row && column ? row + '_' + column : null, hasUsage: hasUsage };
  }

  function sanitizeHolder(raw) {
    return Array.from(String(raw ?? '').replace(/[\u0000-\u001f\u007f]/g, '').replace(/\s+/gu, ' ').trim()).slice(0, 24).join('');
  }

  var REGION_SHORT = {
    CN: '中国', HK: '香港', MO: '澳门', TW: '台湾', SG: '新加坡', US: '美国', JP: '日本',
    KR: '韩国', GB: '英国', DE: '德国', FR: '法国', CA: '加拿大', AU: '澳大利亚', NL: '荷兰',
  };
  var regionNames;
  function regionShortName(code) {
    if (typeof code !== 'string' || !/^[A-Z]{2}$/.test(code)) return '';
    var name = REGION_SHORT[code];
    if (!name) {
      regionNames = regionNames || new Intl.DisplayNames(['zh-Hans'], { type: 'region' });
      var resolved = regionNames.of(code);
      if (resolved && resolved !== code && resolved !== '未知地区') name = resolved;
    }
    return name || '';
  }
  function regionGreeting(code) {
    var name = regionShortName(code);
    return name ? '你好，我的' + name + '朋友' : '';
  }
  function regionConflict(network) {
    return !!(network && (network.region_support === 'unsupported' || network.domain_route_consistent === 'country_mismatch' ||
      network.dual_stack_consistency === 'country_mismatch' || network.proxy_route_consistency === 'proxied_split_country'));
  }
  function holderView(clean, holder, showRegion) {
    var network = clean.networkQuality;
    var code = showRegion !== false && network && network.egress_country;
    var shortName = code ? regionShortName(code) : '';
    var unsupported = !!(code && (['CN', 'HK', 'MO'].indexOf(code) !== -1 || network.region_support === 'unsupported'));
    var tzConflict = !!(network && (network.timezone_alignment === 'offset_diff' || network.timezone_alignment === 'cross_region_diff'));
    var busted = !!(shortName && !unsupported && (environmentRow(clean) === 'check' || regionConflict(network) || tzConflict));
    var greeting = !shortName ? ''
      : unsupported ? '你好，我的中国朋友'
      : busted ? '模拟' + shortName + '穿帮 · 你好，我的中国朋友'
      : '你好，我的' + shortName + '朋友';
    var name = sanitizeHolder(holder);
    return {
      holder: name,
      regionGreeting: greeting,
      displayHolder: greeting && name ? greeting + ' · ' + name : greeting || (name ? '持票人：' + name : ''),
      regionHot: !!(greeting && (unsupported || busted)),
      shareLine: greeting
        ? '不含 IP / 城市 / 机房 / 进程 / 路径 / 对话明细，可安全分享。'
        : '不含国家 / IP / 机房 / 进程 / 路径 / 对话明细，可安全分享。',
    };
  }

  function receiptCaption(model) {
    var head = model.bill
      ? 'Claude 实测 · ' + model.bill.detail + ' · 回本 ' + model.bill.ratio
      : model.banned ? '刚被封号 · ' + (model.isFree ? '免费号 $0' : '实付 $' + formatMoney(model.bannedUsd || 0))
      : 'Claude 风控体检 · ' + model.envStatus;
    var quote = model.heroQuote ? '「' + model.heroQuote + '」' : '';
    return [head, quote, '本机只读自查，0 上传：' + REPO_LABEL].filter(Boolean).join('\n');
  }

  function receiptFilename() {
    var d = new Date();
    return 'cloudmirror-receipt-' + d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0') + '.png';
  }

  function safePass(clean, anthro, plan, verified, holder = '', showRegion = true, costInfo = null) {
    var info = costInfo || {};
    var quotes = getReceiptQuotes(info.receiptQuotes || (anthro && anthro.receipt_quotes));
    var banned = !!info.banned;
    var isFree = !!info.isFree;
    var who = holderView(clean, holder, showRegion);
    const bill = !banned && !isFree && plan > 0 ? billView(clean, plan) : null;
    const usage = bill ? clean.tokenBill : null;
    const done = clean.anchors.filter((item) => clean.kind === 'scan' ? ['present', 'absent'].includes(item.status) : item.status !== 'INCOMPARABLE');
    const incompCount = clean.anchors.length - done.length;
    const envRow = clean.kind === 'scan' ? environmentRow(clean) : null;
    const envStatus = banned ? '刚被封号'
      : clean.kind === 'diff'
        ? (done.length > 0 ? '对比完成' : '资料不足')
        : envRow === 'check' ? '环境显眼' : envRow === 'steady' ? '环境清爽' : '资料不足';
    const envHint = banned
      ? (isFree ? '免费号没花钱无需退款；查清本机线索再重开。' : '苹果内购找 Apple 退款；官网直购查封号邮件官方申诉通道。')
      : clean.kind === 'diff'
        ? (incompCount > 0 ? `含 ${incompCount} 项不可比；不可比绝不当作已清除或已变化。` : '仅示核查覆盖范围，不带标识名或哈希明细。')
        : envRow === 'check' ? '检测到样本信号或网络冲突线索，不等于违规或必封。'
        : envRow === 'steady' ? '已核查项未见样本信号或地区冲突，不等于免封。'
        : '离线未查出口或本档未查进程，不误判为环境清爽。';
    const profileLabel = clean.profileLabel || (clean.kind === 'diff' ? '快照前后对比' : '档位未记录');
    const sections = [{ role: 'risk', heading: `风控环境状态：${envStatus}`,
      lines: [`完成核查 ${done.length} 项 · 档位：${profileLabel} · 不带环境明细`, envHint] }];
    var quoteIndex = info.quoteIndex || 0;
    var tier = bill && bill.numeric != null ? computePowerTier(bill.numeric, quotes) : null;
    var detail = info.detail || (plan ? ('月费 $' + formatMoney(plan)) : '免费号 $0');
    var month = clean.date && /^\d{4}-\d{2}/.test(clean.date) ? clean.date.slice(0, 7) + ' 实测账单' : '';
    var heroQuote = '';
    var bannedUsd = banned && !isFree ? (plan || 0) : 0;
    if (banned) {
      var bPool = isFree ? (quotes && quotes.banned_free) : (quotes && quotes.banned_paid);
      heroQuote = formatQuote(pickQuote(bPool, quoteIndex), bannedUsd);
    } else if (tier) {
      var tPool = envRow === 'check' ? tier.loud : envRow === 'steady' ? tier.calm : filterNeutralQuotes(tier.calm);
      heroQuote = formatQuote(pickQuote(tPool, quoteIndex), plan);
    } else {
      heroQuote = pickQuote(quotes && quotes.prospect, quoteIndex);
    }
    var quadrant = banned ? 'check_under' : (bill && bill.quadrant ? bill.quadrant : null);
    if (banned) {
      sections.push({ role: 'bill', heading: isFree ? '刚被封号 · 免费号 $0（血本未亏）' : '刚被封号 · ' + detail + '（血本无归）',
        lines: ['「' + heroQuote + '」', isFree ? '先查清本机与出口线索，别急着重复注册。' : '苹果内购请去 reportaproblem.apple.com 退款；官网直购看封号邮件。'] });
    } else if (bill) {
      sections.push({ role: 'bill', heading: '实测估算 $' + usage.usd.toFixed(2) + ' · ' + detail + ' · 回本 ' + bill.ratio,
        lines: [month, tier ? '战力段位：' + tier.name : '', heroQuote ? '「' + heroQuote + '」' : '', BILL_HONESTY,
          bill.partial ? '有未计价或未读样本；仅按已计价部分算。' : '按本地可读样本的 API 等值估算。'].filter(Boolean) });
    }
    if (clean.profile) sections.push({ heading: COURAGE[clean.profile],
      lines: clean.profile === 'shameless' ? ['我查完了。Dario，轮到你了。'] : [] });
    return {
      isReceipt: true,
      banned: banned,
      isFree: isFree,
      bannedUsd: bannedUsd,
      heroQuote: heroQuote,
      holder: who.holder,
      regionGreeting: who.regionGreeting,
      displayHolder: who.displayHolder,
      regionHot: who.regionHot,
      shareLine: who.shareLine,
      verified: !!verified,
      kind: clean.kind,
      kindLabel: KIND_LABEL[clean.kind],
      profileLabel,
      doneCount: done.length,
      envRow: banned ? 'check' : envRow,
      envStatus,
      envHint,
      bill: bill ? { window: usage.window, usd: usage.usd, plan: plan, ratio: bill.ratio, partial: bill.partial,
        detail: detail, tierName: tier && tier.name, tierQuote: heroQuote, month: month, honesty: BILL_HONESTY } : null,
      courageHeading: clean.profile ? COURAGE[clean.profile] : null,
      courageQuote: clean.profile === 'shameless' ? '我查完了。Dario，轮到你了。' : null,
      title: 'CLAUDE 风控体检小票 · 本机实测版',
      subtitle: verified ? 'LOCAL VERIFIED · 本机实测钢印' : '离线载入 · 来源未经核验',
      monthTag: clean.date && /^\d{4}-\d{2}/.test(clean.date) ? clean.date.slice(0, 7) : '',
      sections,
      quadrants: anthro.buffet_quadrants,
      quadrant: quadrant,
      qr: anthro.share_qr,
      footer: ['只证明这份本地报告做过哪些核查，不代表账号安全、封禁或退款判定。', REPO_LABEL,
        'Dario = Claude 母公司 Anthropic CEO', who.shareLine],
    };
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
        : ['本报告没有记录规则命中；未查、失败不等于没看到。'],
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
      warning: '含环境信息，请勿发群' + (clean.includesDigests ? ' · ' + DIGEST_WARNING : ''),
      sections: sections,
      footer: ['边界声明：仅反映本机观察，不代表服务端判定或免封。', '免费开源自查与规则图解：' + REPO_LABEL],
    };
  }

  function buildShareCardModel(input, rules, holder = '', showRegion = true) {
    if (!input || !rules) throw new Error('buildShareCardModel requires input and rules');
    if (input.type === 'simulator') return simulatorShareModel(evaluateSimulator(rules, input.state));
    if (input.type === 'report' && (input.kind === 'scan' || input.kind === 'diff') && isPlainObject(input.report)) {
      const clean = sanitizeReportForShare(input.report, input.kind, rules);
      return input.detailed ? reportShareModel(clean, rules) :
        safePass(clean, rules.vendors.anthropic, clean.tokenBill?.plan, false, holder, showRegion);
    }
    throw new Error('buildShareCardModel: unsupported input type');
  }

  function renderShareMarkdown(model) {
    var out = ['# ' + model.title, '', model.subtitle, ''];
    if (model.displayHolder) out.push(model.displayHolder, '');
    else if (model.holder) out.push('持票人：' + model.holder, '');
    if (model.warning) out.push('> **' + model.warning + '**', '');
    model.sections.forEach(function (section) {
      out.push('**' + section.heading + '**', '');
      section.lines.forEach(function (line) { out.push('- ' + line); });
      out.push('');
    });
    if (model.quadrants) out.push('象限印章：' + (model.quadrants[model.quadrant] || '资料不足，不盖章'),
      '上：环境清爽　下：环境显眼　｜　← 左：纯纯送钱　机房干冒烟 →', '');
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
    var tokens = String(text).match(/\$[\d.,]+(?:\/月)?|[A-Za-z0-9._%+-]+|\s|\S/g) || [''];
    for (var i = 0; i < tokens.length; i += 1) {
      var tok = tokens[i];
      if (tok === '\n') { lines.push(current); current = ''; continue; }
      if (!current && tok === ' ') continue;
      if (current && context.measureText(current + tok).width > maxWidth) {
        lines.push(current.trimEnd());
        current = tok === ' ' ? '' : tok;
      } else current += tok;
      if (context.measureText(current).width > maxWidth) {
        var chunk = '';
        for (var j = 0; j < current.length; j += 1) {
          var ch = current[j];
          if (chunk && context.measureText(chunk + ch).width > maxWidth) { lines.push(chunk); chunk = ch; }
          else chunk += ch;
        }
        current = chunk;
      }
    }
    if (current || !lines.length) lines.push(current);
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
    if (model.quadrants) {
      push('象限印章 · ' + (model.quadrants[model.quadrant] || '资料不足，暂不盖章'),
        { size: 17, weight: 700, color: '#a52e1c', gapBefore: 18 });
      QUADRANT_ORDER.forEach((key, index) => {
        blocks.push({ text: (key === model.quadrant ? '✓ ' : '') + model.quadrants[key], cell: index,
          style: { size: 17, weight: 700, color: key === model.quadrant ? '#fff9ed' : '#25221c', gapBefore: 0 } });
      });
    }
    model.footer.forEach(function (line, index) {
      push(line, { size: 13, weight: 400, color: '#737373', gapBefore: index === 0 ? 26 : 6, rule: index === 0 });
    });
    if (model.qr) blocks.push({ qr: true, style: { gapBefore: 14, height: 96, color: '#1a1a1a', size: 13 } });
    var height = CARD_PAD;
    blocks.forEach(function (block) {
      if (block.qr) { height += block.style.gapBefore + block.style.height; return; }
      if (block.cell === undefined || block.cell % 2) height += (block.style.gapBefore || 0) + CARD_LINE;
    });
    height += CARD_PAD;
    return { canvas: canvas, context: context, blocks: blocks, height: Math.ceil(height), font: font };
  }

  function selectMemeKey(model) {
    return model.quadrant || (model.envRow === 'steady' ? 'steady_under' : 'check_under');
  }

  function parseEmbeddedMemes(raw) {
    var out = {};
    if (!raw) return out;
    try {
      var parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) QUADRANT_ORDER.forEach(function (k) {
        if (typeof parsed[k] === 'string' && parsed[k].startsWith('data:image/webp;base64,')) out[k] = parsed[k];
      });
    } catch (e) {}
    return out;
  }

  function drawLocalReceipt(model, meme) {
    var W = 1080, H = 1440, ink = '#25221c', red = '#a52e1c', muted = '#5c5244', paper = '#f9f0dc';
    var canvas = document.createElement('canvas');
    canvas.width = W;
    canvas.height = H;
    var ctx = canvas.getContext('2d');
    var fontStack = '"Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif';
    var setFont = function (size, weight) { ctx.font = (weight || 700) + ' ' + size + 'px ' + fontStack; };
    var fitText = function (text, size, maxWidth, weight, minSize) {
      var cur = size;
      setFont(cur, weight);
      while (cur > (minSize || 18) && ctx.measureText(text).width > maxWidth) {
        cur -= 2;
        setFont(cur, weight);
      }
      return cur;
    };
    var put = function (text, size, x, y, color, weight, maxWidth) {
      setFont(size, weight);
      if (maxWidth) fitText(text, size, maxWidth, weight, 18);
      ctx.fillStyle = color || ink;
      ctx.textBaseline = 'alphabetic';
      ctx.fillText(text, x, y);
    };
    var putWrapped = function (text, size, x, y, color, weight, maxWidth, lineGap) {
      setFont(size, weight);
      ctx.fillStyle = color || ink;
      ctx.textBaseline = 'alphabetic';
      var lines = wrapText(ctx, text, maxWidth);
      var step = size * (lineGap || 1.42);
      lines.forEach(function (line, i) { ctx.fillText(line, x, y + i * step); });
      return y + lines.length * step;
    };
    var dashRule = function (y) {
      ctx.strokeStyle = '#9b8d78';
      ctx.lineWidth = 2;
      ctx.setLineDash([10, 8]);
      ctx.beginPath(); ctx.moveTo(90, y); ctx.lineTo(990, y); ctx.stroke();
      ctx.setLineDash([]);
    };

    ctx.fillStyle = paper;
    ctx.fillRect(0, 0, W, H);
    ctx.strokeStyle = ink;
    ctx.lineWidth = 3;
    ctx.strokeRect(48, 48, W - 96, H - 96);

    // Header
    put('CLOUDMIRROR 云镜 · RISK CHECK' + (model.monthTag ? ' · ' + model.monthTag : ''), 24, 90, 118, red, 700, 610);
    put('CLAUDE 风控体检小票', 52, 90, 186, ink, 700, 610);
    put(model.kindLabel + ' · ' + model.profileLabel, 20, 90, 224, muted, 500, 610);
    if (model.displayHolder) {
      var holderText = model.displayHolder;
      var holderSize = 21;
      setFont(holderSize, 700);
      while (holderSize > 16 && ctx.measureText(holderText).width > 610) setFont(--holderSize, 700);
      if (ctx.measureText(holderText).width > 610) {
        while (holderText && ctx.measureText(holderText + '…').width > 610) holderText = Array.from(holderText).slice(0, -1).join('');
        holderText += '…';
      }
      put(holderText, holderSize, 90, 256, model.regionHot || !model.regionGreeting ? red : ink, 700, 610);
    }

    // Steel seal stamp
    var stampText = model.verified ? 'LOCAL VERIFIED' : 'UNVERIFIED';
    var stampSub = model.verified ? '本机实测钢印' : '离线载入 · 未核验';
    ctx.save();
    ctx.strokeStyle = model.verified ? red : muted;
    ctx.fillStyle = model.verified ? 'rgba(165, 46, 28, 0.08)' : 'rgba(92, 82, 68, 0.08)';
    ctx.lineWidth = 3;
    ctx.fillRect(722, 96, 268, 128);
    ctx.strokeRect(722, 96, 268, 128);
    ctx.lineWidth = 1.5;
    ctx.strokeRect(732, 106, 248, 108);
    ctx.textAlign = 'center';
    put(stampText, 24, 856, 152, model.verified ? red : muted, 800, 232);
    put(stampSub, 22, 856, 194, model.verified ? red : muted, 700, 232);
    ctx.textAlign = 'left';
    ctx.restore();

    dashRule(274);

    var accent = model.envRow === 'check' ? red : model.envRow === 'steady' ? '#1f6f43' : '#7b6f5e';
    var hasMeme = !!(meme && meme.complete && meme.naturalWidth > 0);
    var box = function (x, y, w, h, f, s, lw) {
      if (f) { ctx.fillStyle = f; ctx.fillRect(x, y, w, h); }
      if (s) { ctx.strokeStyle = s; ctx.lineWidth = lw || 2; ctx.strokeRect(x, y, w, h); }
    };
    var eyebrowText = model.kind === 'diff' ? '本机快照前后对比摘要 · 粗粒度脱敏' : '本机风控体检结论 · 粗粒度脱敏摘要';
    var noDetail = model.regionGreeting ? '不含 IP/城市/机房/进程/路径/对话明细' : '不含国家/机房/进程/IP/路径/对话明细';
    var bx = hasMeme ? 418 : 90, by = 286, bw = hasMeme ? 572 : 900, bh = 296, tx = bx + 28;
    if (hasMeme) {
      ctx.drawImage(meme, 90, 286, 296, 296); box(90, 286, 296, 296, 0, ink, 2.5);
      if (!model.quadrant) { box(90, 538, 296, 44, 'rgba(37,34,28,.82)'); ctx.textAlign = 'center'; put('示例配图 · 非账号判定', 19, 238, 567, paper, 700, 280); ctx.textAlign = 'left'; }
    }
    box(bx, by, bw, bh, '#fff9ed', '#b5a48b'); box(bx, by, 8, bh, accent);
    put(eyebrowText, hasMeme ? 19 : 23, tx, 326, muted, 600, hasMeme ? 518 : 830);
    put(model.envStatus, hasMeme ? 58 : 66, tx, 398, accent, 800, 500);
    put('完成核查 ' + model.doneCount + ' 项 · ' + model.profileLabel, 24, tx, 446, ink, 700, hasMeme ? 518 : 830);
    putWrapped(model.envHint, 19, tx, 486, ink, 500, hasMeme ? 518 : 830, 1.35);
    put(noDetail, 17, tx, 560, muted, 500, hasMeme ? 518 : 830);

    // Bill / status strip (large ROI & real paid cost, 1-line note)
    var stripY = 598, stripH = 112;
    box(90, stripY, 900, stripH, '#f2e8d4');
    ctx.save(); ctx.setLineDash([7, 5]); box(90, stripY, 900, stripH, 0, '#b5a48b', 1.5); ctx.restore();
    if (model.banned) {
      put(model.isFree ? '免费号被封 · $0' : '实付血亏 $' + formatMoney(model.bannedUsd || 0), 40, 114, stripY + 52, red, 800, 560);
      put('天使投资人 · 血本无归', 22, 114, stripY + 90, muted, 700, 560);
      ctx.textAlign = 'right';
      put('已封号', 38, 966, stripY + 60, red, 800, 260);
      ctx.textAlign = 'left';
    } else if (model.bill) {
      var b = model.bill;
      put('$' + b.usd.toFixed(2) + ' · ' + (b.detail || ('月费 $' + b.plan)), 32, 114, stripY + 46, ink, 800, 620);
      put((b.tierName ? b.tierName + ' · ' : '') + b.honesty + (b.partial ? '（含未计价）' : ''), 17, 114, stripY + 86, muted, 600, 650);
      ctx.textAlign = 'right';
      put(b.ratio, 46, 966, stripY + 68, red, 800, 230);
      ctx.textAlign = 'left';
    } else {
      put('本机风控体检 · 未附回本账单', 28, 114, stripY + 48, ink, 700, 850);
      put('加 --token-bill 可顺便估算近 30 天 Claude Code API 等值（不含网页/手机）', 18, 114, stripY + 84, muted, 500, 850);
    }

    // Hero quote: prominent 36px bold with auto-wrap, never overlaps meme or grid
    var quoteY = 768;
    var quoteEnd = putWrapped('「' + (model.heroQuote || MINIMAL_FALLBACK_QUOTE) + '」', 36, 90, quoteY, red, 800, 900, 1.38);
    if (model.courageHeading && quoteEnd < 884) {
      put(model.courageQuote ? model.courageHeading + ' · ' + model.courageQuote : model.courageHeading, 18, 90, Math.min(888, quoteEnd + 6), muted, 700, 900);
    }

    dashRule(906);
    var gridY = 978, cellH = 82;
    put(model.quadrant ? '象限印章 · ' + model.quadrants[model.quadrant] : '象限印章 · 仅作环境自查，未附用量不强行盖章', 23, 90, 938, model.quadrant ? red : muted, 700, 900);
    put('← 左：纯纯送钱', 18, 90, 966, muted, 600, 440);
    ctx.textAlign = 'right'; put('机房干冒烟 →', 18, 990, 966, muted, 600, 440); ctx.textAlign = 'left';
    QUADRANT_ORDER.forEach(function (key, i) {
      var x = 90 + (i % 2) * 450, y = gridY + Math.floor(i / 2) * cellH, hit = key === model.quadrant;
      box(x, y, 450, cellH, hit ? red : '#fff9ed', '#9b8d78');
      put((hit ? '✓ ' : '') + model.quadrants[key], 28, x + 22, y + 52, hit ? paper : ink, 700, 406);
    });
    put('上：环境清爽　下：环境显眼', 18, 90, 1168, muted, 500, 900);

    dashRule(1188);

    // Footer + QR
    put('Dario = Claude 母公司 Anthropic CEO', 24, 90, 1236, ink, 600, 700);
    put(REPO_LABEL, 34, 90, 1284, red, 800, 700);
    putWrapped('只证明这份本地报告做过哪些核查，不代表账号安全、封禁或退款判定。', 20, 90, 1322, muted, 500, 700, 1.38);
    put(model.shareLine, 20, 90, 1370, model.regionHot ? red : muted, 500, 700);

    if (model.qr) {
      var side = 168, qx = 822, qy = 1210, mod = side / (model.qr.size + 4);
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(qx, qy, side, side);
      ctx.fillStyle = ink;
      model.qr.rows.forEach(function (row, r) {
        for (var c = 0; c < row.length; c += 1) {
          if (row[c] === '1') ctx.fillRect(qx + (c + 2) * mod, qy + (r + 2) * mod, Math.ceil(mod), Math.ceil(mod));
        }
      });
    }
    return canvas.toDataURL('image/png');
  }

  function drawShareCard(model, meme) {
    if (model.isReceipt) return drawLocalReceipt(model, meme);
    var layout = layoutCard(model);
    var canvas = layout.canvas;
    var context = layout.context;
    canvas.width = CARD_WIDTH * CARD_SCALE;
    canvas.height = layout.height * CARD_SCALE;
    context.scale(CARD_SCALE, CARD_SCALE);
    context.fillStyle = model.quadrants ? '#fff9ed' : '#ffffff';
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
      if (block.qr) {
        var side = block.style.height, module = side / (model.qr.size + 4);
        context.fillStyle = '#ffffff';
        context.fillRect(CARD_PAD, y, side, side);
        context.fillStyle = '#000000';
        model.qr.rows.forEach(function (row, r) {
          for (var c = 0; c < row.length; c += 1) if (row[c] === '1') {
            context.fillRect(CARD_PAD + (c + 2) * module, y + (r + 2) * module, Math.ceil(module), Math.ceil(module));
          }
        });
        context.fillStyle = block.style.color;
        context.fillText('扫码打开 ' + REPO_LABEL + ' 自测', CARD_PAD + side + 16, y + 20);
        context.fillText('Dario = Claude 母公司 Anthropic CEO', CARD_PAD + side + 16, y + 48);
        y += side;
        return;
      }
      if (block.cell !== undefined) {
        const width = (CARD_WIDTH - CARD_PAD * 2) / 2;
        const x = CARD_PAD + block.cell % 2 * width;
        if (block.style.color === '#fff9ed') { context.fillStyle = '#a52e1c'; context.fillRect(x, y, width, CARD_LINE); }
        context.lineWidth = 1;
        context.strokeRect(x, y, width, CARD_LINE);
        context.fillStyle = block.style.color;
        context.fillText(block.text, x + 8, y);
        if (block.cell % 2) y += CARD_LINE;
        return;
      }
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

  // Renders the `**bold**` / `` `code` `` subset used by the rule pack with DOM text nodes.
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
      const bar = el(doc, 'span', { className: 'bar' + (count ? '' : ' is-empty') + (hour >= 1 && hour <= 5 ? ' is-night' : ''),
        title: String(hour).padStart(2, '0') + ':00 ×' + count });
      bar.style.height = Math.round(count / peak * 100) + '%';
      return bar;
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

  const PROCESS_SUMMARY = {
    seen: '看到了：有样本进程信号，不等于违规。', clear: '没看到：本次未见样本进程信号。',
    failed: '没查成：进程探针失败或系统不支持。', uncollected: '本档未查：报告没有可用的进程核对结果。',
  };

  function renderReport(doc, view, result, rules, actions, verified) {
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
    const shareActions = el(doc, 'div', { className: 'share-actions' });
    const shareCard = el(doc, 'div', { className: 'share-card' });
    const shareText = el(doc, 'textarea', { className: 'copy-text', readonly: true, hidden: true, 'aria-label': '手动复制 Markdown' });
    const shareStatus = el(doc, 'p', { role: 'status', className: 'copy-feedback' });
    const usd = (value) => '$' + value.toFixed(2);
    const bill = clean.tokenBill;
    const STANDARD_BASE = { 20: 'Pro', 100: 'Max', 200: 'Ultra' };
    const OFFLINE_PLANS = [
      { key: 'Pro', text: 'Pro $20', base: 20, personal: true },
      { key: 'Max', text: 'Max $100', base: 100, personal: true },
      { key: 'Ultra', text: 'Ultra $200', base: 200, personal: true },
      { key: 'TeamStd', text: 'Team $25', base: 25, personal: false },
      { key: 'TeamPrem', text: 'Team $125', base: 125, personal: false },
    ];
    if (bill && !STANDARD_BASE[bill.plan]) {
      OFFLINE_PLANS.unshift({ key: 'custom', text: '自填 $' + formatMoney(bill.plan), base: bill.plan, personal: false, custom: true });
    }
    let planKey = bill ? (STANDARD_BASE[bill.plan] || 'custom') : 'Ultra';
    let appleOn = false;
    let extraRaw = '0';
    let quoteIndex = 0;
    let bannedOn = false;
    let freeOn = false;
    let detailed = false;
    let holder = '';
    let regionOn = true;
    let model;
    const planButtons = el(doc, 'div', { className: 'plan-pills', role: 'group', 'aria-label': '月费档位' });
    const ratioText = el(doc, 'strong', { className: 'bill-ratio', 'aria-live': 'polite' });
    const appleInput = el(doc, 'input', { id: 'offline-apple', type: 'checkbox', 'aria-label': 'Apple App Store 苹果税（×1.25）' });
    const extraInput = el(doc, 'input', { id: 'offline-extra', type: 'number', min: '0', max: '5000', step: '1', value: '0', 'aria-label': '额外配套月成本' });
    const bannedInput = el(doc, 'input', { id: 'local-banned', type: 'checkbox' });
    const freeInput = el(doc, 'input', { id: 'local-free', type: 'checkbox' });
    function offlineCost() {
      const row = OFFLINE_PLANS.find((item) => item.key === planKey) || OFFLINE_PLANS[0];
      const cost = computeMonthlyCost(row.key, row.base, appleOn, extraRaw);
      const name = row.text.split(' ')[0];
      const detail = row.custom
        ? (cost.extraUsd ? '自填月成本 $' + formatMoney(row.base) + ' + 配套 $' + cost.extraUsd + ' = 实付 $' + formatMoney(cost.totalUsd) : '自填月成本 $' + formatMoney(row.base))
        : cost.appleTax && cost.extraUsd ? name + ' 苹果税 $' + cost.subscriptionUsd + ' + 配套 $' + cost.extraUsd + ' = 实付 $' + cost.totalUsd
        : cost.appleTax ? name + ' 苹果税 $' + cost.subscriptionUsd
        : cost.extraUsd ? row.text + ' + 配套 $' + cost.extraUsd + ' = 实付 $' + cost.totalUsd
        : '月费 $' + formatMoney(cost.totalUsd);
      return { row: row, cost: cost, detail: detail };
    }
    function updateCard() {
      const picked = bill || bannedOn ? offlineCost() : null;
      const pay = freeOn ? 0 : (picked ? picked.cost.totalUsd : 0);
      const metrics = bill && !bannedOn && !freeOn ? billView(clean, pay) : null;
      const allowRegion = regionOn && !!(clean.networkQuality && clean.networkQuality.egress_country);
      const passInfo = {
        quoteIndex: quoteIndex,
        detail: freeOn ? '免费号 $0' : (picked ? picked.detail : '未附账单'),
        banned: bannedOn,
        isFree: freeOn,
        receiptQuotes: anthro.receipt_quotes,
      };
      model = detailed ? reportShareModel(clean, rules) : safePass(clean, anthro, pay, verified, holder, allowRegion, passInfo);
      if (detailed) model.holder = holder;
      if (bill) ratioText.textContent = bannedOn ? (freeOn ? '免费号 $0 · 刚被封号' : picked.detail + ' · 刚被封号') : freeOn ? '免费号 $0' : picked.detail + ' · ' + (metrics ? metrics.ratio + (metrics.partial ? '（已计价部分）' : '') : '');
      if (appleInput) appleInput.disabled = picked ? !picked.row.personal : false;
      const grid = model.quadrants && el(doc, 'div', { className: 'quadrant-grid' }, [
        el(doc, 'div', { className: 'axis', text: '← 左：纯纯送钱' }),
        el(doc, 'div', { className: 'axis axis-end', text: '机房干冒烟 →' }),
        ...QUADRANT_ORDER.map((key) => el(doc, 'div', {
          className: key === model.quadrant ? 'stamped' : null, text: (key === model.quadrant ? '✓ ' : '') + model.quadrants[key],
        })),
        el(doc, 'div', { className: 'axis axis-row', text: '上：环境清爽　下：环境显眼' }),
      ]);
      const memeSrc = !detailed && model.isReceipt && actions.memeSrc(selectMemeKey(model));
      const sectionNodes = model.sections.map((section) => {
        const lines = !detailed && model.heroQuote
          ? section.lines.filter((line) => line !== '「' + model.heroQuote + '」')
          : section.lines;
        const node = el(doc, 'div', { className: 'share-section' + (section.role ? ' is-' + section.role : '') }, [
          el(doc, 'strong', { text: section.heading }), ...lines.map((line) => el(doc, 'p', { text: line })),
        ]);
        return section.role === 'risk' && memeSrc ? el(doc, 'div', { className: 'share-visual' }, [
          el(doc, 'div', { className: 'share-meme-wrap' }, [
            el(doc, 'img', { className: 'share-meme', src: memeSrc, alt: 'Dario 漫画配图' }),
            !model.quadrant ? el(doc, 'span', { className: 'share-meme-note', text: '示例配图 · 非账号判定' }) : null,
          ]), node]) : node;
      });
      shareCard.replaceChildren(...[
        el(doc, 'div', { className: 'share-card-head' }, [el(doc, 'strong', { text: model.title }), el(doc, 'span', { className: 'stamp-text' + (model.verified ? ' is-verified' : ''), text: model.subtitle })]),
        (model.displayHolder || model.holder) ? el(doc, 'p', {
          className: 'holder-line' + (model.regionHot ? ' is-hot' : ''),
          text: model.displayHolder || ('持票人：' + model.holder),
        }) : null,
        model.warning ? el(doc, 'p', { className: 'share-warning', text: model.warning }) : null,
        ...sectionNodes,
        !detailed && model.heroQuote ? el(doc, 'p', { className: 'local-quote-hero', text: '「' + model.heroQuote + '」' }) : null,
        grid,
        el(doc, 'div', { className: 'share-footer' }, model.footer.map((line) => el(doc, 'p', { text: line }))),
      ].filter(Boolean));
      shareStatus.textContent = '';
      shareText.hidden = true;
      shareText.value = '';
    }
    OFFLINE_PLANS.forEach((item) => planButtons.appendChild(el(doc, 'button', {
      type: 'button', className: 'btn', text: item.text, 'data-plan': item.key, 'aria-pressed': String(planKey === item.key),
      onClick: () => {
        planKey = item.key;
        freeOn = false;
        freeInput.checked = false;
        for (const button of planButtons.children) button.setAttribute('aria-pressed', String(button.dataset.plan === planKey));
        updateCard();
      },
    })));
    appleInput.addEventListener('change', () => { appleOn = appleInput.checked; updateCard(); });
    extraInput.addEventListener('input', () => { extraRaw = extraInput.value; updateCard(); });
    bannedInput.addEventListener('change', () => { bannedOn = bannedInput.checked; updateCard(); });
    freeInput.addEventListener('change', () => { freeOn = freeInput.checked; updateCard(); });
    const quoteButton = el(doc, 'button', { id: 'local-quote-shuffle', type: 'button', className: 'btn', text: '🎲 换一句吐槽', onClick: () => { quoteIndex += 1; updateCard(); } });
    const exportButton = (label, handler, cls) => el(doc, 'button', { type: 'button', className: cls || 'btn', text: label, onClick: handler });
    const copyTextFallback = async (text, msg) => {
      const snapshot = model;
      let copied = false;
      if (global.navigator.clipboard?.writeText) {
        try { await global.navigator.clipboard.writeText(text); copied = true; } catch (error) { /* Permission rejected. */ }
      }
      if (model !== snapshot || !shareText.isConnected) return;
      if (!copied) {
        shareText.value = text;
        shareText.hidden = false;
        shareText.focus();
        shareText.select();
        try { copied = doc.execCommand('copy') === true; } catch (error) { /* Clipboard unavailable. */ }
      }
      if (copied) shareText.hidden = true;
      shareStatus.textContent = copied ? (msg || '已复制') : '复制受限，请长按/Ctrl+C 手动复制';
    };
    const copySafeImage = async () => {
      const snapshot = model;
      const ok = await actions.copyPng(snapshot);
      if (model !== snapshot) return;
      if (ok) {
        shareStatus.textContent = '已复制小票图片，可直接粘贴到微信 / 飞书 / X';
      } else {
        await actions.previewPng(snapshot);
        shareStatus.textContent = '当前环境受限，已弹出大图：电脑右键复制 / 手机长按保存';
      }
    };
    shareActions.append(
      exportButton('📋 复制小票图片', copySafeImage, 'btn btn-primary'),
      exportButton('⬇ 下载 PNG', () => actions.downloadPng(model, receiptFilename())),
      exportButton('💬 复制配文', () => copyTextFallback(receiptCaption(model), '已复制配文')),
    );

    body.appendChild(el(doc, 'div', { className: 'report-head' }, [
      el(doc, 'p', { className: 'kicker', text: verified ? '本机报告 · LOCAL' : '离线载入 · 未验证来源' }),
      el(doc, 'h2', { text: KIND_LABEL[result.kind] }),
      clean.profileLabel ? badge(doc, 'badge-profile profile-' + clean.profile, '档位：' + clean.profileLabel) : null,
      el(doc, 'p', { className: 'plain-result', text: clean.kind === 'scan' ? PROCESS_SUMMARY[clean.processState] : '这是两次本机快照对比；不可比不等于没有变化。' }),
      el(doc, 'p', { className: 'muted', text: '这份报告只说明看过哪些本机信号，不知道平台会怎么判。' }),
    ]));
    const holderInput = el(doc, 'input', { id: 'local-receipt-holder', type: 'text', maxlength: '24', autocomplete: 'off', placeholder: '填昵称或 @ID，仅本地出图，不上传' });
    const updateHolder = () => { holder = sanitizeHolder(holderInput.value); updateCard(); };
    holderInput.addEventListener('input', updateHolder);
    holderInput.addEventListener('compositionend', updateHolder);
    const holderLabel = el(doc, 'label', { className: 'holder-field', text: '小票署名（可选）' });
    holderLabel.appendChild(holderInput);
    const regionToggle = clean.networkQuality && clean.networkQuality.egress_country ? (() => {
      const regionInput = el(doc, 'input', { id: 'local-show-region', type: 'checkbox' });
      regionInput.checked = true;
      regionInput.addEventListener('change', () => { regionOn = regionInput.checked; updateCard(); });
      return el(doc, 'label', { className: 'region-toggle' }, [
        regionInput, el(doc, 'span', {}, [
          '小票印上出口地区称呼（如“你好，我的新加坡朋友”，不含 IP）',
          el(doc, 'small', { className: 'region-hint-inline', text: '公开发 X 或介意暴露地区玩梗可取消勾选' }),
        ]),
      ]);
    })() : null;
    const localFlags = el(doc, 'div', { className: 'local-flags' }, [
      el(doc, 'label', {}, [bannedInput, '刚被封号（血本无归）']),
      el(doc, 'label', {}, [freeInput, '免费号 $0']),
      quoteButton,
    ]);
    const safeBar = el(doc, 'p', { className: 'safe-bar', text: '发群安全已确认：0 IP · 0 硬件码 · 0 路径 · 0 进程名 · 0 聊天正文' });
    body.appendChild(el(doc, 'div', { className: 'share-grid' }, [shareCard, el(doc, 'div', { className: 'share-side' }, [
      el(doc, 'h3', { text: 'CLAUDE 风控体检小票' }),
      safeBar,
      el(doc, 'p', { className: 'muted small', text: '此处只生成脱敏安全版小票，放心发微信群 / 飞书 / X。自留明细已收进下方折叠区，防止误发。' }),
      localFlags, holderLabel, regionToggle, shareActions, shareStatus, shareText,
    ])]));
    if (bill) body.appendChild(el(doc, 'section', { className: 'panel bill-panel' }, [
      el(doc, 'p', { className: 'kicker', text: `锦上添花 · 近 ${bill.window} 天 · 本地 Claude Code` }),
      el(doc, 'h3', { text: '等值 API 费用 ' + usd(bill.usd) }), ratioText, planButtons,
      el(doc, 'div', { className: 'cost-extra' }, [
        el(doc, 'label', {}, [appleInput, 'Apple 税 ×1.25']),
        el(doc, 'label', {}, ['额外配套 +$', extraInput, '/月']),
      ]),
      el(doc, 'p', { className: 'muted small', text: `参考价估算，不是订阅实扣｜${bill.responses} 条去重响应 · ${bill.tokens.toFixed(2)} M token · ${bill.unpriced} 条未计价 · ${bill.errors} 个读取异常或超限文件。` }),
      bill.responses === 0 ? el(doc, 'p', { className: 'small', text: '没有可用响应，不代表实际用量为零。' }) : null,
    ]));
    updateCard();
    const techStatus = el(doc, 'span', { className: 'small copy-feedback', role: 'status' });
    const detailsToggle = exportButton('切到自留明细版（勿发群）', () => {
      detailed = !detailed;
      detailsToggle.textContent = detailed ? '切回发群安全版' : '切到自留明细版（勿发群）';
      updateCard();
    });
    const copyMdBtn = exportButton('复制 Markdown', async () => {
      await copyTextFallback(renderShareMarkdown(model), '已复制 Markdown');
      techStatus.textContent = shareStatus.textContent;
    });
    const downloadDetailBtn = exportButton('下载明细 PNG', () => actions.downloadPng(reportShareModel(clean, rules), 'cloudmirror-detail.png'));
    const technical = el(doc, 'details', { className: 'technical' }, [
      el(doc, 'summary', { text: '展开看技术依据与自留明细（含环境信息，请勿发群）' }),
      el(doc, 'div', { className: 'tech-details-actions' }, [detailsToggle, copyMdBtn, downloadDetailBtn, techStatus]),
      el(doc, 'div', { className: 'badges' }, [
        clean.date ? badge(doc, 'badge-date', '采集 ' + clean.date) : null,
        clean.toolVersion ? badge(doc, 'badge-version', '工具 ' + clean.toolVersion) : null,
        badge(doc, 'badge-version', '规则库 ' + (clean.rulesVersion || '未知')),
      ]),
    ]);
    body.appendChild(technical);
    if (bill) technical.append(el(doc, 'p', { text: '模型家族费用（USD） · ' + anthro.model_pricing.pricing_as_of + '〔证据 ' + anthro.model_pricing.evidence_level + '〕' }),
      el(doc, 'p', { text: anthro.model_pricing.source_note }),
      el(doc, 'ul', {}, Object.entries(bill.family).map(([key, value]) => el(doc, 'li', { text: key + ': ' + usd(value) }))));
    technical.appendChild(el(doc, 'h3', { className: 'block-title', text: result.kind === 'diff' ? '分层锚点对比' : '本机持久锚点' }));
    technical.appendChild(renderAnchors(doc, result, rules));
    [renderRhythm(doc, clean.behaviorRhythm), renderExposure(doc, clean.semanticExposure)].forEach(function (panel) { if (panel) technical.appendChild(panel); });
    if (clean.networkQuality) technical.appendChild(renderNetwork(doc, clean.networkQuality, anthro.network_qc));
    if (result.kind === 'diff') {
      technical.appendChild(el(doc, 'details', { className: 'legend' }, [
        el(doc, 'summary', { text: '五态徽章含义（点开）' }),
        el(doc, 'ul', {}, DIFF_STATUSES.map(function (status) {
          return el(doc, 'li', {}, [badge(doc, 'badge-state state-' + status.toLowerCase(), DIFF_STATUS_LABEL[status]), ' ' + DIFF_STATUS_HINT[status]]);
        })),
      ]));
    }
    technical.appendChild(el(doc, 'h3', { className: 'block-title', text: '规则核对' }));
    technical.appendChild(el(doc, 'ul', { className: 'hit-list' }, anthro.rules.map(function (rule) {
      var hit = hits.get(rule.id);
      return el(doc, 'li', { className: 'hit' + (hit ? ' is-hit' : '') }, [
        el(doc, 'span', { className: 'hit-name', text: rule.id + ' ' + rule.title }),
        hit ? badge(doc, 'badge-state state-changed', (hit.category ? hit.category + ' · ' : '') + '×' + hit.count)
          : badge(doc, 'badge-state', rule.id === 'R1' && clean.kind === 'scan' ? PROCESS_SUMMARY[clean.processState].split('：')[0] : '本报告无结论'),
        evidenceBadge(doc, hit && hit.evidenceLevel ? hit.evidenceLevel : rule.evidence_level),
        statusBadge(doc, probeStatusOf(rule.probe_status)),
      ]);
    })));

    var blindspots = el(doc, 'aside', { className: 'boundary' }, [
      el(doc, 'h3', { className: 'boundary-title', text: '端外盲区：本机脚本量不到的部分' }),
      el(doc, 'p', { className: 'muted', text: '以下各项由服务端或其它设备持有，客户端全绿也不能推出免封。' }),
      el(doc, 'ul', {}, clean.blindspotIds.map(function (id) { return el(doc, 'li', { text: labels.get(id).label }); })),
    ]);
    technical.appendChild(blindspots);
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
    const reportView = doc.getElementById('report');
    const banner = doc.getElementById('digest-banner');
    const preview = doc.getElementById('wechat-overlay');
    const image = doc.getElementById('wechat-image');
    const close = doc.getElementById('wechat-close');
    let opener;
    function closePreview() {
      preview.classList.remove('is-open');
      image.removeAttribute('src');
      opener?.focus();
    }
    function showReport(result, verified = false) {
      if (!result.ok) return showError(result.error);
      banner.textContent = '⚠ 含本地截断哈希，禁止对外转发：请只分享下方自动脱敏的安全版晒图卡。';
      banner.hidden = !result.hasDigests;
      renderReport(doc, reportView, result, rules, reportActions, verified);
    }
    const memeSrcs = parseEmbeddedMemes(doc.getElementById('cloudmirror-memes')?.textContent.trim());
    const memeImgs = {};
    if (typeof global.Image === 'function') Object.entries(memeSrcs).forEach(([k, src]) => {
      const img = new global.Image(); img.src = src; memeImgs[k] = img;
    });
    const readyMeme = (m) => {
      const img = m.isReceipt && memeImgs[selectMemeKey(m)];
      return !img ? Promise.resolve(null) : img.decode
        ? img.decode().then(() => (img.naturalWidth > 0 ? img : null), () => null)
        : Promise.resolve(img.complete && img.naturalWidth > 0 ? img : null);
    };
    const reportActions = {
      memeSrc: (key) => memeSrcs[key] || null,
      dropZone: () => dropZone(doc, reportActions),
      loadDemo: (kind) => showReport(validateOne(rules.report_examples[kind])),
      loadFile: function (file) {
        if (file.size > MAX_REPORT_BYTES) return showError(tooLargeError(file.size).error);
        file.text().then((text) => showReport(validateReportInput(text)),
          () => showError(invalid('read_failed', '无法读取此文件。').error));
      },
      downloadPng: async function (model, filename) {
        const meme = await readyMeme(model);
        var link = el(doc, 'a', { href: drawShareCard(model, meme), download: filename });
        doc.body.appendChild(link);
        link.click();
        link.remove();
      },
      copyPng: async function (model) {
        if (!global.navigator.clipboard?.write || typeof global.ClipboardItem !== 'function') return false;
        const meme = await readyMeme(model);
        const url = drawShareCard(model, meme);
        try {
          const bin = global.atob(url.split(',')[1]);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
          await global.navigator.clipboard.write([new global.ClipboardItem({ 'image/png': new global.Blob([bytes], { type: 'image/png' }) })]);
          return true;
        } catch (error) {
          return false;
        }
      },
      previewPng: async function (model) {
        opener = doc.activeElement;
        const meme = await readyMeme(model);
        image.src = drawShareCard(model, meme);
        preview.classList.add('is-open');
        close.focus();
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
    }
    close.addEventListener('click', closePreview);
    preview.addEventListener('click', (event) => { if (event.target === preview) closePreview(); });
    doc.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && preview.classList.contains('is-open')) closePreview();
    });
    doc.getElementById('report-reset').addEventListener('click', function () {
      closePreview();
      banner.hidden = true;
      reportView.querySelector('[data-slot="report-notices"]').textContent = '';
      renderReport(doc, reportView, null, rules, reportActions);
    });

    const embedded = doc.getElementById('cloudmirror-report-data').textContent.trim();
    if (embedded) {
      if (!global.location.hash) global.history.replaceState(null, '', '#report');
      showReport(validateReportInput(embedded), true);
    } else renderReport(doc, reportView, null, rules, reportActions);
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
      sanitizeHolder: sanitizeHolder,
      regionGreeting: regionGreeting,
      buildShareCardModel: buildShareCardModel,
      renderShareMarkdown: renderShareMarkdown,
      receiptCaption: receiptCaption,
      selectMemeKey: selectMemeKey,
      computeMonthlyCost: computeMonthlyCost,
      computePowerTier: computePowerTier,
      MAX_REPORT_BYTES: MAX_REPORT_BYTES,
    };
  }
})(typeof window !== 'undefined' ? window : globalThis);
