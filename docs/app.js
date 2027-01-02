/* CloudMirror offline report (classic script for file://). */
(function (global) {
  'use strict';

  var MAX_REPORT_BYTES = 2 * 1024 * 1024;
  var SCAN_SCHEMA = 'cloud-mirror.scan.v3';
  var DIFF_SCHEMA = 'cloud-mirror.diff.v3';
  var ERROR_INVALID_REPORT = 'INVALID-REPORT-PAYLOAD';
  var REPO_LABEL = 'cloudmirror.dev';
  var receipt = global.CLOUDMIRROR_RECEIPT || (typeof require === 'function' && typeof module !== 'undefined' ? require('./receipt.js') : null);
  var {
    QUADRANT_ORDER, MINIMAL_FALLBACK_QUOTE, TIER_THRESHOLDS, computeMonthlyCost, overheadNote,
    getReceiptQuotes, filterNeutralQuotes, formatMoney, formatQuote, pickQuote,
    computePowerTier, sanitizeHolder, dataUrlToBlob, copyText,
  } = receipt;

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
  var SCAN_STATE_LABEL = { present: '存在', absent: '不存在', read_error: '读取失败', unsupported: '当前系统无此项', missing: '缺失' };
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
    return { ok: false, error: { code: ERROR_INVALID_REPORT, reason, message } };
  }

  function tooLargeError(bytes) {
    return invalid('too_large', '文件约 ' + (bytes / 1048576).toFixed(1) + ' MB，超过 2 MB 上限，已在读取前拒绝。请改用 --scan / --diff 输出的脱敏 JSON。');
  }

  function probeStatusOf(raw) {
    if (raw === 'server_blackbox') return { raw, label: PROBE_STATUS_LABEL.server_blackbox, className: PROBE_STATUS_CLASS.blackbox };
    if (raw === 'active_policy') return { raw, label: PROBE_STATUS_LABEL.active_policy, className: PROBE_STATUS_CLASS.active };
    var removed = /^removed_in_(.+)$/.exec(String(raw || ''));
    if (removed) return { raw, label: PROBE_STATUS_LABEL.removed + ' · ' + removed[1], className: PROBE_STATUS_CLASS.removed };
    return { raw: String(raw || ''), label: plain(raw) || '状态未知', className: 'status-unknown' };
  }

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
    var toggles = simulator.toggles.map((toggle) => {
      return { id: toggle.id, label: toggle.label, enabled: enabled.has(toggle.id), ruleIds: toggle.rule_ids.slice() };
    });
    var clientRules = anthro.rules.filter((rule) => rule.id !== 'SIFT').map((rule) => {
      var hitBy = toggles.filter((toggle) => toggle.enabled && toggle.ruleIds.indexOf(rule.id) !== -1);
      var described = describeRule(rule);
      described.hit = hitBy.length > 0;
      described.hitByToggleIds = hitBy.map((toggle) => toggle.id);
      return described;
    });
    var sameSet = (a, b) => { return a.size === b.length && b.every((id) => a.has(id)); };
    var presets = simulator.presets.map((preset) => {
      return { id: preset.id, label: preset.label, scopeNote: plain(preset.scope_note), active: sameSet(enabled, preset.enabled_toggle_ids) };
    });
    return {
      toggles: toggles,
      rules: clientRules,
      sift: describeRule(anthro.rules.filter((rule) => rule.id === 'SIFT')[0]),
      boundary: { title: '客户端全绿 ≠ 服务端免封', probeStatus: probeStatusOf('server_blackbox'), text: plain(simulator.scope_note) },
      presets: presets,
    };
  }

  function simulatorShareModel(result) {
    var hit = result.rules.filter((rule) => rule.hit);
    var lines = result.toggles.map((toggle) => (toggle.enabled ? '☑ ' : '☐ ') + toggle.label);
    var sections = [{ heading: '我勾选的环境', lines: lines }];
    sections.push({
      heading: hit.length ? '点亮的规则（仅证据说明）' : '没有点亮任何规则',
      lines: hit.length
        ? hit.map((rule) => rule.id + ' ' + rule.title + '〔证据 ' + rule.evidenceLevel + ' · ' + rule.probeStatus.label + '〕')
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
    if (kind === 'diff' && observations.some((item) => item.substatus !== null && item.substatus !== undefined && !(item.status === 'INCOMPARABLE' && SUBSTATUS_HINT[item.substatus]))) {
      return 'anchor_observations 的 substatus 只能伴随 INCOMPARABLE 出现。';
    }
    if (report.observations !== undefined && !Array.isArray(report.observations)) return 'observations 必须是数组。';
    if (report.collector_diagnostics !== undefined && !Array.isArray(report.collector_diagnostics)) return 'collector_diagnostics 必须是数组。';
    return null;
  }

  function reportHasDigests(report) {
    return report.redaction_mode === 'local_digests' || report.redaction_mode === 'include_digests' || report.include_digests === true;
  }

  var ERR_NOT_OBJ = () => invalid('not_object', '报告内容不是 JSON 对象，无法解析。');
  var ERR_SCHEMA = () => invalid('unsupported_schema', '暂不支持的报告格式（schema）或旧版本输出。请用当前版本的 CloudMirror 重新生成 --scan / --diff 报告。');

  function validateOne(report) {
    if (!isPlainObject(report)) return ERR_NOT_OBJ();
    var kind = report.schema === DIFF_SCHEMA ? 'diff' : report.schema === SCAN_SCHEMA ? 'scan' : null;
    if (!kind) return ERR_SCHEMA();
    var problem = checkShape(report, kind);
    if (problem) return invalid('malformed', '报告结构不完整：' + problem);
    return { ok: true, kind, report, hasDigests: reportHasDigests(report) };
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
    if (!isPlainObject(parsed)) return ERR_NOT_OBJ();
    if (parsed.schema === undefined && (isPlainObject(parsed.diff) || isPlainObject(parsed.scan))) {
      var members = ['diff', 'scan'].filter((key) => isPlainObject(parsed[key]));
      var outcome = null;
      for (var i = 0; i < members.length && !outcome; i += 1) {
        var attempt = validateOne(parsed[members[i]]);
        if (attempt.ok || attempt.error.reason !== 'unsupported_schema') outcome = attempt;
      }
      return outcome || ERR_SCHEMA();
    }
    return validateOne(parsed);
  }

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
    var project = (row, enums, codes) => {
      row = isPlainObject(row) ? row : {};
      var safe = {};
      Object.keys(enums).forEach((key) => {
        safe[key] = enums[key].includes(row[key]) ? row[key] : enums[key][0];
      });
      Object.keys(codes).forEach((key) => {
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
    spec.domains.forEach((host) => {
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
      hits: categories.map((category) => ({ label: category.label, count: safeCount(hits[category.id]) })),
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
      errors: safeCount(raw.read_errors), truncated: safeCount(raw.truncated_files),
      syntheticIgnored: safeCount(raw.synthetic_ignored), tokens: nonnegative(raw.total_tokens_m),
      family: Object.fromEntries(BILL_FAMILIES.map((key) => [key, nonnegative(family[key])])),
    };
  }

  function sanitizeReportForShare(report, kind, rules) {
    var anthro = rules.vendors.anthropic;
    var profile = kind === 'scan' && PROFILE_IDS.indexOf(report.profile) !== -1 ? report.profile : null;
    var profileDef = profile && isPlainObject(anthro.profiles) && isPlainObject(anthro.profiles[profile]) ? anthro.profiles[profile] : null;
    var anchorsById = new Map(anthro.anchors.map((anchor) => [anchor.id, anchor]));
    var observations = report.anchor_observations;
    var stateKey = kind === 'diff' ? 'status' : 'state';
    var anchors = [];
    var unknownAnchors = 0;
    var summary = {};
    TIERS.forEach((tier) => { summary[tier] = {}; });
    observations.forEach((item) => {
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
    anchors.sort((a, b) => TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier));

    var ruleById = new Map(anthro.rules.map((rule) => [rule.id, rule]));
    var categories = new Set();
    ['reversed_sample', 'local_extension'].forEach((group) => {
      Object.keys((anthro.probes.process_patterns || {})[group] || {}).forEach((key) => { categories.add(key); });
    });
    var hits = [];
    (Array.isArray(report.observations) ? report.observations : []).forEach((item) => {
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
      ? boundary.blindspot_ids.filter((id) => blindspots.some((spot) => spot.id === id))
      : blindspots.map((spot) => spot.id);

    const process = (Array.isArray(report.collector_diagnostics) ? report.collector_diagnostics : []).find((item) =>
      isPlainObject(item) && item.collector_id === 'process_patterns');
    const processState = kind !== 'scan' ? 'uncollected' : hits.some((hit) => hit.ruleId === 'R1' && hit.count > 0) ? 'seen' :
      process?.state === 'ok' ? 'clear' : ['read_error', 'unsupported'].includes(process?.state) ? 'failed' : 'uncollected';
    return {
      schema: kind === 'diff' ? DIFF_SCHEMA : SCAN_SCHEMA, kind,
      toolVersion: safeVersion(report.tool_version), rulesVersion: safeVersion(report.rules_version),
      includesDigests: reportHasDigests(report),
      date: safeDate(kind === 'diff' ? report.after_captured_at : report.scanned_at_utc),
      generatedAtMs: ((raw) => typeof raw === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(raw) && Number.isFinite(Date.parse(raw)) ? Date.parse(raw) : null)(report.generated_at || (kind === 'diff' ? report.after_captured_at : report.scanned_at_utc)),
      anchors, unknownAnchors, summary, hits, blindspotIds,
      networkQuality: kind === 'scan' ? sanitizeNetwork(report.network_quality, anthro.network_qc) : null,
      profile, profileLabel: profileDef ? String(profileDef.label) : null,
      behaviorRhythm: kind === 'scan' ? sanitizeRhythm(report.behavior_rhythm) : null,
      semanticExposure: profile === 'shameless' ? sanitizeExposure(report.semantic_exposure, (anthro.semantic_audit || {}).categories || []) : null,
      processState,
      tokenBill: kind === 'scan' ? sanitizeTokenBill(report.token_bill, anthro.model_pricing) : null,
      readErrors: observations.filter((item) => item[stateKey] === 'read_error').length,
    };
  }

  function describeCounts(counts) {
    return DIFF_STATUSES.concat(SCAN_STATES).filter((key) => counts[key])
      .map((key) => (DIFF_STATUS_LABEL[key] || SCAN_STATE_LABEL[key]) + ' ' + counts[key] + ' 项')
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
      .concat(x.hits.map((hit) => hit.label + ' ×' + hit.count));
  }

  function networkSummary(q) {
    var name = (value) => NETWORK_STATES[value] || value;
    var withCountry = (state, code) => name(state) + (code ? '（' + code + '）' : '');
    return [
      '域名出口：' + name(q.domain_route_consistent),
      '出口地区：' + withCountry(q.region_support, q.egress_country) + ' · 时区：' + name(q.timezone_alignment),
      'IPv4 ' + withCountry(q.ipv4_state, q.ipv4_country) + ' · IPv6 ' + withCountry(q.ipv6_state, q.ipv6_country) + ' · ' + name(q.dual_stack_consistency),
      '代理变量：' + (q.proxy_env_set ? '已设置' : '未设置') + ' · ' + name(q.proxy_route_consistency) + (q.direct_country ? '（直连 ' + q.direct_country + '）' : ''),
      '网络类型（公开粗参考）：' + name(q.network_type_hint),
    ];
  }

  function networkRows(q) {
    return Object.keys(q.domains).map((host) => {
      var row = q.domains[host];
      return [host, NETWORK_STATES[row.http_state] || row.http_state, NETWORK_STATES[row.latency] || row.latency, row.country || '—', row.colo || '—'];
    });
  }

  function environmentRow(clean) {
    const network = clean.networkQuality;
    const checked = network && network.region_support === 'supported' && network.domain_route_consistent === 'consistent';
    return clean.processState === 'seen' || regionConflict(network) ? 'check' : clean.processState === 'clear' && checked ? 'steady' : null;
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
    const partial = !!(bill.errors || bill.unpriced || bill.truncated);
    const hasUsage = bill.responses > bill.unpriced && bill.tokens > 0;
    const numeric = hasUsage && Number.isFinite(ratio) ? ratio : null;
    const lowP = !!(partial && numeric != null && numeric < 1);
    const highP = !!(partial && numeric != null && numeric >= 1);
    const column = hasUsage ? (ratio >= 1 ? 'over' : partial ? null : 'under') : null;
    const displayRatio = !hasUsage ? '尚无可计价样本' : formatRatio(ratio);
    return { ratio: displayRatio, numeric, partial, lowP, highP, quadrant: row && column ? row + '_' + column : null, hasUsage };
  }

  var REGION_SHORT = { CN: '中国', HK: '香港', MO: '澳门', TW: '台湾' };
  var regionNames;
  function regionShortName(code) {
    if (typeof code !== 'string' || !/^[A-Z]{2}$/.test(code)) return '';
    if (REGION_SHORT[code]) return REGION_SHORT[code];
    regionNames = regionNames || new Intl.DisplayNames(['zh-Hans'], { type: 'region' });
    var r = regionNames.of(code);
    return r && r !== code && r !== '未知地区' ? r : '';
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
    var multiSignal = Array.isArray(clean.hits) && clean.hits.filter((h) => h.count > 0).length >= 2;
    var busted = !!(shortName && !unsupported && (regionConflict(network) || tzConflict || multiSignal));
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

  function networkFlags(q) {
    var rows = q ? Object.values(q.domains || {}) : [];
    return {
      blocked: rows.filter((row) => row.http_state === 'blocked_403').length,
      errs: rows.filter((row) => row.http_state === 'timeout' || row.http_state === 'network_error').length,
      split: !!(q && (q.domain_route_consistent === 'country_mismatch' || q.dual_stack_consistency === 'country_mismatch' || q.proxy_route_consistency === 'proxied_split_country')),
      unsupported: !!(q && q.region_support === 'unsupported'),
    };
  }

  function buildRiskGrid(clean) {
    var q = clean.networkQuality, r = clean.behaviorRhythm, isDiff = clean.kind === 'diff', f = networkFlags(q);
    var c = (label, status, state) => ({ label, status, state });
    var netTypes = { hosting_datacenter: ['机房特征', 'alert'], isp_or_residential_unverified: ['未见机房', 'ok'], cdn_or_tunnel: ['CDN/隧道', 'neutral'] };
    var nt = q && netTypes[q.network_type_hint];
    var tzAlert = q && (q.timezone_alignment === 'offset_diff' || q.timezone_alignment === 'cross_region_diff');
    return [
      c('① 本机进程', ...(clean.processState === 'seen' ? ['偏显眼', 'alert'] : clean.processState === 'clear' ? ['未见样本', 'ok'] : [isDiff ? '不重扫' : '本档未查', 'neutral'])),
      c('② 域名与出口', ...(!q ? ['离线未测', 'neutral'] : (f.split || f.blocked || f.errs || f.unsupported) ? [f.split ? '出口分裂' : f.blocked ? '含 403' : f.errs ? '访问异常' : '地区不支持', 'alert'] : ['直达一致', 'ok'])),
      c('③ 设备指纹', '已留档 · 非告警', 'neutral'),
      c('④ 出口网络', ...(!q ? ['离线未测', 'neutral'] : nt || ['未判别', 'neutral'])),
      c('⑤ 系统与地区', ...(!q ? ['未测对齐', 'neutral'] : tzAlert ? ['时区偏离', 'alert'] : q.timezone_alignment === 'aligned' ? ['基本一致', 'ok'] : ['未知', 'neutral'])),
      c('⑥ 使用节律', ...(!r || !r.found ? ['未统计', 'neutral'] : r.nightShare >= 0.35 ? ['凌晨偏高', 'alert'] : ['作息正常', 'ok'])),
    ];
  }

  function receiptCaption(model) {
    var b = model.bill, qName = model.quadrant && model.quadrants && model.quadrants[model.quadrant];
    return receipt.buildCaption({
      source: model.manualRoi ? 'public' : 'local',
      kind: model.banned ? 'banned' : (b || model.manualRoi) ? 'bill' : 'scan',
      quote: model.heroQuote,
      title: qName || model.envStatus, envStatus: model.envStatus, profile: model.profileLabel,
      riskSummary: !b && !model.banned && !model.manualRoi ? model.riskSummary : '',
      rank: model.banned ? model.banRank : '',
      plan: model.banned ? model.bannedUsd : b ? b.plan : model.manualPlanUsd,
      usd: b && b.usd,
      ratio: b && b.hasUsage ? b.ratio : (model.manualRoi ? formatMoney(model.manualRatio) + '×' : ''),
      tierName: b ? b.tierName : model.manualTierName,
      baseUsd: model.baseUsd, overheadUsd: model.overheadUsd,
      partial: !!(b && b.partial), hasUsage: b ? b.hasUsage : undefined, free: !!model.isFree,
      region: model.regionGreeting, holder: model.holder, host: REPO_LABEL,
    });
  }

  function receiptFilename(ms) { return 'cloudmirror-receipt-' + receipt.beijingTime(ms).fileStamp + '.png'; }

  function clampBan(v) {
    var n = Number(v);
    return isFinite(n) && n >= 1 ? Math.min(99, Math.floor(n)) : 1;
  }

  function safePass(clean, anthro, plan, verified, holder = '', showRegion = true, costInfo = null) {
    var info = costInfo || {};
    var quotes = getReceiptQuotes(info.receiptQuotes || (anthro && anthro.receipt_quotes));
    var mode = info.mode || (info.banned ? 'manual-banned' : 'auto');
    var banned = mode === 'manual-banned' || !!info.banned;
    var manualRoi = mode === 'manual-roi', manual = banned || manualRoi, isFree = banned && !!info.isFree;
    var bannedCount = clampBan(info.bannedCount);
    var rawRatio = Number(info.manualRatio);
    var manualRatio = isFinite(rawRatio) && rawRatio > 0 ? rawRatio : 2;
    var who = holderView(clean, holder, showRegion);
    const allowBill = mode !== 'risk' && !banned && !manualRoi && !isFree && info.showBill !== false && plan > 0;
    const bill = allowBill ? billView(clean, plan) : null;
    const usage = bill ? clean.tokenBill : null;
    const showQuadrants = mode === 'bill' || mode === 'manual-banned' || mode === 'manual-roi' || (mode === 'auto' && ((!!bill && bill.hasUsage && !bill.lowP) || manual));
    const riskGrid = buildRiskGrid(clean);
    const alertItems = riskGrid.filter((item) => item.state === 'alert');
    const riskSummary = alertItems.length ? alertItems.length + ' 类风控信号偏显眼' : '';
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
    var lowP = !!(bill && bill.lowP), highP = !!(bill && bill.highP);
    var tier = manualRoi ? computePowerTier(manualRatio, quotes)
      : bill && bill.numeric != null && !lowP ? computePowerTier(bill.numeric, quotes) : null;
    var detail = info.detail || (plan ? ('月费 $' + formatMoney(plan)) : '免费号 $0');
    var month = clean.date && /^\d{4}-\d{2}/.test(clean.date) ? clean.date.slice(0, 7) + ' 实测账单' : '';
    var heroQuote = '';
    var singleUsd = banned && !isFree ? (plan || 0) : 0;
    var bannedUsd = singleUsd * bannedCount;
    var rawOh = Number(info.overheadUsd), unitOh = isFree || !isFinite(rawOh) || rawOh <= 0 ? 0 : rawOh;
    var rawBase = Number(info.baseUsd);
    var unitBase = isFree ? 0 : (unitOh > 0 && isFinite(rawBase) && rawBase >= 0 ? rawBase : Math.max(0, (plan || 0) - unitOh));
    var totalBase = banned ? unitBase * bannedCount : unitBase;
    var totalOh = banned ? unitOh * bannedCount : unitOh;
    var costMeta = totalOh > 0 ? { baseUsd: totalBase, overheadUsd: totalOh } : null;
    var banRank = isFree ? '零元体验风控' : bannedCount >= 4 ? 'Dario 领投股东' : bannedCount >= 2 ? 'Dario 连续天使投资人' : 'Dario 天使投资人';
    var manualCol = manualRatio >= 1 ? 'over' : 'under';
    if (banned) {
      var bPool = isFree ? (quotes && quotes.banned_free) : (totalOh > 0 && quotes && quotes.banned_overhead ? quotes.banned_overhead : quotes && quotes.banned_paid);
      heroQuote = formatQuote(pickQuote(bPool, quoteIndex), bannedUsd, costMeta);
    } else if (tier) {
      var isTrap = !!(bill && bill.hasUsage && !lowP && totalOh > 0 && usage.usd >= unitBase && usage.usd < plan);
      var tPool = isTrap && quotes && quotes.overhead_trap ? quotes.overhead_trap
        : totalOh > 0 && tier.level <= 1 && quotes && quotes.overhead_under ? quotes.overhead_under
        : envRow === 'check' ? tier.loud : envRow === 'steady' ? tier.calm : filterNeutralQuotes(tier.calm);
      heroQuote = formatQuote(pickQuote(tPool, quoteIndex), plan, costMeta);
    } else {
      var sPool = envRow === 'check' ? (quotes && quotes.scan_only_check) : (quotes && quotes.scan_only_steady);
      heroQuote = pickQuote(sPool, quoteIndex);
    }
    var quadrant = banned ? 'check_under'
      : manualRoi ? (envRow === 'steady' || envRow === 'check' ? envRow + '_' + manualCol : null)
      : (bill && bill.quadrant ? bill.quadrant : null);
    var unkCol = showQuadrants && !quadrant && (manualRoi || (bill && bill.hasUsage && !lowP))
      ? (manualRoi ? manualCol : (bill.numeric >= 1 ? 'over' : 'under')) : null;
    var candidateKeys = unkCol ? (unkCol === 'over' ? ['steady_over', 'check_over'] : ['steady_under', 'check_under']) : null;
    var axisLine = unkCol ? (unkCol === 'over' ? '已定右列 · 联网复测可定上下' : '已定左列 · 联网复测可定上下') : null;
    var memeKey = manualRoi ? (quadrant || 'steady_' + manualCol) : (unkCol ? 'steady_' + unkCol : null);
    var bh = !bill ? '' : !bill.hasUsage ? '尚无可计价样本 · ' + detail
      : lowP ? '部分统计 · 暂不判回本 · ' + detail + ' · ' + bill.ratio
      : '实测估算 $' + usage.usd.toFixed(2) + ' · ' + detail + (highP ? ' · 至少已吃回 ' : ' · 回本 ') + bill.ratio;
    if (banned) {
      sections.push({ role: 'bill', heading: isFree ? '刚被封号 · 免费号 $0（血本未亏）' : '刚被封号 · ' + detail + (bannedCount > 1 ? ' × ' + bannedCount + ' = 血亏 $' + formatMoney(bannedUsd) : '（血本无归）'),
        lines: ['「' + heroQuote + '」', isFree ? '先查清本机与出口线索，别急着重复注册。' : '苹果内购请去 reportaproblem.apple.com 退款；官网直购看封号邮件。'] });
    } else if (manualRoi) {
      sections.push({ role: 'bill', heading: '自填体感回本 · ' + formatMoney(manualRatio) + '× · ' + detail,
        lines: ['战力段位：' + tier.name, '「' + heroQuote + '」', '风控信号来自本机实测，倍率为自填估算。'] });
    } else if (bill) {
      sections.push({ role: 'bill', heading: bh,
        lines: [month, tier ? '战力段位：' + tier.name : '', heroQuote ? '「' + heroQuote + '」' : '', BILL_HONESTY,
          bill.partial ? '有未计价或未读样本；仅按已计价部分算。' : '按本地可读样本的 API 等值估算。'].filter(Boolean) });
    }
    if (clean.profile) sections.push({ heading: COURAGE[clean.profile],
      lines: clean.profile === 'shameless' ? ['我查完了。Dario，轮到你了。'] : [] });
    return {
      isReceipt: true, banned, manual, manualRoi, manualRatio, manualPlanUsd: manualRoi ? plan : 0,
      manualTierName: manualRoi ? tier.name : '', manualDetail: manualRoi ? detail : '',
      isFree, bannedCount, singleUsd, bannedUsd, baseUsd: totalBase, overheadUsd: totalOh, banRank, banPlanLabel: info.planLabel || '',
      memeKey, appleTax: isFree ? false : !!(info.appleTax), heroQuote,
      holder: who.holder, regionGreeting: who.regionGreeting, displayHolder: who.displayHolder,
      regionHot: who.regionHot, shareLine: who.shareLine, verified: !!verified, kind: clean.kind,
      kindLabel: KIND_LABEL[clean.kind], profileLabel, doneCount: done.length, envRow: banned ? 'check' : envRow,
      envStatus, envHint, riskGrid, riskSummary, showQuadrants,
      hiddenBillUsd: !banned && !bill && !manualRoi && clean.tokenBill && clean.tokenBill.usd > 0 ? clean.tokenBill.usd : 0,
      riskRankLabel: riskSummary || (envRow === 'steady' ? '已查项未见踩雷信号' : '建议联网或第二档复测'),
      riskSubLine: alertItems.length
        ? '重点关注：' + alertItems.map((it) => it.status === '出口分裂' ? '出口分裂' : it.label.replace(/^[①-⑥]\s*/, '')).join(' · ')
        : '已核查 ' + done.length + ' 项 · 设备指纹仅作留档',
      bill: bill ? { window: usage.window, usd: usage.usd, plan, ratio: bill.ratio, partial: bill.partial,
        hasUsage: bill.hasUsage, lowP, highP, head: bh, detail, tierName: tier && tier.name, tierQuote: heroQuote, month, honesty: BILL_HONESTY } : null,
      title: 'CLAUDE 风控体检小票 · 本机实测版',
      subtitle: manual ? 'LOCAL + SELF-REPORT · 风控实测 · 战绩自填'
        : verified ? 'LOCAL VERIFIED · 本机实测钢印' : '离线载入 · 来源未经核验',
      generatedAtMs: clean.generatedAtMs || null,
      bjtLabel: receipt.beijingTime(clean.generatedAtMs).label,
      sections, quadrants: anthro.buffet_quadrants, quadrant, candidateKeys, axisLine, qr: anthro.share_qr,
      footer: ['只证明这份本地报告做过哪些核查，不代表账号安全、封禁或退款判定。', REPO_LABEL,
        'Dario = Claude 母公司 Anthropic CEO', who.shareLine],
    };
  }

  function reportShareModel(clean, rules) {
    var anthro = rules.vendors.anthropic;
    var labels = new Map(anthro.out_of_band_blindspots.map((spot) => [spot.id, spot.label]));
    var sections = [];
    var head = [];
    if (clean.date) head.push('采集日期 ' + clean.date);
    if (clean.toolVersion) head.push('工具 ' + clean.toolVersion);
    if (clean.unknownAnchors) head.push('另有 ' + clean.unknownAnchors + ' 项未知锚点未展示');
    if (clean.profileLabel) head.push('档位 ' + clean.profileLabel);
    if (head.length) sections.push({ heading: '概要', lines: [head.join(' · ')] });

    sections.push({
      heading: clean.kind === 'diff' ? '清理验身（前后对比）' : '本机持久锚点',
      lines: TIERS.filter((tier) => Object.keys(clean.summary[tier]).length)
        .map((tier) => TIER_LABEL[tier] + '：' + describeCounts(clean.summary[tier])),
    });
    if (clean.kind === 'diff') {
      var notable = clean.anchors.filter((anchor) => anchor.status !== 'UNCHANGED');
      if (notable.length) {
        sections.push({
          heading: '未变化之外的项',
          lines: notable.map((anchor) => {
            var extra = anchor.substatus ? '（' + SUBSTATUS_HINT[anchor.substatus] + '）' : '';
            return anchor.label + '〔' + TIER_LABEL[anchor.tier] + '〕：' + DIFF_STATUS_LABEL[anchor.status] + extra;
          }),
        });
      }
    }
    sections.push({
      heading: '规则核对',
      lines: clean.hits.length
        ? clean.hits.map((hit) => hit.ruleId + ' ' + hit.title + (hit.category ? '（' + hit.category + '）' : '') + ' ×' + hit.count)
        : ['本报告没有记录规则命中；未查、失败不等于没看到。'],
    });
    if (clean.behaviorRhythm) sections.push({ heading: RHYTHM_TITLE, lines: rhythmLines(clean.behaviorRhythm).concat(RHYTHM_NOTE) });
    if (clean.semanticExposure) sections.push({ heading: SEMANTIC_TITLE, lines: exposureLines(clean.semanticExposure).concat(SEMANTIC_NOTE) });
    if (clean.networkQuality) {
      sections.push({ heading: NETWORK_TITLE, lines: networkRows(clean.networkQuality).map((row) => row.join(' · '))
        .concat(networkSummary(clean.networkQuality)) });
      sections.push({ heading: NETWORK_BOUNDARY, lines: anthro.network_qc.blindspots.map((spot) => spot.label)
        .concat(anthro.network_qc.network_types.scope_note, NETWORK_CROSSCHECK) });
    }
    if (clean.blindspotIds.length) {
      sections.push({
        heading: '端外盲区（本机不可见）',
        lines: clean.blindspotIds.map((id) => labels.get(id)),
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
      const info = input.costInfo || null;
      const plan = info && info.plan != null ? info.plan : clean.tokenBill?.plan;
      return input.detailed ? reportShareModel(clean, rules) :
        safePass(clean, rules.vendors.anthropic, plan, false, holder, showRegion, info);
    }
    throw new Error('buildShareCardModel: unsupported input type');
  }

  function renderShareMarkdown(model) {
    var out = ['# ' + model.title, '', model.subtitle, ''];
    if (model.displayHolder) out.push(model.displayHolder, '');
    else if (model.holder) out.push('持票人：' + model.holder, '');
    if (model.warning) out.push('> **' + model.warning + '**', '');
    model.sections.forEach((section) => {
      out.push('**' + section.heading + '**', '');
      section.lines.forEach((line) => { out.push('- ' + line); });
      out.push('');
    });
    if (model.quadrants) out.push('象限印章：' + (model.quadrants[model.quadrant] || '资料不足，不盖章'),
      '上：环境清爽　下：环境显眼　｜　← 左：纯纯送钱　机房干冒烟 →', '');
    model.footer.forEach((line) => { out.push('> ' + line); });
    return out.join('\n');
  }

  var CARD_WIDTH = 720;
  var CARD_PAD = 36;
  var CARD_LINE = 24;
  var CARD_SCALE = 2;

  function layoutCard(model) {
    var canvas = document.createElement('canvas');
    var context = canvas.getContext('2d');
    var inner = CARD_WIDTH - CARD_PAD * 2;
    var blocks = [];
    var font = (size, weight) => (weight || 400) + ' ' + size + 'px "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif';
    var push = (text, style) => {
      context.font = font(style.size, style.weight);
      receipt.wrapTokens(context, text, inner).forEach((line) => { blocks.push({ text: line, style: style }); });
    };
    push(model.title, { size: 24, weight: 700, gapBefore: 0 });
    push(model.subtitle, { size: 14, weight: 400, color: '#595959', gapBefore: 6 });
    if (model.warning) push('⚠ ' + model.warning, { size: 16, weight: 700, color: '#b42318', gapBefore: 14 });
    model.sections.forEach((section) => {
      push(section.heading, { size: 15, weight: 700, gapBefore: 22 });
      section.lines.forEach((line) => { push(line, { size: 15, weight: 400, color: '#262626', gapBefore: 4 }); });
    });
    if (model.quadrants) {
      push('象限印章 · ' + (model.quadrants[model.quadrant] || '资料不足，暂不盖章'),
        { size: 17, weight: 700, color: '#a52e1c', gapBefore: 18 });
      QUADRANT_ORDER.forEach((key, index) => {
        blocks.push({ text: (key === model.quadrant ? '✓ ' : '') + model.quadrants[key], cell: index,
          style: { size: 17, weight: 700, color: key === model.quadrant ? '#fff9ed' : '#25221c', gapBefore: 0 } });
      });
    }
    model.footer.forEach((line, index) => {
      push(line, { size: 13, weight: 400, color: '#737373', gapBefore: index === 0 ? 26 : 6, rule: index === 0 });
    });
    if (model.qr) blocks.push({ qr: true, style: { gapBefore: 14, height: 96, color: '#1a1a1a', size: 13 } });
    var height = CARD_PAD;
    blocks.forEach((block) => {
      if (block.qr) { height += block.style.gapBefore + block.style.height; return; }
      if (block.cell === undefined || block.cell % 2) height += (block.style.gapBefore || 0) + CARD_LINE;
    });
    height += CARD_PAD;
    return { canvas, context, blocks, height: Math.ceil(height), font };
  }

  function selectMemeKey(model) {
    return model.memeKey || model.quadrant || (model.envRow === 'steady' ? 'steady_under' : 'check_under');
  }

  function parseEmbeddedMemes(raw) {
    var out = {};
    if (!raw) return out;
    try {
      var parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) QUADRANT_ORDER.forEach((k) => {
        if (typeof parsed[k] === 'string' && parsed[k].startsWith('data:image/webp;base64,')) out[k] = parsed[k];
      });
    } catch (e) {}
    return out;
  }

  function drawLocalReceipt(model, meme) {
    var b = model.bill, fullB = !!(b && b.hasUsage && !b.lowP), ban = model.banned, free = model.isFree, roi = model.manualRoi;
    var pure = !ban && !b && !roi, bc = model.bannedCount || 1, single = formatMoney(model.singleUsd || 0), loss = formatMoney(model.bannedUsd || 0);
    var oh = model.overheadUsd || 0, base = formatMoney(model.baseUsd || 0), ohStr = formatMoney(oh);
    var hasOh = oh > 0 && !free && !pure;
    return receipt.drawReceipt({
      timestampLabel: model.bjtLabel || receipt.beijingTime(model.generatedAtMs).label,
      generatedAtMs: model.generatedAtMs,
      title: 'CLAUDE 风控体检小票',
      pillText: model.displayHolder || '',
      pillHot: !!model.regionHot,
      stampTop: model.manual ? 'LOCAL + SELF-REPORT' : model.verified ? 'LOCAL VERIFIED' : 'UNVERIFIED',
      stampBottom: model.manual ? '风控实测 · 战绩自填' : model.verified ? '本机实测钢印' : '离线载入 · 未核验',
      stampHot: !model.manual && !!model.verified,
      stampDouble: true,
      memeNote: '',
      tone: model.envRow === 'check' ? 'check' : model.envRow === 'steady' ? 'steady' : 'unknown',
      envChip: model.envStatus,
      costChip: ban ? (free ? (bc > 1 ? '已封 ' + bc + ' 个号 · 免费号 $0' : '免费号 $0')
          : hasOh ? (bc > 1 ? '已封 ' + bc + ' 号 · 总投入 $' + loss : '总投入 $' + loss)
          : (bc > 1 ? '已封 ' + bc + ' 个号 · 单号 $' + single : '实付 $' + single))
        : roi ? (hasOh ? '总投入 $' + formatMoney(model.manualPlanUsd) : model.manualDetail)
        : b ? (hasOh ? '总投入 $' + formatMoney(b.plan) : b.detail) : (model.profileLabel || '本机实测'),
      extraChip: hasOh ? '官价 $' + base + ' · 损耗 $' + ohStr : (!free && !pure && model.appleTax ? '含苹果税' : ''),
      heroEyebrow: ban ? (free ? '零成本撞风控' : '封号战损（通常不退月费）')
        : roi ? '自填体感回本倍率'
        : b ? '近 30 天月费回本倍率' : '本机风控体检结论',
      heroValue: ban ? (free ? '免费号 $0 秒封' : model.bannedUsd > 0 ? '血亏 $' + loss : '已封号')
        : roi ? formatMoney(model.manualRatio) + '×'
        : fullB ? (b.highP ? '至少 ' : '') + b.ratio
        : (model.envStatus === '资料不足' ? '待补核查' : model.envStatus),
      rankLabel: ban ? model.banRank
        : roi ? model.manualTierName
        : b && b.tierName ? b.tierName : model.riskRankLabel,
      subLine: ban ? (free ? '先查清环境再重开'
          : hasOh ? '官价 $' + base + ' + 苹果税/配套损耗 $' + ohStr + '（血本无归）'
          : bc > 1 ? bc + ' 个 ' + (model.banPlanLabel || '账号') + ' · 累计血亏 $' + loss
          : (model.bannedUsd > 0 ? '月付 $' + loss + ' · ' : '') + '血本无归')
        : roi ? (hasOh ? '官价 $' + base + ' + 损耗 $' + ohStr + ' · 自估 ' + formatMoney(model.manualRatio) + '×'
          : '实付 $' + formatMoney(model.manualPlanUsd) + ' · ' + (model.quadrant ? model.quadrants[model.quadrant] : '环境待复测（未盖章）'))
        : fullB ? (hasOh ? '官价 $' + base + ' + 损耗 $' + ohStr : '实付 $' + formatMoney(b.plan)) + (b.highP ? ' · 至少估用 $' : ' · 估用 $') + b.usd.toFixed(2) + (b.partial ? '（仅已计价部分）' : '')
        : model.riskSubLine,
      cardFoot: pure
        ? (model.hiddenBillUsd > 0 ? '另：本地已计价部分估用 $' + model.hiddenBillUsd.toFixed(2) + '（默认不入主位）' : '只读本机信号，不代表官方封禁判定')
        : roi ? '风控信号来自本机实测 · 倍率为自填估算'
        : (model.profileLabel ? model.profileLabel + ' · ' : '') + (ban ? (free ? '查清本机线索再重开' : '苹果内购找 Apple 退款；官网直购查申诉邮件') : b && model.quadrant ? model.quadrants[model.quadrant]
          : (b && b.partial ? '仅按已计价部分估算' : model.envHint)),
      quote: model.heroQuote || MINIMAL_FALLBACK_QUOTE,
      quadrants: model.quadrants,
      stampedKey: model.quadrant,
      candidateKeys: model.candidateKeys,
      axisLine: model.axisLine,
      showQuadrants: !!model.showQuadrants,
      riskGrid: model.riskGrid,
      siteLabel: REPO_LABEL,
      disclaimer: '本机单设备估算，非官方安全或封禁判定',
      qr: model.qr,
    }, meme);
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
    layout.blocks.forEach((block) => {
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
        var side = block.style.height;
        receipt.drawQr(context, model.qr, CARD_PAD, y, side);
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

  function el(doc, tag, attrs, children) {
    var node = doc.createElement(tag);
    Object.keys(attrs || {}).forEach((key) => {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'className') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key.slice(0, 2) === 'on') node.addEventListener(key.slice(2).toLowerCase(), value);
      else node.setAttribute(key, value === true ? '' : value);
    });
    var append = (child) => {
      if (Array.isArray(child)) { child.forEach(append); return; }
      if (child !== null && child !== undefined && child !== false) node.appendChild(typeof child === 'string' ? doc.createTextNode(child) : child);
    };
    (children || []).forEach(append);
    return node;
  }

  // Renders `**bold**` / `` `code` `` via DOM text nodes.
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

  function mk(doc) { return (tag, cls, text, kids) => el(doc, tag, { className: cls || null, text: text === 0 ? null : text }, kids); }
  function badge(doc, className, text) { return el(doc, 'span', { className: 'badge ' + className, text }); }
  function badgeList(doc, lines) { const h = mk(doc); return h('ul', 'network-summary', 0, lines.map((line) => h('li', 0, 0, [badge(doc, 'badge-status', line)]))); }
  function evidenceBadge(doc, level) { return badge(doc, 'badge-ev ev-' + (EVIDENCE_LEVELS.indexOf(level) !== -1 ? level : 'none'), '证据 ' + plain(level)); }
  function statusBadge(doc, probeStatus) { return badge(doc, 'badge-status ' + probeStatus.className, probeStatus.label); }

  function renderSixQuestions(doc, clean, isDiff) {
    const h = mk(doc), q = clean.networkQuality, r = clean.behaviorRhythm, x = clean.semanticExposure;
    const ns = (v) => NETWORK_STATES[v] || v;
    const hits = clean.hits.filter((hit) => hit.count > 0);
    const proc = isDiff ? '快照对比不重扫进程'
      : clean.processState === 'seen' ? '命中样本进程：' + (hits.length ? hits.map((hit) => (hit.category || hit.title) + ' ×' + hit.count).join('、') : '有线索')
      : PROCESS_SUMMARY[clean.processState].split('：')[0];
    const f = networkFlags(q);
    const domText = q ? `4 个核心域名已测（${ns(q.domain_route_consistent)}${f.blocked ? `，${f.blocked} 个 403` : ''}${f.errs ? `，${f.errs} 个超时/错误` : ''}${f.split ? '，存在出口分裂' : ''}）`
      : '本次离线，未测网络出口';
    const cnt = (tiers) => clean.anchors.filter((a) => tiers.includes(a.tier) && (isDiff ? a.status !== 'INCOMPARABLE' : a.status === 'present')).length;
    const rows = [
      ['1. 你电脑上到底跑着些什么？', 0, `${proc}；终端代理变量：${q ? (q.proxy_env_set ? '已设置' : '未设置') : '离线未测'}`],
      ['2. 你有没有动过它要访问的域名？', 0, domText],
      ['3. 换了账号，它还能认出这台电脑吗？', 1, `${isDiff ? '已对比' : '已读到'}：应用软标 ${cnt(['app_soft'])} 项 · 系统/硬件硬标 ${cnt(['os_hard', 'hw_hard'])} 项 · 局域网标 ${cnt(['lan_anchor'])} 项。硬件 ID、机器码和网卡每台正常电脑都有，显示「存在」完全正常、不是风控告警；这一项只有在「两个账号共用同机/同路由器产生关联」或「封号后清缓存/换机验证是否清干净」时才有价值。`],
      ['4. 这台电脑是自己买的，还是机房批量开的？', 0, q ? '出口网络类型（公开粗参考）：' + ns(q.network_type_hint) : '本次离线未测'],
      ['5. 系统改成了英文，机器最初是什么样？', 0, (q ? '系统时区与出口地区：' + ns(q.timezone_alignment) : '未测对齐') + (x ? `；脱敏中文对话占比：${CJK_BAND_LABEL[x.cjkBand]}（${percent(x.cjkRatio)}）` : '')],
      ['6. 这台电脑用了多久，背后是真人在操作还是自动化脚本？', 0, (r ? (r.found ? `近 ${r.windowDays} 天活跃 ${r.activeDays} 天 · 凌晨 01–05 点占比 ${percent(r.nightShare)}` : '未找到本地 projects 目录') : '未统计本地会话目录') + '（桌面 5 秒键鼠交互与硬件电池老化不在 CLI 扫描范围）'],
    ];
    return h('section', 'tech-layer', 0, [
      h('h3', 'block-title', '对照长文 6 类风控问题：你这台机器测出了什么'),
      h('div', 'q-grid', 0, rows.map(([title, isId, text]) => h('article', 'q-card' + (isId ? ' is-id' : ''), 0, [
        h('h4', 0, 0, [title, h('span', 'q-tag' + (isId ? ' is-id' : ''), isId ? '设备身份标识 · 非风控告警' : '风控观察信号')]),
        h('p', 'small', text),
      ]))),
    ]);
  }

  function renderAnchors(doc, clean, rules) {
    const h = mk(doc), anthro = rules.vendors.anthropic;
    const isDiff = clean.kind === 'diff';
    const wrap = h('div', 'anchor-layers');
    TIERS.forEach((tier) => {
      const items = clean.anchors.filter((anchor) => anchor.tier === tier);
      if (!items.length) return;
      wrap.appendChild(h('section', 'layer', 0, [
        h('div', 'layer-head', 0, [
          h('h3', 0, TIER_LABEL[tier]),
          h('span', 'muted', TIER_HINT[tier]),
          h('span', 'layer-counts', describeCounts(clean.summary[tier])),
        ]),
        h('ul', 'anchor-list', 0, items.map((anchor) => {
          const statusLabel = isDiff ? DIFF_STATUS_LABEL[anchor.status] : SCAN_STATE_LABEL[anchor.status];
          const uncollected = !isDiff && anchor.status === 'missing';
          const hint = isDiff ? DIFF_STATUS_HINT[anchor.status] : (uncollected ? '本档未采集：换用 --profile intrusive 可采集。' : null);
          const statusBadgeNode = badge(doc, 'badge-state state-' + (uncollected ? 'missing' : anchor.status.toLowerCase()), uncollected ? '本档未采集' : statusLabel);
          return h('li', 'anchor status-' + anchor.status.toLowerCase() + (uncollected ? ' is-uncollected' : ''), 0, [
            h('div', 'anchor-head', 0, [el(doc, 'span', { className: 'anchor-name', text: anchor.label, title: anchor.id }), statusBadgeNode]),
            anchor.substatus ? h('p', 'substatus', SUBSTATUS_HINT[anchor.substatus]) : null,
            hint ? h('p', 'muted small', hint) : null,
            h('p', 'muted small', 0, [rich(doc, anthro.anchors.find((a) => a.id === anchor.id).scope_note)]),
          ]);
        })),
      ]));
    });
    return wrap;
  }

  function renderRhythm(doc, rhythm) {
    if (!rhythm) return null;
    const h = mk(doc), peak = Math.max(...rhythm.histogram, 1);
    const bars = rhythm.histogram.map((count, hour) => {
      const bar = el(doc, 'span', { className: 'bar' + (count ? '' : ' is-empty') + (hour >= 1 && hour <= 5 ? ' is-night' : ''),
        title: String(hour).padStart(2, '0') + ':00 ×' + count });
      bar.style.height = Math.round(count / peak * 100) + '%';
      return bar;
    });
    return h('section', 'panel rhythm', 0, [
      h('h3', 0, RHYTHM_TITLE),
      badgeList(doc, rhythmLines(rhythm)),
      rhythm.found ? el(doc, 'div', { className: 'bars', role: 'img', 'aria-label': '24 小时修改时间分布' }, bars) : null,
      h('p', 'muted small', RHYTHM_NOTE),
    ]);
  }

  function renderExposure(doc, exposure) {
    if (!exposure) return null;
    const h = mk(doc);
    return h('section', 'panel semantic', 0, [
      h('h3', 0, SEMANTIC_TITLE),
      badgeList(doc, exposureLines(exposure).slice(0, 2)),
      h('table', 'net-matrix', 0, [
        h('thead', 0, 0, [h('tr', 0, 0, [el(doc, 'th', { scope: 'col', text: '白名单类别' }), el(doc, 'th', { scope: 'col', text: '命中消息数' })])]),
        h('tbody', 0, 0, exposure.hits.map((hit) => h('tr', 0, 0, [el(doc, 'th', { scope: 'row', text: hit.label }), h('td', 0, '×' + hit.count)]))),
      ]),
      h('p', 'muted small', SEMANTIC_NOTE),
    ]);
  }

  function renderNetwork(doc, quality, spec) {
    const h = mk(doc);
    return h('section', 'panel network-qc', 0, [
      h('h3', 0, NETWORK_TITLE),
      h('div', 'table-wrap', 0, [h('table', 'net-matrix', 0, [
        h('thead', 0, 0, [h('tr', 0, 0, ['核心域名', 'HTTP 档位', '耗时', '国家码', '边缘节点'].map((label) => el(doc, 'th', { scope: 'col', text: label })))]),
        h('tbody', 0, 0, networkRows(quality).map((row) => h('tr', 0, 0, row.map((cell, index) => el(doc, index === 0 ? 'th' : 'td', { scope: index === 0 ? 'row' : null, text: cell }))))),
      ])]),
      badgeList(doc, networkSummary(quality)),
      h('p', 'muted small', spec.region_policy.scope_note + ' 双栈探测绕过终端 HTTP 代理；也会提示代理与直连 IPv6 的跨国差异。'),
      h('aside', 'boundary', 0, [
        h('h4', 0, NETWORK_BOUNDARY),
        h('p', 'muted', spec.network_types.scope_note),
        h('ul', 0, 0, spec.blindspots.map((spot) => h('li', 0, spot.label))),
        h('p', 'muted', NETWORK_CROSSCHECK),
      ]),
    ]);
  }

  const PROCESS_SUMMARY = {
    seen: '看到了：有样本进程信号，不等于违规。', clear: '没看到：本次未见样本进程信号。',
    failed: '没查成：进程探针失败或系统不支持。', uncollected: '本档未查：报告没有可用的进程核对结果。',
  };

  function renderReport(doc, view, result, rules, actions, verified) {
    const h = mk(doc);
    var body = view.querySelector('[data-slot="report-body"]');
    var notices = view.querySelector('[data-slot="report-notices"]');
    body.textContent = '';
    doc.getElementById('report-reset').hidden = !result;
    const exportButton = (label, handler, cls) => el(doc, 'button', { type: 'button', className: cls || 'btn', text: label, onClick: handler });
    const chk = (id) => el(doc, 'input', { id, type: 'checkbox' });
    if (!result) {
      body.appendChild(h('div', 'empty', 0, [
        h('h2', 0, '还没有报告：两种方式把结果带进来'),
        h('div', 'empty-grid', 0, [
          h('div', 'empty-card', 0, [
            h('h3', 0, '方式一：离线报告直接内嵌'),
            h('p', 'muted', '用 --report-html 生成的单文件报告会在本页内嵌脱敏结果，双击打开即停留在本视角。'),
          ]),
          h('div', 'empty-card', 0, [
            h('h3', 0, '方式二：拖入本地 JSON（纯内存解析，0 上传）'),
            h('p', 'muted', '先在终端生成报告，再把文件拖到下方虚线框，或点击选择文件（上限 2 MB）。'),
            h('pre', 'cli', 0, [
              h('code', 0, 'python3 scripts/client_check.py --scan --offline --no-star-prompt > scan.json\npython3 scripts/client_check.py --scan --offline --no-star-prompt --profile intrusive > scan.json\npython3 scripts/client_check.py --snapshot before.json --no-star-prompt\npython3 scripts/client_check.py --diff before.json --no-star-prompt > diff.json'),
            ]),
          ]),
        ]),
        actions.dropZone(),
        h('div', 'demo-row', 0, [
          h('span', 'muted', '没有环境也想先看效果？'),
          exportButton('载入演示报告：体检单', () => actions.loadDemo('scan')),
          exportButton('载入演示报告：清理验身单', () => actions.loadDemo('diff')),
        ]),
      ]));
      return;
    }
    var anthro = rules.vendors.anthropic;
    var clean = sanitizeReportForShare(result.report, result.kind, rules);
    var labels = new Map(anthro.out_of_band_blindspots.map((spot) => [spot.id, spot]));
    var hits = new Map(clean.hits.map((hit) => [hit.ruleId, hit]));
    const shareActions = h('div', 'share-actions');
    const shareCard = h('div', 'share-card');
    const shareText = el(doc, 'textarea', { className: 'copy-text', readonly: true, hidden: true, 'aria-label': '手动复制 Markdown' });
    const shareStatus = el(doc, 'p', { role: 'status', className: 'copy-feedback' });
    const usd = (value) => '$' + value.toFixed(2);
    const bill = clean.tokenBill;
    const STANDARD_BASE = { 20: 'Pro', 25: 'TeamStd', 100: 'Max', 125: 'TeamPrem', 200: 'Ultra' };
    const OFFLINE_PLANS = [
      { key: 'free', text: '免费号 $0', base: 0, personal: false },
      { key: 'Pro', text: 'Pro $20', base: 20, personal: true },
      { key: 'Max', text: 'Max $100', base: 100, personal: true },
      { key: 'Ultra', text: 'Ultra $200', base: 200, personal: true },
      { key: 'TeamStd', text: 'Team $25', base: 25, personal: false },
      { key: 'TeamPrem', text: 'Team $125', base: 125, personal: false },
    ];
    if (bill && !STANDARD_BASE[bill.plan]) {
      OFFLINE_PLANS.splice(1, 0, { key: 'custom', text: '自填 $' + formatMoney(bill.plan), base: bill.plan, personal: false, custom: true });
    }
    const MANUAL_RATIOS = [[0.5, '0.5× 纯送钱'], [2, '2× 回本新手'], [5, '5× 羊毛老手'], [15, '15× 显卡杀手'], [50, '50× 机房终结者']];
    const initMetrics = bill ? billView(clean, bill.plan) : null;
    const hasFullBill = !!(clean.kind === 'scan' && bill && initMetrics && initMetrics.hasUsage && !initMetrics.lowP);
    let mode = hasFullBill ? 'bill' : 'risk', manualTab = 'banned', bannedCount = 1, manualRatio = 2;
    let planKey = bill ? (STANDARD_BASE[bill.plan] || 'custom') : 'Ultra';
    let appleOn = false, extraRaw = '0', quoteIndex = Math.floor(Math.random() * 1000), detailed = false, holder = '', regionOn = true;
    let safeModel, viewModel, paintSeq = 0;
    const pillBtn = (text, attrs, onClick) => el(doc, 'button', { type: 'button', className: 'btn', text, onClick, ...attrs });
    const modeDefs = [['risk', '纯风控体检'], ...(hasFullBill ? [['bill', '本地实测账单']] : []), ['manual', '手动拼战绩 / 封号战损']];
    const modeButtons = modeDefs.map(([k, t]) => pillBtn(t, { role: 'radio', 'data-mode': k }, () => { mode = k; updateCard(); }));
    const modeGroup = el(doc, 'div', { className: 'mode-switch', role: 'radiogroup', 'aria-label': '小票模式' }, modeButtons);
    const manualTabButtons = [['banned', '累计封号战损'], ['roi', '自填体感回本']].map(([k, t]) => pillBtn(t, { role: 'tab', 'data-manual-tab': k }, () => { manualTab = k; if (k === 'roi' && planKey === 'free') planKey = 'Ultra'; updateCard(); }));
    const manualTabs = el(doc, 'div', { className: 'manual-tabs', role: 'tablist', 'aria-label': '自填战绩类型' }, manualTabButtons);
    const banCountInput = el(doc, 'input', { id: 'manual-ban-count', type: 'number', min: '1', max: '99', step: '1', value: '1', 'aria-label': '自定义被封号个数' });
    const setBanCount = (v) => { bannedCount = clampBan(v); updateCard(); };
    const banQuickButtons = [1, 2, 3, 5].map((n) => pillBtn(n + ' 个', { 'data-ban-count': String(n) }, () => { banCountInput.value = String(n); setBanCount(n); }));
    banCountInput.addEventListener('input', () => setBanCount(banCountInput.value));
    const banCountWrap = h('div', 'ban-count-wrap', 0, [h('p', 'manual-sub-label', '被封号个数（1–99）'), el(doc, 'div', { className: 'ban-count-row', role: 'group', 'aria-label': '被封号个数' }, [...banQuickButtons, h('label', 'small', 0, ['自定义 ', banCountInput, ' 个'])])]);
    const roiButtons = MANUAL_RATIOS.map(([val, t]) => pillBtn(t, { 'data-ratio': String(val) }, () => { manualRatio = val; updateCard(); }));
    const roiWrap = h('div', 'roi-wrap', 0, [h('p', 'manual-sub-label', '体感用量倍率'), el(doc, 'div', { className: 'plan-pills', role: 'group', 'aria-label': '体感用量倍率' }, roiButtons)]);
    const planButtons = el(doc, 'div', { className: 'plan-pills', role: 'group', 'aria-label': '月费档位' });
    const ratioText = h('strong', 'bill-ratio'); ratioText.setAttribute('aria-live', 'polite');
    const appleInput = chk('offline-apple'); appleInput.setAttribute('aria-label', 'Apple App Store 苹果税（×1.25）');
    const extraInput = el(doc, 'input', { id: 'offline-extra', type: 'number', min: '0', max: '5000', step: '1', value: '0', 'aria-label': '额外配套月成本' });
    const costKicker = h('p', 'kicker'), costTitle = h('h3'), costMeta = h('p', 'muted small');
    const costHint = h('p', 'bill-hint'), costOhNote = h('p', 'muted small overhead-note'), costBody = h('div', 'bill-body'), costPanel = h('section', 'panel bill-panel');
    const posterImg = el(doc, 'img', { className: 'local-receipt-img', alt: 'CLAUDE 风控体检小票 · 本机实测版' });
    posterImg.style.cssText = 'display:block;width:100%;height:auto;border:1px solid #b5a48b;background:#f9f0dc';
    function offlineCost() {
      const row = OFFLINE_PLANS.find((item) => item.key === planKey) || OFFLINE_PLANS[1];
      const isFree = row.key === 'free';
      const cost = computeMonthlyCost(row.key, row.base, isFree ? false : appleOn, isFree ? 0 : extraRaw);
      const extra = !isFree && cost.extraUsd ? ' + 配套 $' + cost.extraUsd + ' = 实付 $' + formatMoney(cost.totalUsd) : '';
      const detail = isFree ? '免费号 $0'
        : row.custom ? '自填月成本 $' + formatMoney(row.base) + extra
        : cost.appleTax ? row.text.split(' ')[0] + ' 苹果税 $' + cost.subscriptionUsd + extra
        : extra ? row.text + extra : '月费 $' + formatMoney(cost.totalUsd);
      return { row, cost, detail, isFree };
    }
    function paintPoster(snap) {
      const seq = ++paintSeq;
      actions.renderPng(snap).then((url) => {
        if (seq !== paintSeq || !posterImg.isConnected) return;
        posterImg.src = url;
      });
    }
    function updateCard() {
      const isRisk = mode === 'risk', isBill = mode === 'bill', isManual = mode === 'manual';
      const isBanned = isManual && manualTab === 'banned', isRoi = isManual && manualTab === 'roi';
      if (!isBanned && planKey === 'free') planKey = bill ? (STANDARD_BASE[bill.plan] || 'custom') : 'Ultra';
      const picked = !isRisk ? offlineCost() : null;
      const isFree = !!(isBanned && picked && picked.isFree);
      const pay = !picked || isFree ? 0 : picked.cost.totalUsd;
      const metrics = isBill && bill ? billView(clean, pay) : null;
      const allowRegion = regionOn && !!(clean.networkQuality && clean.networkQuality.egress_country);
      if (isFree && appleOn) { appleOn = false; appleInput.checked = false; }
      const effectiveMode = isBill ? 'bill' : isBanned ? 'manual-banned' : isRoi ? 'manual-roi' : 'risk';
      const passInfo = {
        mode: effectiveMode, quoteIndex, showBill: isBill, bannedCount, manualRatio,
        planLabel: picked ? picked.row.text.split(' ')[0] : '',
        detail: isFree ? '免费号 $0' : (picked ? picked.detail : '未附账单'),
        baseUsd: isFree || !picked ? 0 : picked.cost.baseUsd,
        overheadUsd: isFree || !picked ? 0 : picked.cost.overheadUsd,
        banned: isBanned, isFree, appleTax: !isFree && !!(picked && picked.cost.appleTax),
        receiptQuotes: anthro.receipt_quotes,
      };
      safeModel = Object.freeze(safePass(clean, anthro, pay, verified, holder, allowRegion, passInfo));
      viewModel = detailed ? reportShareModel(clean, rules) : safeModel;
      if (detailed) {
        viewModel.holder = holder;
        viewModel.warning = '自留明细（勿直接发群） · ' + (viewModel.warning || '含环境信息');
      }
      modeButtons.forEach((btn) => btn.setAttribute('aria-checked', String(btn.dataset.mode === mode)));
      manualTabButtons.forEach((btn) => btn.setAttribute('aria-selected', String(btn.dataset.manualTab === manualTab)));
      banQuickButtons.forEach((btn) => btn.setAttribute('aria-pressed', String(Number(btn.dataset.banCount) === bannedCount)));
      roiButtons.forEach((btn) => btn.setAttribute('aria-pressed', String(Number(btn.dataset.ratio) === manualRatio)));
      for (const btn of planButtons.children) {
        btn.hidden = btn.dataset.plan === 'free' && !isBanned;
        btn.setAttribute('aria-pressed', String(btn.dataset.plan === planKey));
      }
      manualTabs.hidden = !isManual;
      banCountWrap.hidden = !isBanned;
      roiWrap.hidden = !isRoi;
      const showHint = isRisk && !!bill && !hasFullBill;
      costPanel.hidden = isRisk && !showHint;
      costBody.hidden = isRisk;
      costHint.hidden = !showHint;
      if (showHint) {
        costHint.textContent = !initMetrics.hasUsage
          ? '近 30 天尚无可计价样本，已自动出纯风控小票；可在右侧选「手动拼战绩」自填梗图。'
          : '已计价部分估用 ' + usd(bill.usd) + '（部分统计，不入小票主位）；可在右侧选「手动拼战绩」自填。';
      }
      costKicker.textContent = isBill ? '锦上添花 · 近 ' + bill.window + ' 天 · 本地 Claude Code'
        : isBanned ? '战绩自填 · 累计封号战损（不伪装本地账单）' : '战绩自填 · 体感回本梗图（不伪装本地账单）';
      costTitle.hidden = !isBill;
      if (isBill) costTitle.textContent = '等值 API 费用 ' + usd(bill.usd);
      costMeta.hidden = !isBill;
      if (isBill) costMeta.textContent = `参考价估算｜${bill.responses} 条响应 · ${bill.tokens.toFixed(2)} M · ${bill.unpriced} 未计价 · ${bill.errors} 异常${bill.truncated ? ` · ${bill.truncated} 裁剪` : ''}。`;
      const showOhNote = !isRisk && !isFree && !!picked && picked.cost.overheadUsd > 0;
      costOhNote.hidden = !showOhNote;
      if (showOhNote) costOhNote.textContent = overheadNote(picked.cost.baseUsd, picked.cost.overheadUsd);
      ratioText.textContent = isBanned
        ? (isFree ? (bannedCount > 1 ? '已封 ' + bannedCount + ' 个 · 免费号 $0 秒封' : '免费号 $0 秒封')
          : '累计血亏 $' + formatMoney(pay * bannedCount) + '（' + bannedCount + ' × ' + picked.detail + '）')
        : isRoi ? picked.detail + ' · 自填 ' + formatMoney(manualRatio) + '× · ' + safeModel.manualTierName
        : isBill && picked ? picked.detail + ' · ' + (metrics ? metrics.ratio + (metrics.partial ? '（仅已计价部分）' : '') : '') : '';
      appleInput.disabled = isFree || (picked ? !picked.row.personal : false);
      extraInput.disabled = isFree;
      if (!detailed) {
        shareCard.replaceChildren(
          posterImg,
          h('p', 'small muted', '电脑右键图片即可复制粘贴到微信 / X（手机长按保存）'),
          h('div', 'sr-only', 0, [
            h('strong', 0, safeModel.title),
            h('span', 'stamp-text' + (safeModel.verified && !safeModel.manual ? ' is-verified' : ''), safeModel.subtitle),
            safeModel.displayHolder ? h('p', 'holder-line' + (safeModel.regionHot ? ' is-hot' : ''), safeModel.displayHolder) : null,
            h('strong', 0, '风控环境状态：' + safeModel.envStatus + (safeModel.banned && safeModel.isFree ? ' · 免费号 $0' : '')),
            safeModel.bill ? h('span', 0, safeModel.bill.head + (safeModel.bill.tierName ? ' · ' + safeModel.bill.tierName : ''))
              : safeModel.manualRoi ? h('span', 0, '自填 ' + formatMoney(safeModel.manualRatio) + '× · ' + safeModel.manualTierName)
              : safeModel.banned ? h('span', 0, safeModel.banRank + (safeModel.bannedUsd > 0 ? ' · 血亏 $' + formatMoney(safeModel.bannedUsd) : ''))
              : h('span', 0, safeModel.riskRankLabel),
            safeModel.heroQuote ? h('p', 'local-quote-hero', '「' + safeModel.heroQuote + '」') : null,
            safeModel.quadrant && safeModel.quadrants ? h('span', 'stamped', '✓ ' + safeModel.quadrants[safeModel.quadrant]) : null,
            h('p', 0, safeModel.shareLine),
          ]),
        );
        paintPoster(safeModel);
      } else {
        shareCard.replaceChildren(...[
          h('div', 'share-card-head', 0, [h('strong', 0, viewModel.title), h('span', 'stamp-text', viewModel.subtitle)]),
          viewModel.holder ? h('p', 'holder-line', '持票人：' + viewModel.holder) : null,
          viewModel.warning ? h('p', 'share-warning', viewModel.warning) : null,
          ...viewModel.sections.map((s) => h('div', 'share-section', 0, [h('strong', 0, s.heading), ...s.lines.map((l) => h('p', 0, l))])),
          h('div', 'share-footer', 0, viewModel.footer.map((l) => h('p', 0, l))),
        ].filter(Boolean));
      }
      shareStatus.textContent = '';
      shareText.hidden = true;
      shareText.value = '';
    }
    OFFLINE_PLANS.forEach((item) => planButtons.appendChild(pillBtn(item.text, { 'data-plan': item.key }, () => { planKey = item.key; updateCard(); })));
    appleInput.addEventListener('change', () => { appleOn = planKey === 'free' ? false : appleInput.checked; updateCard(); });
    extraInput.addEventListener('input', () => { extraRaw = extraInput.value; updateCard(); });
    const quoteButton = el(doc, 'button', { id: 'local-quote-shuffle', type: 'button', className: 'btn', text: '🎲 换一句吐槽', onClick: () => { quoteIndex += 1; updateCard(); } });
    const copyTextFallback = (text, msg) => copyText(doc, global.navigator, text, shareText, shareStatus, msg, true);
    const copySafeImage = async () => {
      const snapshot = safeModel, ok = await actions.copyPng(snapshot);
      if (safeModel !== snapshot) return;
      if (ok) shareStatus.textContent = '已复制小票图片，可直接粘贴到微信 / 飞书 / X';
      else { await actions.previewPng(snapshot); shareStatus.textContent = '高清小票已就绪：电脑右键复制图片 / 手机长按保存'; }
    };
    shareActions.append(
      exportButton('📋 复制小票图片', copySafeImage, 'btn btn-primary'),
      exportButton('⬇ 下载 PNG', () => actions.downloadPng(safeModel, receiptFilename(safeModel.generatedAtMs))),
      exportButton('💬 复制配文', () => copyTextFallback(receiptCaption(safeModel), '已复制配文')),
    );

    body.appendChild(h('div', 'report-head', 0, [
      h('p', 'kicker', verified ? '本机报告 · LOCAL' : '离线载入 · 未验证来源'),
      h('h2', 0, KIND_LABEL[result.kind]),
      clean.profileLabel ? badge(doc, 'badge-profile profile-' + clean.profile, '档位：' + clean.profileLabel) : null,
      h('p', 'plain-result', clean.kind === 'scan' ? PROCESS_SUMMARY[clean.processState] : '这是两次本机快照对比；不可比不等于没有变化。'),
      h('p', 'muted', '这份报告只说明看过哪些本机信号，不知道平台会怎么判。'),
    ]));
    const holderInput = el(doc, 'input', { id: 'local-receipt-holder', type: 'text', maxlength: '24', autocomplete: 'off', placeholder: '填昵称或 @ID，仅本地出图，不上传' });
    const updateHolder = () => { holder = sanitizeHolder(holderInput.value); updateCard(); };
    holderInput.addEventListener('input', updateHolder);
    holderInput.addEventListener('compositionend', updateHolder);
    const holderLabel = h('label', 'holder-field', '小票署名（可选）');
    holderLabel.appendChild(holderInput);
    const regionToggle = clean.networkQuality && clean.networkQuality.egress_country ? (() => {
      const regionInput = chk('local-show-region');
      regionInput.checked = true;
      regionInput.addEventListener('change', () => { regionOn = regionInput.checked; updateCard(); });
      return h('label', 'region-toggle', 0, [
        regionInput, h('span', 0, '小票印上出口地区称呼（不含 IP）'),
      ]);
    })() : null;
    const localFlags = h('div', 'local-flags', 0, [quoteButton]);
    const safeBar = h('p', 'safe-bar', '发群安全已确认：0 IP · 0 硬件码 · 0 路径 · 0 进程名 · 0 聊天正文');
    body.appendChild(h('div', 'share-grid', 0, [shareCard, h('div', 'share-side', 0, [
      h('h3', 0, 'CLAUDE 风控体检小票'),
      safeBar,
      h('p', 'muted small', '此处只生成脱敏安全版小票，放心发微信群 / 飞书 / X。自留明细已收进下方折叠区，防止误发。'),
      modeGroup, localFlags, holderLabel, regionToggle, shareActions, shareStatus, shareText,
    ])]));
    costBody.append(
      costKicker, costTitle, manualTabs, ratioText, banCountWrap, roiWrap, planButtons,
      h('div', 'cost-extra', 0, [
        h('label', 0, 0, [appleInput, 'Apple 税 ×1.25']),
        h('label', 0, 0, ['额外配套 +$', extraInput, '/月']),
      ]),
      costOhNote,
      costMeta,
    );
    costPanel.append(costHint, costBody);
    body.appendChild(costPanel);
    updateCard();
    const techStatus = el(doc, 'span', { className: 'small copy-feedback', role: 'status' });
    const detailsToggle = exportButton('切到自留明细版（勿直接发群）', () => {
      detailed = !detailed;
      detailsToggle.textContent = detailed ? '切回发群安全版' : '切到自留明细版（勿直接发群）';
      updateCard();
    });
    const copyMdBtn = exportButton('复制明细 Markdown', async () => {
      await copyTextFallback(renderShareMarkdown(reportShareModel(clean, rules)), '已复制明细 Markdown');
      techStatus.textContent = shareStatus.textContent;
    });
    const downloadDetailBtn = exportButton('下载明细 PNG', () => actions.downloadPng(reportShareModel(clean, rules), 'cloudmirror-detail.png'));
    const technical = h('details', 'technical', 0, [
      h('summary', 0, '展开看：为什么这样判 & 设备指纹明细（含环境信息，请勿发群）'),
    ]);
    body.appendChild(technical);
    const isDiff = result.kind === 'diff';
    technical.appendChild(renderSixQuestions(doc, clean, isDiff));
    if (!isDiff) {
      const nonZero = bill ? Object.entries(bill.family).filter(([, value]) => value > 0) : [];
      const rhythmPanel = renderRhythm(doc, clean.behaviorRhythm);
      const exposurePanel = renderExposure(doc, clean.semanticExposure);
      technical.appendChild(h('section', 'tech-layer', 0, [
        h('h3', 'block-title', '为什么这样判：本次风控观察线索'),
        h('p', 'muted small', '这一层才是真正影响「环境显眼 / 环境清爽」的风控观察线索。'),
        h('section', 'panel', 0, [
          h('h4', 0, 'A. 本机进程与运行环境'),
          h('p', 0, PROCESS_SUMMARY[clean.processState]),
          clean.hits.length ? h('ul', 'small', 0, clean.hits.map((hit) =>
            h('li', 0, hit.title + (hit.category ? '（' + hit.category + '）' : '') + ' ×' + hit.count))) : null,
        ]),
        h('h4', 'sub-title', 'B. 网络出口与地区一致性'),
        clean.networkQuality ? renderNetwork(doc, clean.networkQuality, anthro.network_qc)
          : h('p', 'muted small', '本次离线扫描，未测网络出口'),
        (rhythmPanel || exposurePanel || bill) ? h('h4', 'sub-title', 'C. 会话节奏 / 语义统计 / 用量账单拆解') : null,
        rhythmPanel,
        exposurePanel,
        bill ? h('section', 'panel', 0, [
          h('h4', 0, `模型家族费用（USD） · ${anthro.model_pricing.pricing_as_of}〔证据 ${anthro.model_pricing.evidence_level}〕`),
          h('p', 'muted small', anthro.model_pricing.source_note),
          bill.responses === 0 || !nonZero.length
            ? h('p', 'muted small', '本机未发现近 30 天可计价的 Claude Code 用量记录')
            : h('ul', 'small', 0, nonZero.map(([key, value]) => h('li', 0, key + ': ' + usd(value)))),
        ]) : null,
      ]));
    }
    technical.appendChild(h('section', 'tech-layer', 0, [
      h('h3', 'block-title', isDiff ? '清理 / 换机前后对比（设备指纹变化）' : '每台电脑天生都有：设备身份指纹（不是风险信号！）'),
      !isDiff ? h('aside', 'info-box small', 0, [
        h('strong', 0, '单机单号正常使用时，下面这些标识「存在」完全正常，不代表风控告警。'),
        ' 它只在两个场景有用：① 排查多账号关联（两个账号是否共用同机/同局域网路由器）；② 封号后清理缓存或换新机器时，用 --snapshot / --diff 对照哪些清得掉（应用软标）、哪些清不掉（系统/硬件/局域网硬标）。',
      ]) : null,
      renderAnchors(doc, clean, rules),
      isDiff ? h('details', 'legend', 0, [
        h('summary', 0, '五态徽章含义（点开）'),
        h('ul', 0, 0, DIFF_STATUSES.map((status) => h('li', 0, 0, [badge(doc, 'badge-state state-' + status.toLowerCase(), DIFF_STATUS_LABEL[status]), ' ' + DIFF_STATUS_HINT[status]]))),
      ]) : null,
    ]));
    technical.appendChild(h('aside', 'boundary', 0, [
      h('h3', 'boundary-title', '端外盲区：本机脚本量不到的部分'),
      h('p', 'muted', '以下各项由服务端或其它设备持有，客户端全绿也不能推出免封。'),
      h('ul', 0, 0, clean.blindspotIds.map((id) => h('li', 0, labels.get(id).label))),
    ]));
    technical.appendChild(h('details', 'rules-ref', 0, [
      h('summary', 0, '查看规则库对照与证据等级（A/B/C/D）'),
      h('ul', 'hit-list', 0, anthro.rules.map((rule) => {
        var hit = hits.get(rule.id);
        return h('li', 'hit' + (hit ? ' is-hit' : ''), 0, [
          h('span', 'hit-name', rule.id + ' ' + rule.title),
          hit ? badge(doc, 'badge-state state-changed', (hit.category ? hit.category + ' · ' : '') + '×' + hit.count)
            : badge(doc, 'badge-state', rule.id === 'R1' && clean.kind === 'scan' ? PROCESS_SUMMARY[clean.processState].split('：')[0]
              : ['R2', 'R3', 'R4'].indexOf(rule.id) !== -1 ? '见上方锚点/网络明细'
              : rule.id === 'R6' && clean.networkQuality ? '见上方锚点/网络明细' : '当前脱敏版不展开此项'),
          evidenceBadge(doc, hit && hit.evidenceLevel ? hit.evidenceLevel : rule.evidence_level),
          statusBadge(doc, probeStatusOf(rule.probe_status)),
        ]);
      })),
    ]));
    technical.appendChild(h('div', 'tech-details-actions', 0, [detailsToggle, copyMdBtn, downloadDetailBtn, techStatus]));
    technical.appendChild(h('div', 'badges', 0, [
      clean.date ? badge(doc, 'badge-date', '采集 ' + clean.date) : null,
      clean.toolVersion ? badge(doc, 'badge-version', '工具 ' + clean.toolVersion) : null,
      badge(doc, 'badge-version', '规则库 ' + (clean.rulesVersion || '未知')),
    ]));
    notices.textContent = '';
  }

  function dropZone(doc, actions) {
    var input = el(doc, 'input', { type: 'file', accept: '.json,application/json', className: 'file-input', id: 'report-file' });
    input.addEventListener('change', () => {
      if (input.files && input.files[0]) actions.loadFile(input.files[0]);
      input.value = '';
    });
    const h = mk(doc);
    var zone = el(doc, 'label', { className: 'dropzone', htmlFor: 'report-file' }, [
      input,
      h('strong', 0, '把 --scan / --diff 的 JSON 拖到这里，或点击选择文件'),
      h('span', 'muted', '只在浏览器内存里解析，不会上传；超过 2 MB 或格式不支持的文件会被直接拒绝。'),
    ]);
    zone.addEventListener('dragover', (event) => { event.preventDefault(); zone.classList.add('is-dragover'); });
    zone.addEventListener('dragleave', () => { zone.classList.remove('is-dragover'); });
    zone.addEventListener('drop', (event) => {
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
    if (!Object.keys(memeSrcs).length) QUADRANT_ORDER.forEach((k) => { memeSrcs[k] = './memes/' + k + '.webp'; });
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
      dropZone: () => dropZone(doc, reportActions),
      loadDemo: (kind) => showReport(validateOne(rules.report_examples[kind])),
      loadFile: (file) => {
        if (file.size > MAX_REPORT_BYTES) return showError(tooLargeError(file.size).error);
        file.text().then((text) => showReport(validateReportInput(text)),
          () => showError(invalid('read_failed', '无法读取此文件。').error));
      },
      renderPng: async (model) => drawShareCard(model, await readyMeme(model)),
      downloadPng: async (model, filename) => {
        var link = el(doc, 'a', { href: await reportActions.renderPng(model), download: filename });
        doc.body.appendChild(link);
        link.click();
        link.remove();
      },
      copyPng: async (model) => {
        if (!global.navigator.clipboard?.write || typeof global.ClipboardItem !== 'function') return false;
        const url = await reportActions.renderPng(model);
        try {
          await global.navigator.clipboard.write([new global.ClipboardItem({ 'image/png': dataUrlToBlob(url) })]);
          return true;
        } catch (error) {
          return false;
        }
      },
      previewPng: async (model) => {
        opener = doc.activeElement;
        image.src = await reportActions.renderPng(model);
        preview.classList.add('is-open');
        close.focus();
      },
    };
    function showError(error) {
      const h = mk(doc), notices = reportView.querySelector('[data-slot="report-notices"]');
      notices.textContent = '';
      notices.appendChild(el(doc, 'div', { className: 'notice notice-error', role: 'alert' }, [
        h('strong', 0, '无法载入这份文件'),
        h('p', 0, error.message),
        h('p', 'small', '遇到报错或有建议？直接对 Agent 说『帮我脱敏提 Issue / 提功能建议』。'),
        h('code', 'muted small', error.code + ' · ' + error.reason),
      ]));
    }
    close.addEventListener('click', closePreview);
    preview.addEventListener('click', (event) => { if (event.target === preview) closePreview(); });
    doc.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && preview.classList.contains('is-open')) closePreview();
    });
    doc.getElementById('report-reset').addEventListener('click', () => {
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
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => { initDocument(document); });
    else initDocument(document);
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      evaluateSimulator,
      validateReportInput,
      sanitizeReportForShare,
      sanitizeHolder,
      regionGreeting,
      buildShareCardModel,
      buildRiskGrid,
      renderShareMarkdown,
      receiptCaption,
      selectMemeKey,
      computeMonthlyCost,
      computePowerTier,
      MAX_REPORT_BYTES,
    };
  }
})(typeof window !== 'undefined' ? window : globalThis);
