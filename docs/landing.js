/* Public landing only. */
(function () {
  'use strict';

  const host = 'cloudmirror.dev';
  const repo = 'https://github.com/zlxlabs/cloud-mirror';
  const receipt = (typeof window !== 'undefined' && window.CLOUDMIRROR_RECEIPT) || (typeof require === 'function' ? require('./receipt.js') : null);
  const {
    QUADRANT_ORDER, MINIMAL_FALLBACK_QUOTE, cleanExtraUsd, computeMonthlyCost, overheadNote,
    getReceiptQuotes, filterNeutralQuotes, formatQuote, pickQuote: pickLine,
    computePowerTier, formatMoney: money, sanitizeHolder, dataUrlToBlob, copyText,
  } = receipt;
  const ENV_TOGGLES = ['local_tools', 'local_overrides', 'virtual_host', 'device_context', 'separate_gateway'];
  const DISCLAIMER = '自测梗图，未查账号或设备；分组仅作娱乐，非官方阈值。';

  const ENV_LABELS = {
    local_tools: '开着翻墙或代理软件（Clash / Surge / Shadowrocket / One-API 等）',
    local_overrides: '照教程改过系统 hosts 或装过抓包证书（如屏蔽遥测、Charles / mitmproxy）',
    virtual_host: '在租来的云服务器、VPS 或本地虚拟机里用（阿里云 / Docker / WSL / VMware）',
    device_context: '电脑语言、时区和上网地区对不上（或国行 / 港行 Mac 硬件区域差异）',
    separate_gateway: '家里软路由、Tailscale 或自定义 DNS 设置',
  };
  const STATUS_PICKS = [
    { key: 'prospect', label: '👀 观望中（还没买）' },
    { key: 'active', label: '⚡ 正常在用' },
    { key: 'banned', label: '🚫 刚被封号（血本无归）' },
  ];
  const PLAN_MENU = [
    { key: 'Pro', label: 'Pro', base: 20, personal: true, button: 'Pro $20/月' },
    { key: 'Max', label: 'Max', base: 100, personal: true, button: 'Max $100/月' },
    { key: 'Ultra', label: 'Ultra', base: 200, personal: true, button: 'Ultra $200/月' },
    { key: 'TeamStd', label: 'Team 标准', base: 25, personal: false, button: 'Team 标准 $25/月' },
    { key: 'TeamPrem', label: 'Team 尊享', base: 125, personal: false, button: 'Team 尊享 $125/月' },
    { key: 'prospect', label: '免费号 $0', base: 0, personal: false, button: '免费号 $0' },
  ];
  const REGION_PICKS = [['SG', '新加坡'], ['US', '美国'], ['JP', '日本'], ['GB', '英国']];
  const APPLE_NOTE = '另含 25% 苹果税，退款直接找 Apple（reportaproblem.apple.com）。';
  const TEAM_TIP = 'Team 明确排除在去年 12 月旧版桌面测试外，仍须遵守账号与地区政策。';
  const UNSURE_ID = 'unsure';
  const UNSURE_LABEL = '看不懂 / 懒得猜 → 直接丢给 Agent 替我查';
  const NONE_ENV_LABEL = '都没有（纯家用常规环境）';

  const profileLines = {
    friendly: ['基础体检：只看语言、时区、会话修改时间；勾加餐另算近 30 天用量。', '不碰对话正文、进程、端口、hosts 或硬件标识。', '取消「出口网络」即 --offline；云端 Agent 会读到这份脱敏汇总。'],
    intrusive: ['深度体检：加查进程、端口、hosts 与 4 层标识（只出存在/缺失与计数，不出硬件码与哈希）。', '不打开对话，不改系统，不输出原始标识。', '默认联网体检；自留明细勿发群，敏感场景可取消联网。'],
    shameless: ['深度+会话统计：① 默认本地脚本统计对话类别与占比，不出原句；', '② 汇报后经再次同意，可调 --semantic-sample 做 4 维研判（短句进 Agent 上下文，不入小票不上传）。', '回本账单随本档锁定开启。'],
  };

  const SAMPLES = {
    local_tools: { processes: ['clash', 'v2ray', 'shadowsocks', 'sing_box', 'tunnel', 'api_relay', 'mitmproxy', 'fiddler', 'charles', 'proxifier'], ports: ['clash', 'v2ray', 'socks', 'api_relay', 'devtools', 'webdriver'] },
    local_overrides: { hosts: true, certs: true },
    virtual_host: { virtual: true, processes: ['vm_host'] },
    device_context: { region: true },
    separate_gateway: { resolvers: true, processes: ['tunnel'] },
  };

  function agentPrompt(id, options) {
    const opts = options || {};
    const network = opts.network !== false, bill = !!opts.bill, planUsd = opts.planUsd;
    const flags = ['--agent', '--scan', `--profile ${id}`, network ? null : '--offline',
      bill ? `--token-bill --plan-usd ${planUsd}` : null, '--report-html auto'].filter(Boolean).join(' ');
    const scope = [];
    if (network) scope.push('匿名出口体检（远端可见 IP）');
    if (bill) scope.push(`只读本机用量数字（$${planUsd} 月费，不碰聊天正文）`);
    if (id === 'shameless') scope.push('本地脱敏会话计数（语义研判须二次同意）');
    const auth = network
      ? `${scope.join('、')}；云端 Agent 可见脱敏汇总；其他需同意项先问我。`
      : `全程 0 联网，仅复用已有本地副本；缺失先问我${scope.length ? `；${scope.join('、')}` : ''}。`;
    return [
      `请用 CloudMirror（${repo}）帮我做只读本机风控体检，并直接交付我的实测小票。`,
      '仓库目录：若 ~/cloud-mirror（Windows 为 %USERPROFILE%\\cloud-mirror）不存在则浅克隆，已存在且联网时可 git pull --ff-only；严禁放进当前工作目录。',
      `执行命令：在该目录运行 python3 scripts/client_check.py ${flags}（Windows 无 python3 用 py -3）。`,
      `已授权范围：${auth}`,
      '请先阅读仓库内 SKILL.md，严格按其中「交付与交互规范」完成回复。',
    ].join('\n');
  }

  const ENTRIES = {
    cli: { label: '终端 Claude Code', line: '终端版 Claude Code 不在 12 月桌面测试范围内；公开样本里也没见到同类重探针与第三方反欺诈标题上报。' },
    desktop: { label: '电脑桌面版', line: '185 项检查就发生在旧版桌面应用里；该测试已于 2026-12-27 停采，并在对应新版移除。' },
    web: { label: '网页版', line: '网页在浏览器沙盒里，拿不到进程表、hosts 或硬件序列号；官方承认的标题误传发生在网页与桌面端，整改中。' },
    mobile: { label: '手机 App', line: '手机另有类似测试且已停采；历史版本在曾授予位置权限时可能误传位置，官方建议升级到最新版。' },
  };
  function entryList(entry) {
    const raw = Array.isArray(entry) ? entry : entry ? [entry] : [];
    return raw.filter((id, index) => ENTRIES[id] && raw.indexOf(id) === index);
  }
  const USAGES = [
    { key: 'lv0', label: 'Lv.0 吃灰慈善家 <0.3×', ratio: 0.1 },
    { key: 'lv1', label: 'Lv.1 续费股东 0.3–1×', ratio: 0.6 },
    { key: 'lv2', label: 'Lv.2 回本新手 1–3×', ratio: 2 },
    { key: 'lv3', label: 'Lv.3 羊毛老手 3–6×', ratio: 4 },
    { key: 'lv4', label: 'Lv.4 烧卡大户 6–12×', ratio: 8 },
    { key: 'lv5', label: 'Lv.5 显卡杀手 12–25×', ratio: 18 },
    { key: 'lv6', label: 'Lv.6 羊毛王者 25–50×', ratio: 35 },
    { key: 'lv7', label: 'Lv.7 机房终结者 50×+', ratio: 60 },
  ];
  const USAGE_ALIAS = { under: 'lv0', over: 'lv2', dust: 'lv0', breakeven: 'lv2', emperor: 'lv4', sect: 'lv5', god: 'lv7' };

  function usageRatio(usage) {
    const key = USAGE_ALIAS[usage] || usage;
    const hit = USAGES.find((item) => item.key === key);
    return hit ? hit.ratio : 0.2;
  }
  function planRecord(plans, planName) {
    const menu = PLAN_MENU.find((item) => item.key === planName);
    if (menu) return { ...menu, base: plans && plans[planName] != null ? plans[planName] : menu.base };
    if (plans && plans[planName] != null) return { key: planName, label: planName, base: plans[planName], personal: true, button: `${planName} $${plans[planName]}/月` };
    return null;
  }
  function ticketText(plan, cost, banned) {
    if (!plan) return '刚被封号（血本无归）';
    if (plan.key === 'prospect' && !cost.extraUsd) return plan.button;
    const head = cost.appleTax ? `${plan.label} 苹果税 $${money(cost.subscriptionUsd)}` : `${plan.label} $${money(plan.key === 'prospect' ? cost.extraUsd : cost.subscriptionUsd)}`;
    if (plan.key === 'prospect') return `${plan.button} + 配套 $${money(cost.extraUsd)} = 实付 $${money(cost.totalUsd)}/月`;
    if (cost.extraUsd > 0) return `${head} + 配套 $${money(cost.extraUsd)} = ${banned ? '血亏' : '实付'} $${money(cost.totalUsd)}${banned ? '' : '/月'}`;
    if (banned && cost.totalUsd > 0) return `${head} = 血亏 $${money(cost.totalUsd)}`;
    return `${head}/月`;
  }
  function envTextOf(row, known, hasUnsure) {
    if (row === 'unknown') return known.length ? `环境未知（已知 ${known.length} 类 + 未确认项）` : '环境未知（有未确认项）';
    return `环境${row === 'steady' ? '清爽' : '显眼'} · 命中 ${known.length} 类${hasUnsure ? ' · 含未确认' : ''}`;
  }

  function classifyEnvironment(selected) {
    const list = Array.isArray(selected) ? selected : [];
    const hasUnsure = list.includes(UNSURE_ID);
    const knownCount = list.filter((id) => id !== UNSURE_ID).length;
    if (knownCount >= 2) return 'check';
    if (hasUnsure) return 'unknown';
    return 'steady';
  }

  function environmentReadout(anthro, selected, entry) {
    const list = Array.isArray(selected) ? selected : [];
    const hasUnsure = list.includes(UNSURE_ID);
    const known = list.filter((id) => id !== UNSURE_ID);
    const probes = anthro.probes;
    const sample = probes.process_patterns.reversed_sample;
    const ports = probes.ports.reversed_sample;
    const rules = new Map(anthro.rules.map((rule) => [rule.id, rule]));
    const toggles = new Map(anthro.simulator.toggles.map((toggle) => [toggle.id, toggle]));
    const joinList = (values) => values.slice(0, 6).join('、') + (values.length > 6 ? ' 等' : '');
    const lines = [];
    for (const id of known) {
      const toggle = toggles.get(id);
      const rule = rules.get(toggle.rule_ids[0]);
      const spec = SAMPLES[id];
      let samples = [];
      if (spec.processes) samples.push(...spec.processes.map((key) => sample[key][0]));
      if (spec.ports) samples.push(...spec.ports.map((key) => `${key} 端口 ${ports[key].join('/')}`));
      if (spec.hosts) samples.push(...Object.values(probes.hosts).map((group) => group[0]));
      if (spec.certs) samples.push('自定义根证书计数');
      if (spec.virtual) samples.push(...probes.virtualization.hypervisor_vendors, ...probes.virtualization.container_categories.slice(0, 4));
      if (spec.region) samples.push(probes.macos_region_info.property, ...probes.battery.fields.slice(0, 3));
      if (spec.resolvers) samples.push(...Object.keys(probes.dns_resolvers.known_addresses).map((name) => `${name} DNS`));
      if (spec.processes && spec.ports) samples = [...samples.slice(0, 3), ...samples.slice(spec.processes.length)];
      lines.push(`${rule.title}〔证据 ${rule.evidence_level}〕：${rule.plain_explanation} 样本示例：${joinList(samples)}。`);
    }
    if (hasUnsure) {
      lines.push('你勾选了「看不懂 / 不确定」，这里不会把你的电脑判成「环境清爽」；建议直接去 03 跑只读脚本让事实说话。');
    }
    if (known.some((id) => id === 'local_tools' || id === 'virtual_host')) {
      lines.push('提示：开发者本机跑代理、Docker 或虚拟机很常见，命中旧样本名字不等于高危或违规。');
    }
    for (const id of entryList(entry)) lines.push(ENTRIES[id].line);
    lines.push('以上只说明逆向样本里有什么，不代表今天仍在采集，也不等于违规。');
    const title = known.length
      ? `点亮了 ${known.length} 类${hasUnsure ? '（另有未确认项）' : ''}：旧版桌面样本看过这些`
      : hasUnsure ? '环境未知（有未确认项）' : '没有勾选任何环境项';
    return { title, lines };
  }

  function buildAdvice(planName, usage, known, hasUnsure, entry, options) {
    const opt = options || {};
    const tips = [];
    const team = planName === 'TeamStd' || planName === 'TeamPrem';
    if (planName === 'prospect') {
      tips.push('先在官方支持地区按月付试水，别急着买年付或来路不明的共享号。');
      tips.push(known.includes('local_tools') || known.includes('virtual_host')
        ? '开发机装了代理或 Docker 不必硬拆，先去 03 了解本机线索与违规的区别。'
        : '准备开通前记住：代码和重要对话勤备份，官方违规封禁通常不退。');
      if (hasUnsure) tips.push('看不懂术语很正常，点上面「一键复制」跑轻量基础体检，再决定要不要订阅。');
      else tips.push('若打算主力用终端 Claude Code，它不在去年桌面那轮重探针范围内。');
      return tips.slice(0, 3);
    }
    if (planName === 'banned') {
      if (opt.free) {
        tips.push('免费号没花钱不用走退款；先去 03 查清本机与出口线索，再决定是否重新注册。');
      } else if (opt.appleTax) {
        tips.push('Apple Store 内购别白找 Anthropic 客服，直接去 reportaproblem.apple.com 申请退款（选无法使用，越早提机会越大）并取消自动续费。');
      } else {
        tips.push('查看封号邮件里的官方申诉通道与官方条款：违规封禁通常不退月费；非违规终止且官网直购可按剩余时间比例申请退款，警惕付费代申诉。');
      }
      if (team) tips.push(TEAM_TIP);
      else tips.push('别只清浏览器缓存就用同一台电脑、同一个出口 IP 重开新号。');
      tips.push('去 03 让 Agent 跑环境体检，并在换机或清理前后各拍一次快照做对比。');
      return tips.slice(0, 3);
    }
    if (hasUnsure && known.length < 2) {
      tips.push('看不懂选项完全正常，本页已标为「环境未知」，不会误判你环境清爽。');
      tips.push('点上面「一键复制」跑轻量基础体检，脚本会按「看到了 / 没看到 / 没查成」给你白话清单。');
    } else if (known.length >= 2) {
      tips.push('命中多项多半是开发常用工具（代理、Docker、抓包、公司网关），不等于违规或必封。');
    }
    if (entryList(entry).includes('cli') && (known.includes('local_tools') || known.includes('virtual_host'))) {
      tips.push('终端 Claude Code 配代理或容器很常见，不等于高危；重点是网络出口尽量稳定别频繁乱跳。');
    }
    if (usageRatio(usage) < 1) {
      tips.push('感觉没吃回月费时，先去 03 勾选 --token-bill 算近 30 天真实美元用量，再决定下月续不续。');
    } else {
      tips.push('高频重度用户记得定期备份本地代码与配置；别听信玄学教程乱删文件或折腾遥测开关。');
    }
    if (team) tips.unshift(TEAM_TIP);
    if (tips.length < 2) tips.push('去 03 跑出你的本机实测小票，结果只留在自己电脑里。');
    return tips.slice(0, 3);
  }

  function clampBan(v) {
    const n = Number(v);
    return isFinite(n) && n >= 1 ? Math.min(99, Math.floor(n)) : 1;
  }

  function receiptModel(plans, quadrants, planName, usage, selected, entry, holder = '', options = {}) {
    const opt = options || {};
    const model = receiptModelBase(plans, quadrants, planName, usage, selected, entry, opt);
    model.holder = sanitizeHolder(holder);
    const region = opt.region;
    const regionName = region && region !== 'off' && region !== 'CN' ? (REGION_PICKS.find((row) => row[0] === region) || [])[1] : '';
    const busted = !model.envPending && model.envRow === 'check';
    const greet = !region || region === 'off' ? ''
      : region === 'CN' ? '你好，我的中国朋友'
      : regionName ? (busted ? `模拟${regionName}穿帮 · 你好，我的中国朋友` : `你好，我的${regionName}朋友`)
      : '';
    model.regionGreeting = greet;
    model.regionHot = region === 'CN' || (!!regionName && busted);
    model.displayHolder = greet && model.holder ? `${greet} · 持票人：${model.holder}` : greet || (model.holder ? `持票人：${model.holder}` : '');
    model.shares[0] = receipt.buildCaption({
      source: 'public',
      kind: model.banned ? 'banned' : model.freeAccount ? 'prospect' : 'bill',
      quote: model.quote,
      title: model.title,
      envStatus: model.envChip,
      plan: model.usd || 0,
      baseUsd: model.baseUsd,
      overheadUsd: model.overheadUsd,
      ratio: model.heroValue,
      tierName: model.tierName,
      rank: model.tierName,
      free: model.freeAccount && !model.legacyBanned,
      region: model.regionGreeting,
      holder: model.holder,
      host,
    });
    return model;
  }

  function receiptModelBase(plans, quadrants, planName, usage, selected, entry, options) {
    const opt = options && typeof options === 'object' ? options : {};
    const quotes = getReceiptQuotes(opt.receiptQuotes);
    const list = Array.isArray(selected) ? selected : [];
    const hasUnsure = list.includes(UNSURE_ID);
    const known = list.filter((id) => id !== UNSURE_ID);
    const envPending = opt.envAnswered === false && known.length === 0 && !hasUnsure;
    const row = envPending ? 'unknown' : classifyEnvironment(list);
    const legacyBanned = planName === 'banned' && !opt.planKey;
    const banned = !!(opt.banned || planName === 'banned');
    const bannedCount = banned && !legacyBanned ? clampBan(opt.bannedCount) : 1;
    const resolvedName = legacyBanned ? 'prospect' : planName;
    const plan = legacyBanned ? null : planRecord(plans, resolvedName);
    const cost = computeMonthlyCost(plan ? plan.key : 'prospect', plan ? plan.base : 0, opt.appleTax, legacyBanned ? 0 : opt.extraUsd);
    const felt = usageRatio(usage);
    const column = felt >= 1 ? 'over' : 'under';
    const freeAccount = !plan || plan.key === 'prospect';
    const hasOh = !freeAccount && cost.overheadUsd > 0;
    const totalLoss = banned && !freeAccount ? cost.totalUsd * bannedCount : cost.totalUsd;
    const totalBase = banned && !freeAccount ? cost.baseUsd * bannedCount : cost.baseUsd;
    const totalOh = banned && !freeAccount ? cost.overheadUsd * bannedCount : cost.overheadUsd;
    const costMeta = hasOh ? { baseUsd: totalBase, overheadUsd: totalOh } : null;
    const adviceName = banned ? 'banned' : (plan ? plan.key : 'prospect');
    let advice = buildAdvice(adviceName, column === 'over' ? 'over' : 'under', known, hasUnsure, entry, { appleTax: cost.appleTax, free: freeAccount && !legacyBanned });
    if (plan && (plan.key === 'TeamStd' || plan.key === 'TeamPrem')) advice = [TEAM_TIP, ...advice].slice(0, 3);
    const loud = !envPending && row === 'check';
    let key, memeKey, stampedKey = null, candidateKeys = null, axisLine = null, title, quote, note, tierName;
    if (banned && legacyBanned) {
      const pool = quotes?.banned_paid || [MINIMAL_FALLBACK_QUOTE];
      key = 'banned'; memeKey = 'check_under'; stampedKey = 'check_under';
      title = envPending ? '自报封号 · 环境待确认' : quadrants.check_under;
      tierName = 'Dario 天使投资人';
      quote = formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd || 0).replace(/\$0/g, '月费');
      note = '大部分封禁按官方条款不退月费；非违规终止且官网直购可按剩余时间比例申请退款。';
    } else if (banned) {
      const pool = freeAccount ? (quotes?.banned_free || [MINIMAL_FALLBACK_QUOTE]) : (hasOh && quotes?.banned_overhead ? quotes.banned_overhead : (quotes?.banned_paid || [MINIMAL_FALLBACK_QUOTE]));
      key = 'banned'; memeKey = 'check_under'; stampedKey = 'check_under';
      title = envPending ? '自报封号 · 环境待确认' : loud ? quadrants.check_under : '自报封号';
      tierName = freeAccount ? '零元体验风控' : bannedCount >= 4 ? 'Dario 领投股东' : bannedCount >= 2 ? 'Dario 连续天使投资人' : 'Dario 天使投资人';
      quote = freeAccount ? pickLine(pool, opt.quoteIndex) : formatQuote(pickLine(pool, opt.quoteIndex), totalLoss, costMeta);
      note = freeAccount
        ? '一分钱没掏号先没了，无需退款——先去 03 查清本机与出口线索再开新号。'
        : (hasOh ? overheadNote(totalBase, totalOh) + ' ' : '') + (cost.appleTax
          ? 'Apple 内购封禁请直接去 reportaproblem.apple.com 申请退款并取消自动续费。'
          : '大部分封禁按官方条款不退月费；非违规终止且官网直购可按剩余时间比例申请退款。');
    } else if (freeAccount) {
      const pool = quotes?.prospect || [MINIMAL_FALLBACK_QUOTE];
      key = 'prospect'; memeKey = 'steady_under'; stampedKey = null; tierName = '观望党 · 钱包健在'; title = tierName;
      quote = pickLine(pool, opt.quoteIndex);
      note = '观望期不需要纠结回本，先把环境边界和付费方式看明白。';
    } else if (envPending || row === 'unknown') {
      const tier = computePowerTier(felt, quotes);
      const pool = filterNeutralQuotes(hasOh && felt < 1 && quotes?.overhead_under ? quotes.overhead_under : tier.calm);
      key = 'unknown_' + column; memeKey = column === 'over' ? 'steady_over' : 'steady_under'; stampedKey = null;
      candidateKeys = column === 'over' ? ['steady_over', 'check_over'] : ['steady_under', 'check_under'];
      axisLine = column === 'over' ? '已定右列 · 选完第 ② 题定上下' : '已定左列 · 选完第 ② 题定上下';
      tierName = tier.name;
      title = envPending ? '环境待确认 · 选完第 ② 题出结果' : '环境未知 · 建议本机实测';
      quote = formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd, costMeta);
      note = (envPending
        ? '请点选第 ② 题环境线索（或点「都没有」）；未确认前不会判你环境清爽。'
        : '你勾选了「看不懂 / 不确定」，在未确认前不会把你判成「环境清爽」。') + (hasOh ? overheadNote(cost.baseUsd, cost.overheadUsd) : `每月实付 $${money(cost.totalUsd)}。`);
    } else {
      const tier = computePowerTier(felt, quotes);
      const pool = hasOh && felt < 1 && quotes?.overhead_under ? quotes.overhead_under : (loud ? tier.loud : tier.calm);
      key = row + '_' + column; memeKey = key; stampedKey = key; tierName = tier.name; title = quadrants[key];
      quote = formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd, costMeta);
      note = hasOh ? overheadNote(cost.baseUsd, cost.overheadUsd) : `每月实付 $${money(cost.totalUsd)}。`;
    }
    if (cost.appleTax && !banned) note += hasOh ? ' 退款找 Apple（reportaproblem.apple.com）。' : APPLE_NOTE;
    const ticket = legacyBanned ? '刚被封号（血本无归）'
      : banned && bannedCount > 1
        ? (freeAccount ? `已封 ${bannedCount} 个免费号 $0` : `${ticketText(plan, cost, false)} × ${bannedCount} = 血亏 $${money(totalLoss)}`)
        : ticketText(plan, cost, banned);
    const environment = freeAccount && !banned && !opt.touched && known.length === 0 && !hasUnsure
      ? '示例预览 · 尚未点选环境线索'
      : envPending ? '环境待确认（尚未点选第 ② 题）'
      : row === 'steady' && known.length === 0 ? '环境清爽 · 未勾中 5 类线索'
      : envTextOf(row, known, hasUnsure);
    const usd = !plan || plan.key === 'prospect' ? (cost.extraUsd ? cost.totalUsd : null) : totalLoss;
    const paid = `战力段位：${tierName}`;
    const envChip = banned ? (envPending ? '自报封号 · 环境待确认' : loud ? '自报封号 · 环境显眼' : row === 'unknown' ? '自报封号 · 环境未知' : '自报封号 · 未勾冲突项')
      : freeAccount && !opt.touched && known.length === 0 && !hasUnsure ? '示例预览'
      : envPending ? '环境待确认'
      : row === 'unknown' ? '环境未知' : `环境${row === 'steady' ? '清爽' : '显眼'}`;
    const heroMap = { lv0: '< 0.3×', lv1: '0.3–1×', lv2: '1–3×', lv3: '3–6×', lv4: '6–12×', lv5: '12–25×', lv6: '25–50×', lv7: '≥ 50×' };
    const uKey = USAGE_ALIAS[usage] || usage;
    const heroRatio = heroMap[uKey] || '1–3×';
    const shares = [
      '',
      `${ticket}｜${title}${banned || freeAccount ? '' : '｜' + heroRatio}\n「${quote}」\n${host}`,
      `${ticket} · ${title}\n${quote}\nSelf-check: ${host} #ClaudeCode`,
    ];
    const costChip = freeAccount
      ? (banned ? (bannedCount > 1 ? `已封 ${bannedCount} 个 · 免费号 $0` : '免费号 $0') : '$0 观望')
      : banned && !legacyBanned
        ? (hasOh
          ? (bannedCount > 1 ? `封 ${bannedCount} 号 · 实掏 $${money(totalLoss)}` : `总投入 $${money(totalLoss)}`)
          : (bannedCount > 1 ? `已封 ${bannedCount} 号 · 单号 $${money(cost.totalUsd)}` : `月付 $${money(cost.totalUsd)}`))
        : hasOh ? `总投入 $${money(cost.totalUsd)}` : cost.totalUsd > 0 ? `月付 $${money(cost.totalUsd)}` : '免费号 $0';
    const extraChip = hasOh ? `官价 $${money(totalBase)} · 损耗 $${money(totalOh)}` : (!freeAccount && cost.appleTax ? '含苹果税' : '');
    const heroValue = banned
      ? (freeAccount ? (bannedCount > 1 ? `已封 ${bannedCount} 个 · $0` : '$0 秒封') : (totalLoss > 0 ? `血亏 $${money(totalLoss)}` : '已封号'))
      : freeAccount ? (!envPending && (row === 'steady' || row === 'check') ? (row === 'steady' ? '环境清爽' : '环境显眼') : '$0 观望') : heroRatio;
    const has = (id) => known.includes(id), envDone = opt.envAnswered !== false, idle = hasUnsure || !envDone;
    const cell = (label, status, state) => ({ label, status, state });
    const riskGrid = [
      cell('① 本机进程', ...(has('local_tools') ? ['已勾代理工具', 'alert'] : idle ? [hasUnsure ? '待实测' : '待自查', 'neutral'] : ['未勾选', 'ok'])),
      cell('② 域名与出口', ...(has('local_overrides') ? ['改过 hosts/证书', 'alert'] : idle ? ['待实测', 'neutral'] : ['未勾选', 'ok'])),
      cell('③ 设备指纹', '实测后留档 · 非告警', 'neutral'),
      cell('④ 出口网络', ...(has('virtual_host') ? ['云机/虚拟机', 'alert'] : has('separate_gateway') ? ['软路由/DNS', 'neutral'] : idle ? ['待实测', 'neutral'] : ['未勾选', 'ok'])),
      cell('⑤ 系统与地区', ...(has('device_context') ? ['地区/时区偏离', 'alert'] : idle ? [hasUnsure ? '待实测' : '待自查', 'neutral'] : ['未勾选', 'ok'])),
      cell('⑥ 使用节律', '实测后统计', 'neutral'),
    ];
    return { key, memeKey, stampedKey, candidateKeys, axisLine, riskGrid, showQuadrants: key !== 'prospect', title, quote, note, ticket, usd, tierName, envChip, envRow: row, envPending, environment, paid, advice, shares,
      isExample: !!(opt.isExample), appleTax: !freeAccount && cost.appleTax, baseUsd: hasOh ? totalBase : 0, overheadUsd: hasOh ? totalOh : 0, costChip, extraChip, heroValue, banned, freeAccount, legacyBanned,
      bannedCount, banPlanLabel: plan ? plan.label : '' };
  }

  function renderReceipt(model, quadrants, qr, meme) {
    const tone = model.banned || model.key.startsWith('check_') ? 'check' : model.key.startsWith('steady_') ? 'steady' : 'unknown';
    return receipt.drawReceipt({
      title: model.isExample ? 'CLAUDE 风控体检小票 · 示例' : 'CLAUDE 风控体检小票',
      pillText: model.regionGreeting || '',
      pillHot: !!model.regionHot,
      stampTop: model.holder ? '持票人 · HOLDER' : 'SELF CHECK',
      stampBottom: model.holder || '公网自测小票',
      stampBottomLarge: !!model.holder,
      stampHot: !!model.holder,
      stampBg: model.holder ? 'rgba(165,46,28,.06)' : 'rgba(92,82,68,.05)',
      tone,
      envChip: model.envChip,
      costChip: model.costChip,
      extraChip: model.extraChip || (model.appleTax ? '含苹果税' : ''),
      heroEyebrow: model.banned ? (model.freeAccount ? '零成本撞风控' : '封号战损（通常不退月费）')
        : model.freeAccount ? '还没买 · 先看避坑' : '月费回本倍率 · 自估',
      heroValue: model.heroValue,
      rankLabel: model.banned && model.freeAccount ? '零元体验风控' : model.tierName,
      subLine: model.banned
        ? (model.freeAccount ? '先查清环境再重开'
          : model.overheadUsd > 0 ? `官价 $${money(model.baseUsd)} + 苹果税/配套损耗 $${money(model.overheadUsd)}（血本无归）`
          : model.bannedCount > 1 ? `${model.bannedCount} 个 ${model.banPlanLabel || '账号'} · 累计血亏 $${money(model.usd)}`
          : `${model.costChip} · 血本无归`)
        : model.freeAccount ? '钱还在兜里 · 先看清楚' : model.overheadUsd > 0 ? `官价 $${money(model.baseUsd)} + 损耗 $${money(model.overheadUsd)} · 自估 ${model.heroValue}` : `${model.costChip} · ${model.title}`,
      cardFoot: model.environment,
      quote: model.quote,
      quadrants,
      stampedKey: model.stampedKey,
      candidateKeys: model.candidateKeys,
      axisLine: model.axisLine,
      showQuadrants: model.showQuadrants,
      riskGrid: model.riskGrid,
      gridHeading: '10 秒快测 6 类风控因素预览（实测见真值）',
      memeNote: '',
      siteLabel: host,
      disclaimer: '自测娱乐，非官方安全或封禁判定',
      qr,
    }, meme);
  }

  const copy = (text, area, status, hideOnSuccess) => copyText(document, navigator, text, area, status, '', hideOnSuccess);
  const track = (name, props) => { try { globalThis.a7s?.(name, props); } catch (e) { console.warn('a7s_fail', name); } };

  const PLAIN_RULES = {
    R1: {
      title: '后台代理、远控与监听端口',
      checks: '具体查 Clash / v2ray / sing-box、ToDesk / 向日葵 / AnyDesk、AdsPower 等指纹浏览器、One-API 中转，以及 7890 / 10808 / 3000 等常见本地端口。',
      normal: '公司内网代理、本机开发服务器、Docker 映射端口，写代码时很常见。',
    },
    R2: {
      title: '改 hosts、抓包证书与调试工具',
      checks: '具体查 hosts 文件里有没有重写 Anthropic/Claude 域名，系统有没有装 Charles / mitmproxy / Fiddler 自定义根证书，以及 Frida / 调试器迹象。',
      normal: '企业根证书、给测试站改 hosts、临时抓包调试，都有正当用途。',
    },
    R3: {
      title: '换机或清缓存还会留下的硬件印记',
      checks: '具体查系统机器码（Machine UUID / IOPlatformUUID）、硬盘分区 UUID、本机网卡 MAC、以及同局域网路由器网关 MAC（只清应用缓存清不掉这些）。',
      normal: '家里共用一台电脑、办公室多台机器走同一个路由器，这些硬标本来就会一样。',
    },
    R4: {
      title: '虚拟机、容器与云主机特征',
      checks: '具体查 Docker 容器、VMware / Parallels / VirtualBox 虚拟机、WSL，以及云主机虚拟化标识。',
      normal: '租云主机开发、本地跑容器、公司批量虚拟机，都是正常环境。',
    },
    R5: {
      title: '系统语言、时区与电池状态',
      checks: '具体查系统语言和时区与网络出口是否一致（例如中文 + 东八区却走美国出口），以及笔记本电池充放电信息。',
      normal: '出差、留学或二手电脑，语言和时区本来就可能跟出口不一致；台式机没有电池也正常。',
    },
    R6: {
      title: '网络出口地区、DNS 与代理分流',
      checks: '具体查 Claude 四个核心域名出口地区是否一致、是否落在不支持地区（如 CN/HK）、IPv4/IPv6 与直连/代理是否跨区分裂，以及公开机房特征。',
      normal: '公共 DNS、公司网关或软路由下，出口、直连和代理本来就可能不一样；命中不等于封号。',
    },
  };

  const CATEGORY_LABELS = {
    account_switcher: '账号切换器', adb: 'ADB 调试桥', adspower: 'AdsPower', android_player: '安卓模拟器', anydesk: 'AnyDesk',
    api_relay: 'API 中转', bitbrowser: '比特浏览器', burp: 'Burp Suite', camoufox: 'Camoufox', charles: 'Charles',
    chrome_remote: 'Chrome 远程调试', devtools: '浏览器远程调试', clash: 'Clash 系', debugger: '逆向与调试器', dolphin_anty: 'Dolphin Anty', fiddler: 'Fiddler',
    frida: 'Frida 注入', gologin: 'GoLogin', headless_browser: '无头浏览器', hubstudio: 'Hubstudio', incogniton: 'Incogniton',
    ix_browser: 'IXBrowser', kameleo: 'Kameleo', mesh_agent: 'MeshAgent', mitmproxy: 'mitmproxy', morelogin: 'MoreLogin',
    multilogin: 'Multilogin', nomachine: 'NoMachine', parsec: 'Parsec', proxifier: 'Proxifier', proxyman: 'Proxyman',
    reqable: 'Reqable', roxy_browser: 'Roxy Browser', rpa: 'RPA 自动化', rustdesk: 'RustDesk', sandboxie: 'Sandboxie',
    scrcpy: 'scrcpy', screenconnect: 'ScreenConnect', shadowsocks: 'Shadowsocks 系', sing_box: 'sing-box 系',
    splashtop: 'Splashtop', sunlogin: '向日葵', surge: 'Surge', teamviewer: 'TeamViewer', todesk: 'ToDesk', tunnel: '内网穿透',
    ultraviewer: 'UltraViewer', undetectable: 'Undetectable', v2ray: 'V2Ray / Xray', vm_host: '虚拟机进程', vmlogin: 'VMLogin',
    vnc: 'VNC 远控', webdriver: '浏览器自动化驱动', xrdp: 'xrdp', xvfb: 'Xvfb 虚拟显示',
    api_relay_and_switcher: '中转与切换器（claude-relay、LiteLLM 等）', proxy_and_vpn: '代理与 VPN（Hysteria、Trojan 等）',
    remote_desktop: '远控（Oray）', anti_detect_browser: 'Dolphin Anty', reverse_and_mitm: '抓包（Wireshark）',
    other: '未归类', v2raya: 'v2rayA', squid: 'Squid 代理', rdp: '远程桌面', ssh: 'SSH', socks: 'SOCKS 代理',

  };
  const DICTIONARY = [
    { id: 'proxy', label: '代理与翻墙', sample: ['clash', 'shadowsocks', 'sing_box', 'v2ray', 'proxifier', 'tunnel'], local: ['proxy_and_vpn'],
      ports: ['clash', 'socks', 'v2ray', 'squid'], localPorts: ['v2raya', 'dev_or_http_proxy'] },
    { id: 'remote', label: '远程控制与桌面共享', sample: ['anydesk', 'mesh_agent', 'nomachine', 'parsec', 'rustdesk', 'screenconnect', 'splashtop', 'sunlogin', 'teamviewer', 'todesk', 'ultraviewer', 'vnc', 'xrdp'], local: ['remote_desktop'],
      ports: ['rdp', 'vnc', 'ssh'] },
    { id: 'antidetect', label: '指纹浏览器与多开', sample: ['adspower', 'bitbrowser', 'camoufox', 'dolphin_anty', 'gologin', 'hubstudio', 'incogniton', 'ix_browser', 'kameleo', 'morelogin', 'multilogin', 'roxy_browser', 'undetectable', 'vmlogin', 'headless_browser'], local: ['anti_detect_browser'],
      ports: ['adspower', 'bitbrowser'] },
    { id: 'debug', label: '抓包、注入与调试', sample: ['burp', 'charles', 'fiddler', 'mitmproxy', 'proxyman', 'reqable', 'frida', 'debugger', 'webdriver', 'chrome_remote', 'xvfb', 'sandboxie'], local: ['reverse_and_mitm'],
      ports: ['devtools', 'webdriver', 'other', 'notebook_or_debug_proxy'] },
    { id: 'relay', label: '接口中转与账号切换', sample: ['api_relay', 'account_switcher'], local: ['api_relay_and_switcher'],
      ports: ['api_relay', 'dev_or_relay'] },
    { id: 'mobile', label: '手机与模拟器', sample: ['adb', 'android_player', 'scrcpy'], ports: ['adb'] },
    { id: 'vm', label: '虚拟机与容器', sample: ['vm_host'] },
    { id: 'other', label: '其他 / 未归类' },
  ];

  function dictionaryEntries(anthro) {
    const patterns = anthro.probes.process_patterns;
    const ports = anthro.probes.ports;
    const label = (key) => CATEGORY_LABELS[key] || key;
    const entries = [];
    for (const origin of ['reversed_sample', 'local_extension']) {
      const isLocal = origin === 'local_extension';
      for (const key of Object.keys(patterns[origin])) {
        const group = DICTIONARY.find((g) => (isLocal ? g.local : g.sample)?.includes(key)) || DICTIONARY[DICTIONARY.length - 1];
        const portKey = ['proxy', 'relay', 'antidetect', 'remote', 'debug'].includes(group.id) && !isLocal && ports.reversed_sample[key] ? key : null;
        const localPort = isLocal && ports.local_extension[key] ? key : null;
        entries.push({ group: group.id, name: label(key), key, local: isLocal, patterns: patterns[origin][key],
          ports: [...(portKey ? ports.reversed_sample[portKey] : []), ...(localPort ? ports.local_extension[localPort] : [])] });
      }
    }
    const extra = Object.keys(ports.reversed_sample).filter((key) => !patterns.reversed_sample[key]);
    for (const key of extra) {
      const group = DICTIONARY.find((g) => g.ports?.includes(key));
      entries.push({ group: group ? group.id : 'other', name: label(key) + ' 端口', key, local: false, patterns: [], ports: ports.reversed_sample[key] });
    }
    return entries;
  }

  function initLab(doc, anthro, manifest) {
    const tabs = [...doc.querySelectorAll('.lab-tabs [role=tab]')];
    const panels = new Map([...doc.querySelectorAll('.lab-panel')].map((node) => [node.id, node]));
    const activate = (tab, focus) => {
      const prev = tabs.find((other) => other.getAttribute('aria-selected') === 'true');
      for (const other of tabs) {
        const on = other === tab;
        other.classList.toggle('is-active', on);
        other.setAttribute('aria-selected', String(on));
        other.tabIndex = on ? 0 : -1;
        panels.get(other.getAttribute('aria-controls')).hidden = !on;
      }
      if (tab !== prev) track('lab_tab_switched', { tab: tab.dataset.tab });
      if (focus) tab.focus();
    };
    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => activate(tab, false));
      tab.addEventListener('keydown', (event) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        activate(event.key === 'Home' ? tabs[0] : event.key === 'End' ? tabs[tabs.length - 1] : tabs[(index + (event.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length], true);
      });
    });
    doc.getElementById('rule-cards').replaceChildren(...anthro.rules.filter((rule) => rule.id !== 'SIFT').map((rule) => {
      const card = doc.createElement('article');
      card.className = 'rule-card';
      card.dataset.rule = rule.id;
      const plain = PLAIN_RULES[rule.id];
      const head = doc.createElement('h3');
      head.append(doc.createElement('span'), doc.createTextNode(plain.title));
      head.firstChild.className = 'rule-id';
      head.firstChild.textContent = rule.id;
      const checks = doc.createElement('p');
      checks.textContent = plain.checks;
      const normal = doc.createElement('p');
      normal.className = 'normal';
      normal.append(doc.createElement('b'), doc.createTextNode(plain.normal));
      normal.firstChild.textContent = '正常也会命中：';
      const meta = doc.createElement('p');
      meta.className = 'small muted';
      meta.textContent = `证据 ${rule.evidence_level}`;
      card.append(head, checks, normal, meta);
      return card;
    }));
    doc.getElementById('rule-version').textContent = `规则库 v${manifest.rules_version} · 核查基准 ${manifest.updated_at} · A/B 官方与源码实锤，C 限定实测，D 云端黑盒不可见。`;

    const entries = dictionaryEntries(anthro);
    const filters = doc.getElementById('dict-filters');
    const search = doc.getElementById('dict-search');
    const results = doc.getElementById('dict-results');
    let group = 'all';
    const renderDict = () => {
      const needle = search.value.trim().toLowerCase();
      const shown = entries.filter((entry) => (group === 'all' || entry.group === group) && (!needle ||
        [entry.key, entry.name, ...entry.patterns, ...entry.ports].some((value) => String(value).toLowerCase().includes(needle))));
      results.replaceChildren(...(shown.length ? shown.map((entry) => {
        const item = doc.createElement('article');
        item.className = 'dict-item';
        item.dataset.key = entry.key;
        const head = doc.createElement('h4');
        const tag = doc.createElement('span');
        tag.className = 'sample';
        tag.textContent = (DICTIONARY.find((group) => group.id === entry.group) || {}).label || '其他';
        head.append(doc.createTextNode(entry.name), tag);
        if (entry.local) {
          const local = doc.createElement('span');
          local.className = 'sample is-local';
          local.textContent = '本地补充';
          head.append(local);
        }
        item.append(head);
        if (entry.patterns.length) {
          const line = doc.createElement('p');
          line.append(doc.createTextNode('进程名：'), doc.createElement('code'));
          line.lastChild.textContent = entry.patterns.join('、');
          item.append(line);
        }
        if (entry.ports.length) {
          const line = doc.createElement('p');
          line.append(doc.createTextNode('TCP 端口：'), doc.createElement('code'));
          line.lastChild.textContent = entry.ports.join('、');
          item.append(line);
        }
        return item;
      }) : [Object.assign(doc.createElement('p'), { className: 'dict-empty', textContent: '没有匹配的软件或端口。' })]));
    };
    filters.replaceChildren(...[{ id: 'all', label: '全部' }, ...DICTIONARY].map((item) => {
      const node = doc.createElement('button');
      node.type = 'button';
      node.className = 'btn';
      node.textContent = item.label;
      node.setAttribute('aria-pressed', String(item.id === group));
      node.addEventListener('click', () => {
        group = item.id;
        for (const other of filters.children) other.setAttribute('aria-pressed', String(other === node));
        renderDict();
      });
      return node;
    }));
    search.addEventListener('input', renderDict);
    renderDict();

    const CLIENT_ROWS = [
      ['Claude 桌面版（端侧线索最多）', '能读本机进程、hosts、硬件与网卡标识', '去年 12 月那轮本地重探针就出在它身上；官方称已停采并在新版移除，但第三方反欺诈 Sift 仍在整改中。'],
      ['网页版（运行于浏览器沙盒）', '受浏览器沙盒限制，拿不到本机进程、hosts 和硬件序列号', '风控主要看你的出口 IP、浏览器特征和支付信息；历史上存在聊天标题误传，官方整改中。'],
      ['手机 App（看权限与残留）', '在手机沙盒内运行，但给过定位权限的旧版曾误传位置，卸载重装后系统钥匙串里也可能保留应用标识', '官方称相关测试已停采，建议升至最新版并关闭多余定位权限。'],
      ['Claude Code 终端（不在旧版桌面测试范围）', '不在去年 12 月桌面重探针范围内，默认也不上传主板硬件 ID（仅存本地随机 ID）', '风控重点落在网络出口、账号历史与支付行为；可按需自查出口与环境线索。'],
    ];
    const row = (cells, tag) => {
      const tr = doc.createElement('tr');
      for (const cell of cells) {
        const node = doc.createElement(tag);
        if (typeof cell === 'string') node.textContent = cell; else node.append(cell);
        tr.append(node);
      }
      return tr;
    };
    const table = doc.getElementById('client-table');
    table.replaceChildren(doc.createElement('thead'), doc.createElement('tbody'));
    table.querySelector('thead').append(row(['客户端', '能碰到什么', '现在怎么看（白话建议）'], 'th'));
    for (const cells of CLIENT_ROWS) table.querySelector('tbody').append(row(cells, 'td'));
    const notesEl = doc.getElementById('client-notes');
    notesEl.className = 'client-source-note';
    const refLink = doc.createElement('a');
    refLink.href = `${repo}/blob/main/references/01-claude-probes.md`;
    refLink.target = '_blank';
    refLink.rel = 'noopener noreferrer';
    refLink.textContent = 'GitHub 考据文档 (references/01-claude-probes.md)';
    notesEl.replaceChildren(doc.createTextNode('极客想查原始版本号、逆向文件名与抓包考据明细 → '), refLink);
  }

  function initQuiz(doc, anthro, quadrants, qr) {
    const plans = anthro.model_pricing.plans;
    const receiptQuotes = anthro.receipt_quotes;
    const memes = Object.fromEntries(QUADRANT_ORDER.map((key) => {
      const image = new Image();
      image.alt = `${quadrants[key]} 漫画`;
      image.src = `memes/${key}.webp`;
      return [key, image];
    }));
    const stage = doc.getElementById('quiz-stage');
    const state = { status: 'prospect', touched: false, envAnswered: false, usageAnswered: false, planKey: 'Ultra', bannedCount: 1, usage: 'lv2', env: new Set(), envNone: false, entries: new Set(), holder: '', appleTax: false, extraRaw: '', region: 'SG', quoteIndex: Math.floor(Math.random() * 1000) };
    let paintSeq = 0, quizStarted = false;
    const defaults = Object.entries(plans).find(([, usd]) => usd === anthro.model_pricing.default_plan_usd);
    if (defaults) state.planKey = defaults[0];
    const dialog = doc.getElementById('receipt-dialog');
    const preview = doc.getElementById('receipt-image');
    let png = '';
    const receiptFilename = () => `cloudmirror-receipt-${receipt.beijingTime().fileStamp}.png`;
    const mk = (tag, cls, txt) => Object.assign(doc.createElement(tag), cls ? { className: cls } : {}, txt != null ? { textContent: txt } : {});
    const group = (title, options) => {
      const wrap = mk('div', 'quiz-block');
      const label = mk('p', 'kicker', title);
      const buttons = mk('div', 'quiz-options');
      buttons.setAttribute('role', 'group');
      buttons.setAttribute('aria-label', title);
      buttons.append(...options);
      wrap.append(label, buttons);
      return wrap;
    };
    const selectedEnv = () => [...ENV_TOGGLES, UNSURE_ID].filter((id) => state.env.has(id));
    const effectivePlanKey = () => state.status === 'prospect' ? 'prospect' : state.planKey;
    const costOptions = () => ({
      appleTax: state.appleTax,
      extraUsd: state.extraRaw,
      banned: state.status === 'banned',
      bannedCount: state.bannedCount,
      planKey: effectivePlanKey(),
      region: state.region,
      quoteIndex: state.quoteIndex,
      receiptQuotes,
      touched: state.touched,
      envAnswered: state.envAnswered,
      usageAnswered: state.usageAnswered,
      isExample: !state.touched && state.status === 'prospect',
    });
    const currentModel = (withHolder) => receiptModel(plans, quadrants, effectivePlanKey(), state.usage, selectedEnv(), [...state.entries], withHolder ? state.holder : '', costOptions());
    const choice = (text, isOn, pick, options) => {
      const node = doc.createElement('button');
      node.type = 'button';
      node.className = 'btn' + (options?.className ? ' ' + options.className : '');
      node.textContent = text;
      if (options?.disabled) node.disabled = true;
      node.setAttribute('aria-pressed', String(isOn));
      node.addEventListener('click', () => { pick(); render(); });
      return node;
    };
    const result = () => {
      const model = currentModel(false);
      const wrap = doc.createElement('div');
      wrap.className = 'quiz-result';
      wrap.dataset.quadrant = model.key;
      const side = doc.createElement('div');
      side.className = 'quiz-result-side';
      const headRow = doc.createElement('div');
      headRow.className = 'quiz-result-head';
      const heading = mk('h3', '', model.title);
      heading.tabIndex = -1;
      headRow.append(heading);
      if (model.isExample) headRow.append(mk('span', 'quiz-example-badge', '示例小票 · 点左侧选完生成你的小票'));
      const chips = mk('div', 'status-chips');
      const mkChip = (txt, accent) => mk('span', 'status-chip' + (accent ? ' is-accent' : ''), txt);
      chips.append(mkChip(model.envChip), mkChip(model.ticket, true), mkChip(model.tierName));
      const quote = mk('blockquote', 'receipt-quote', model.quote);
      const note = mk('p', 'receipt-note', model.note);
      const darioNote = mk('p', 'dario-note', 'Dario = Claude 母公司 Anthropic CEO。');
      const adviceBox = mk('div', 'advice-box');
      const adviceTitle = mk('h4', '', state.status === 'banned' ? '封号避坑与退款指引' : '给你的避坑建议');
      const adviceList = mk('ul');
      for (const tip of model.advice) adviceList.append(mk('li', '', tip));
      adviceBox.append(adviceTitle, adviceList);
      const ctaWrap = mk('div', 'quiz-cta');
      const cta = mk('a', 'btn ticket-button', '想拿带真实出口地区 + 实测账单 + 钢印的真小票？去 03 一键给 Agent ↓');
      cta.href = '#agent-copy';
      cta.addEventListener('click', () => {
        const select = doc.getElementById('bill-plan'), apple = doc.getElementById('bill-apple'), extra = doc.getElementById('bill-extra'), billBox = doc.getElementById('opt-bill');
        if (effectivePlanKey() === 'prospect') {
          if (billBox && !billBox.disabled) { billBox.checked = false; billBox.dispatchEvent(new Event('change', { bubbles: true })); }
          return;
        }
        if (!select) return;
        select.value = state.planKey;
        if (apple) apple.checked = !!state.appleTax;
        if (extra) extra.value = String(cleanExtraUsd(state.extraRaw));
        select.dispatchEvent(new Event('change', { bubbles: true }));
      });
      ctaWrap.append(cta);
      const actions = mk('div', 'quiz-actions');
      const actionStatus = mk('p', 'small copy-feedback');
      actionStatus.setAttribute('role', 'status');
      const captionFallback = mk('textarea', 'copy-text');
      captionFallback.readOnly = captionFallback.hidden = true;
      captionFallback.setAttribute('aria-label', '社交配文');
      const trackShare = (method) => track('receipt_shared', { method, quadrant: currentModel(false).key, has_region: state.region !== 'off' });
      const copyImgBtn = mk('button', 'btn ticket-button', '📋 复制小票图片');
      copyImgBtn.type = 'button';
      copyImgBtn.addEventListener('click', async () => {
        if (!png) return;
        let ok = false;
        if (navigator.clipboard?.write && typeof ClipboardItem === 'function') {
          try { await navigator.clipboard.write([new ClipboardItem({ 'image/png': dataUrlToBlob(png) })]); ok = true; } catch (error) { /* Open preview dialog. */ }
        }
        if (ok) { actionStatus.textContent = '已复制小票图片，可直接粘贴到微信 / 飞书 / X'; trackShare('copy_png'); }
        else { preview.src = png; dialog.showModal(); actionStatus.textContent = '当前环境受限，已弹出大图：电脑右键复制 / 手机长按保存'; }
      });
      const download = mk('a', 'btn', '⬇ 下载 PNG');
      download.href = png;
      download.download = receiptFilename();
      download.addEventListener('click', () => { if (png) trackShare('download_png'); });
      const copyCaptionBtn = mk('button', 'btn', '💬 复制配文');
      copyCaptionBtn.type = 'button';
      copyCaptionBtn.addEventListener('click', async () => { if (await copy(currentModel(true).shares[0], captionFallback, actionStatus, true)) trackShare('copy_caption'); });
      actions.append(copyImgBtn, download, copyCaptionBtn);
      const reshuffle = mk('button', 'btn', '🎲 换一句吐槽');
      reshuffle.type = 'button';
      reshuffle.addEventListener('click', () => { state.quoteIndex += 1; track('receipt_quote_rerolled', { quadrant: model.key }); render(); });
      const disclaimer = mk('p', 'small muted', DISCLAIMER);
      const holderField = mk('label', 'holder-field', '小票署名（可选）');
      const holderInput = mk('input');
      Object.assign(holderInput, { id: 'receipt-holder', type: 'text', maxLength: 24, autocomplete: 'off', placeholder: '填昵称或 @ID，仅本地出图，不上传', value: state.holder });
      const holderSummary = mk('p', 'small', currentModel(true).displayHolder);
      const updateHolder = () => { state.holder = sanitizeHolder(holderInput.value); holderSummary.textContent = currentModel(true).displayHolder; repaint(); };
      holderInput.addEventListener('input', updateHolder);
      holderInput.addEventListener('compositionend', updateHolder);
      holderField.append(holderInput);
      const regionLabel = mk('p', 'region-label', '你在假装自己是哪里的朋友？（小票顶部玩梗）');
      const regionWrap = mk('div', 'region-picks');
      regionWrap.setAttribute('role', 'group');
      regionWrap.setAttribute('aria-label', regionLabel.textContent);
      for (const [id, name] of REGION_PICKS) regionWrap.append(choice(name, state.region === id, () => { state.region = id; }));
      regionWrap.append(choice('不显示', state.region === 'off', () => { state.region = 'off'; }));
      const quickBar = mk('div', 'holder-row region-quick-hide-wrap');
      quickBar.append(reshuffle);
      side.append(headRow, chips, quote, note, darioNote, adviceBox, regionLabel, regionWrap, holderField, quickBar, holderSummary, actions, actionStatus, captionFallback, ctaWrap, disclaimer);
      const imageWrap = mk('figure', 'receipt-preview');
      if (model.isExample) imageWrap.append(mk('p', 'sample-hint', '示例小票 · 点左侧选完生成你的小票'));
      const image = mk('img');
      image.alt = 'CLAUDE 风控体检小票';
      image.src = png;
      imageWrap.append(image, mk('p', 'mobile-save-tip', '📱 微信里直接长按上方小票图片 → 保存或转发群聊'));
      wrap.append(side, imageWrap);
      return wrap;
    };
    function render() {
      const selected = selectedEnv();
      const picked = [...state.entries];
      const model = currentModel(false);
      const readout = environmentReadout(anthro, selected, picked);
      const readoutBox = mk('div', 'env-readout');
      const list = mk('ul');
      for (const line of readout.lines) list.append(mk('li', '', line));
      readoutBox.append(mk('h4', '', readout.title), list);
      const statusGroup = group('① 你现在的账号状态', STATUS_PICKS.map((item) => choice(item.label, state.status === item.key && (state.touched || item.key === 'prospect'), () => {
        state.touched = true;
        state.status = item.key;
        if (item.key === 'active' && state.planKey === 'prospect') state.planKey = 'Ultra';
        if (!quizStarted) { quizStarted = true; track('quiz_started', { account_status: item.key }); }
      })));
      statusGroup.dataset.quizBlock = 'status';
      statusGroup.lastChild.classList.add('status-picks');

      const mkExt = (href, txt) => Object.assign(mk('a', '', txt), { href, target: '_blank', rel: 'noopener noreferrer' });
      const banLink = (el, channel) => (el.addEventListener('click', () => track('ban_help_clicked', { channel })), el);
      const banJump = (txt, ch) => banLink(Object.assign(mk('a', '', txt), { href: '#agent-copy' }), ch);
      if (state.status === 'banned') {
        const appeal = mk('div', 'appeal-card');
        const list = doc.createElement('ul');
        const addTip = (...parts) => { const li = doc.createElement('li'); li.append(...parts); list.append(li); };
        addTip('Apple 内购：直接去 ', banLink(mkExt('https://reportaproblem.apple.com/', 'reportaproblem.apple.com ↗'), 'apple'), ' 申请退款并取消自动续费。');
        addTip('官网直购：按封号邮件走官方申诉，参考 ', banLink(mkExt('https://www.anthropic.com/legal/consumer-terms', 'Anthropic 消费条款 ↗'), 'direct'), '（违规通常不退，非违规终止可按比例申请）。');
        addTip('Team 企业号：联系管理员确认席位与账单（', banJump('查雷点', 'team'), '）；免费号：无需退款，', banJump('查环境线索', 'free'), '再申诉。');
        appeal.append(mk('h4', '', '封号申诉与退款分流'), list);
        statusGroup.append(appeal);
      } else if (state.status === 'prospect') {
        const tip = mk('p', 'prospect-region-tip');
        tip.append('准备上车？', mkExt('https://www.anthropic.com/supported-countries', '先查官方支持地区清单 ↗'), '，再决定按月付试水。');
        statusGroup.append(tip);
      }

      const env = group('② 使用场景 & 环境线索（可多选，看不懂点最后一项）', [
        ...ENV_TOGGLES.map((id) => choice(ENV_LABELS[id], state.env.has(id), () => {
          state.touched = true;
          state.envAnswered = true;
          state.envNone = false;
          state.env.has(id) ? state.env.delete(id) : state.env.add(id);
        })),
        choice(NONE_ENV_LABEL, state.envNone && state.env.size === 0, () => {
          state.touched = true;
          state.envAnswered = true;
          state.env.clear();
          state.envNone = true;
        }),
        choice(UNSURE_LABEL, state.env.has(UNSURE_ID), () => {
          state.touched = true;
          state.envAnswered = true;
          state.envNone = false;
          state.env.has(UNSURE_ID) ? state.env.delete(UNSURE_ID) : state.env.add(UNSURE_ID);
        }, { className: 'btn-unsure' }),
      ]);
      env.dataset.quizBlock = 'env';
      env.lastChild.classList.add('env');
      const entrySub = mk('div', 'entry-sub');
      entrySub.dataset.quizBlock = 'entry';
      const entryLabel = mk('p', 'kicker', '平时主要从哪些端用？（可多选）');
      const entryBtns = mk('div', 'quiz-options');
      entryBtns.setAttribute('role', 'group');
      entryBtns.setAttribute('aria-label', entryLabel.textContent);
      entryBtns.append(...Object.entries(ENTRIES).map(([id, item]) => choice(item.label, state.entries.has(id), () => {
        state.touched = true;
        state.entries.has(id) ? state.entries.delete(id) : state.entries.add(id);
      })));
      entrySub.append(entryLabel, entryBtns);
      env.append(entrySub);

      if (state.env.has(UNSURE_ID)) {
        const bar = mk('div', 'unsure-cta');
        const barActions = mk('div', 'unsure-cta-actions');
        const copyBtn = Object.assign(mk('button', 'btn ticket-button', '一键复制基础体检指令'), { type: 'button' });
        const copyStatus = mk('span', 'copy-feedback');
        copyStatus.setAttribute('role', 'status');
        const copyFallback = Object.assign(mk('textarea', 'copy-text'), { readOnly: true, hidden: true });
        copyFallback.setAttribute('aria-label', 'Agent 指令');
        copyBtn.addEventListener('click', async () => { if (await copy(agentPrompt('friendly', { network: true, bill: false }), copyFallback, copyStatus, true)) track('agent_prompt_copied', { profile: 'friendly', network: 'on', bill: 'off' }); });
        const jump = Object.assign(mk('a', 'btn', '去 03 细选档位 ↓'), { href: '#agent-copy' });
        barActions.append(copyBtn, jump, copyStatus);
        bar.append(mk('p', '', '不用懂术语：点右侧复制轻量基础体检指令给 Agent，不预设 $200 账单。'), barActions, copyFallback);
        env.append(bar);
      }
      const note = mk('p', 'env-note', '勾 0–1 类已知项＝环境清爽，2 类及以上＝环境显眼；勾选「看不懂」且已知项 ≤1 时判为「环境未知」，绝不误判清爽。');
      env.append(note);

      const isProspect = state.status === 'prospect';
      const isBanned = state.status === 'banned';
      const planOptions = PLAN_MENU.filter((item) => isBanned || item.key !== 'prospect');
      const personal = !!(PLAN_MENU.find((item) => item.key === effectivePlanKey()) || {}).personal;
      const planButtons = planOptions.map((item) => choice(item.button, item.key === effectivePlanKey(), () => {
        state.touched = true;
        state.planKey = item.key;
      }));
      const planGroup = group(isBanned ? '③ 被封前的套餐与实付成本（用来算亏了多少 & 退款路径）' : '③ 套餐与真实月成本', planButtons);
      planGroup.dataset.quizBlock = 'plan';
      planGroup.hidden = isProspect;
      const flags = mk('div', 'plan-flags');
      const appleInput = Object.assign(mk('input'), { type: 'checkbox', id: 'quiz-apple', checked: state.appleTax, disabled: !personal });
      appleInput.addEventListener('change', () => { state.touched = true; state.appleTax = appleInput.checked; render(); });
      const appleLabel = mk('label');
      appleLabel.append(appleInput, doc.createTextNode('Apple App Store 苹果税（×1.25）'));
      flags.append(appleLabel);
      const extraLabel = mk('label', 'extra-cost');
      const extraInput = Object.assign(mk('input'), { id: 'quiz-extra', type: 'number', min: '0', max: '5000', step: '1', value: state.extraRaw });
      extraInput.setAttribute('inputmode', 'numeric'); extraInput.setAttribute('aria-label', '额外配套月成本');
      const syncLiveResult = () => {
        const live = currentModel(!!state.holder);
        const liveTitle = stage.querySelector('.quiz-result h3');
        if (liveTitle) liveTitle.textContent = live.title;
        const chips = stage.querySelectorAll('.status-chips .status-chip');
        if (chips[0]) chips[0].textContent = live.envChip;
        if (chips[1]) chips[1].textContent = live.ticket;
        if (chips[2]) chips[2].textContent = live.tierName;
        const liveQuote = stage.querySelector('.receipt-quote');
        if (liveQuote) liveQuote.textContent = live.quote;
        const liveNote = stage.querySelector('.receipt-note');
        if (liveNote) liveNote.textContent = live.note;
        repaint();
      };
      extraInput.addEventListener('input', () => {
        state.touched = true;
        state.extraRaw = extraInput.value;
        syncLiveResult();
      });
      extraLabel.append(doc.createTextNode('每月额外配套成本（可选，+$'), extraInput, doc.createTextNode('/月）'));
      planGroup.append(flags, extraLabel);
      if (isBanned) {
        const banWrap = mk('div', 'ban-count-wrap');
        const banLabel = mk('p', 'manual-sub-label', '被封号个数（1–99）');
        const banRow = mk('div', 'ban-count-row');
        banRow.setAttribute('role', 'group');
        banRow.setAttribute('aria-label', '被封号个数');
        const banQuickBtns = [1, 2, 3, 5].map((n) => {
          const btn = choice(`${n} 个`, state.bannedCount === n, () => { state.touched = true; state.bannedCount = n; });
          btn.dataset.banCount = String(n);
          return btn;
        });
        const banInput = Object.assign(mk('input'), { id: 'quiz-ban-count', type: 'number', min: '1', max: '99', step: '1', value: String(state.bannedCount) });
        banInput.setAttribute('inputmode', 'numeric');
        banInput.setAttribute('aria-label', '自定义被封号个数');
        banInput.addEventListener('input', () => {
          state.touched = true;
          state.bannedCount = clampBan(banInput.value);
          for (const btn of banQuickBtns) btn.setAttribute('aria-pressed', String(Number(btn.dataset.banCount) === state.bannedCount));
          syncLiveResult();
        });
        const customLabel = mk('label', 'small');
        customLabel.append(doc.createTextNode('自定义 '), banInput, doc.createTextNode(' 个'));
        banRow.append(...banQuickBtns, customLabel);
        banWrap.append(banLabel, banRow);
        planGroup.append(banWrap);
      }

      const hideUsage = isProspect || isBanned;
      const usageGroup = group('④ 这个月体感用量（8 档，决定段位与左右象限）', USAGES.map((item) => choice(item.label, !hideUsage && item.key === state.usage, () => {
        state.touched = true;
        state.usageAnswered = true;
        state.usage = item.key;
      }, { disabled: hideUsage })));
      usageGroup.dataset.quizBlock = 'usage';
      usageGroup.lastChild.classList.add('usage-picks');
      usageGroup.hidden = hideUsage;
      stage.replaceChildren(statusGroup, env, planGroup, usageGroup, readoutBox);
      stage.append(result());
      stage.dataset.quadrant = model.key;
      repaint();
    }
    async function repaint() {
      const seq = ++paintSeq;
      const setBusy = (busy) => {
        const btn = stage.querySelector('.quiz-actions button');
        const link = stage.querySelector('.quiz-actions a');
        if (btn) btn.disabled = busy;
        if (link) { link.setAttribute('aria-disabled', String(busy)); link.style.pointerEvents = busy ? 'none' : ''; }
      };
      setBusy(true);
      const model = currentModel(true);
      const meme = memes[model.memeKey];
      try { await meme.decode(); } catch (error) { /* Broken image: the receipt still draws with a placeholder. */ }
      if (seq !== paintSeq) return;
      const nextPng = renderReceipt(model, quadrants, qr, meme);
      if (seq !== paintSeq) return;
      png = nextPng;
      if (dialog.open) preview.src = png;
      for (const image of stage.querySelectorAll('.receipt-preview img')) image.src = png;
      const link = stage.querySelector('.quiz-actions a');
      if (link) link.href = png;
      setBusy(false);
    }
    const heroBannedJump = doc.getElementById('hero-banned-jump');
    if (heroBannedJump) {
      heroBannedJump.addEventListener('click', () => {
        state.touched = true;
        state.status = 'banned';
        if (state.planKey === 'prospect') state.planKey = 'Ultra';
        render();
      });
    }
    render();
    return state;
  }

  function initAgent(doc, anthro) {
    const byId = (id) => doc.getElementById(id);
    const prompt = byId('agent-prompt'), status = byId('agent-feedback');
    const network = byId('opt-network'), bill = byId('opt-bill'), planSelect = byId('bill-plan');
    const apple = byId('bill-apple'), extra = byId('bill-extra');
    const el = (tag, text, className) => {
      const node = doc.createElement(tag);
      if (text) node.textContent = text;
      if (className) node.className = className;
      return node;
    };
    for (const item of PLAN_MENU) {
      if (item.key === 'prospect') continue;
      const option = doc.createElement('option');
      option.value = item.key;
      option.textContent = item.button;
      planSelect.append(option);
    }
    const defaultPlan = PLAN_MENU.find((item) => item.personal && item.base === anthro.model_pricing.default_plan_usd);
    planSelect.value = defaultPlan ? defaultPlan.key : 'Ultra';
    function updateProfile() {
      const id = doc.querySelector('input[name="agent-profile"]:checked').value;
      const locked = id === 'shameless';
      if (locked) bill.checked = true;
      bill.disabled = locked;
      const picked = PLAN_MENU.find((item) => item.key === planSelect.value) || PLAN_MENU[2];
      apple.disabled = !picked.personal;
      const cost = computeMonthlyCost(picked.key, picked.base, apple.checked, extra.value);
      const flags = { network: network.checked, bill: bill.checked, planUsd: cost.totalUsd };
      prompt.value = agentPrompt(id, flags);
      byId('agent-boundaries').replaceChildren(...profileLines[id].map((line) => el('li', line)));
      byId('opt-network-note').textContent = flags.network ? '默认已勾：去掉 --offline，访问 4 个 Claude 核心域名与 ipinfo.io；远端会看到你的出口 IP' : '已取消：指令带 --offline，全程 0 联网';
      byId('opt-bill-note').textContent = flags.bill ? `可选加餐，已勾：追加 --token-bill --plan-usd ${flags.planUsd}；只读本机用量数字，不碰聊天正文（不含网页/手机）` : '已取消：不加账单开关（可随时再勾）';
      byId('bill-plan-note').textContent = locked ? `第三档固定开加餐 · 合计 $${cost.totalUsd}` : `合计 $${cost.totalUsd}；Team 不计苹果税`;
      byId('bill-apple-note').textContent = cost.overheadUsd > 0
        ? overheadNote(cost.baseUsd, cost.overheadUsd) + (cost.appleTax ? ' 退款找 Apple。' : '')
        : (picked.personal ? '个人 ×1.25：$20→$25，$100→$125，$200→$250。退款找 Apple。' : 'Team 不计苹果税。');
      status.textContent = '';
      return { id, network: flags.network ? 'on' : 'off', bill: flags.bill ? 'on' : 'off' };
    }
    for (const id of ['.profile-choices', '.opt-choices']) doc.querySelector(id).addEventListener('change', updateProfile);
    planSelect.addEventListener('change', updateProfile);
    extra.addEventListener('input', updateProfile);
    byId('copy-agent').addEventListener('click', async () => { const f = updateProfile(); if (await copy(prompt.value, prompt, status, false)) track('agent_prompt_copied', { profile: f.id, network: f.network, bill: f.bill }); });
    updateProfile();
  }

  function init() {
    const doc = document;
    const rules = window.CLOUDMIRROR_RULES;
    const anthro = rules.vendors.anthropic;
    const quadrants = anthro.buffet_quadrants;
    const heroQuote = doc.querySelector('.hero-sample .sample-quote');
    const heroPool = anthro.receipt_quotes?.banned_paid;
    if (heroQuote && Array.isArray(heroPool) && heroPool.length) {
      heroQuote.textContent = `「${formatQuote(pickLine(heroPool, Math.floor(Math.random() * heroPool.length)), 200)}」`;
    }
    initAgent(doc, anthro);
    initLab(doc, anthro, rules.manifest);
    initQuiz(doc, anthro, quadrants, anthro.share_qr);
  }

  if (typeof document !== 'undefined') init();
  if (typeof module !== 'undefined' && module.exports) module.exports = { sanitizeHolder, agentPrompt, receiptModel, classifyEnvironment, environmentReadout, dictionaryEntries, computeMonthlyCost, computePowerTier, QUADRANT_ORDER, ENV_TOGGLES, DICTIONARY };
})();
