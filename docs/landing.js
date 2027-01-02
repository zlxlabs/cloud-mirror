/* Public landing only. The report has its own entry point and never loads this script. */
(function () {
  'use strict';

  const host = 'cloudmirror.dev';
  const repo = 'https://github.com/zlxlabs/cloud-mirror';
  // Row-major, "clean environment on top, loud environment below; unpaid on the left, paid-off on the right".
  const QUADRANT_ORDER = ['steady_under', 'steady_over', 'check_under', 'check_over'];
  const ENV_TOGGLES = ['local_tools', 'local_overrides', 'virtual_host', 'device_context', 'separate_gateway'];
  const DISCLAIMER = '自测梗图，未查账号或设备；分组仅作娱乐，非官方阈值。';

  const ENV_LABELS = {
    local_tools: '这台机器在跑代理、中转或调试工具（如 Clash、v2ray、mitmproxy、Charles、One-API）',
    local_overrides: '改过 hosts（如屏蔽遥测 sentry/statsig 或重定向 Claude）或装过抓包根证书',
    virtual_host: '在云主机、虚拟机或容器里跑 Claude（如 VPS/阿里云/Docker/WSL，或本机装有 VMware/Parallels）',
    device_context: '国行 / 港行 / 澳门版 Mac，或系统语言/时区与代理出口国家不一致',
    separate_gateway: '走了软路由 / 透明代理 / Tailscale，或改过自定义 DNS（不等于坏事，只是和普通家用直连不一样）',
  };
  const PLAN_MENU = [
    { key: 'Pro', label: 'Pro', base: 20, personal: true, button: 'Pro $20/月' },
    { key: 'Max', label: 'Max', base: 100, personal: true, button: 'Max $100/月' },
    { key: 'Ultra', label: 'Ultra', base: 200, personal: true, button: 'Ultra $200/月' },
    { key: 'TeamStd', label: 'Team 标准', base: 25, personal: false, button: 'Team 标准 $25/月' },
    { key: 'TeamPrem', label: 'Team 尊享', base: 125, personal: false, button: 'Team 尊享 $125/月' },
    { key: 'prospect', label: '免费号 / 观望中', base: 0, personal: false, button: '免费号 / 观望中' },
  ];
  const REGION_PICKS = [['SG', '新加坡'], ['US', '美国'], ['JP', '日本'], ['EU', '欧洲'], ['CN', '不装了，中国']];
  const APPLE_NOTE = '另含 25% 苹果税，退款找 Apple。';
  const TEAM_TIP = 'Team 明确排除在去年 12 月旧版桌面测试外，仍须遵守账号与地区政策。';
  const AXIS_LINE = '上：环境清爽　下：环境显眼　｜　← 左：纯纯送钱　机房干冒烟 →';
  const PROSPECT_QUOTES = ['钱还在自己兜里，先看别人踩完坑。', '先做功课再掏钱。'];
  const BANNED_FREE = ['免费号都被秒封。', '一分钱没掏，号先没了。'];
  const BANNED_PAID = [
    (t) => `刚打完 $${t} 号就没了，别问，问就是又给资本主义做贡献了。`,
    (t) => `$${t} 打水漂，给 Dario 投了天使轮。`,
    (t) => `刚交完 $${t} 就被踢出教室。`,
  ];
  const UNSURE_ID = 'unsure';
  const UNSURE_LABEL = '看不懂 / 懒得猜 → 直接丢给 Agent 替我查';

  const profileLines = {
    friendly: ['基础风控体检：只看语言、时区、会话修改时间；勾加餐则顺便算近 30 天用量。', '不碰对话正文，也不翻进程、端口、hosts 或硬件标识。', '取消「出口网络」即 --offline；把输出交给云端 Agent 仍会进入模型商上下文。'],
    intrusive: ['深度环境与出口全链路：加查进程、端口、hosts 覆盖和本机 4 层标识。', '不打开对话，不改系统，不输出原始标识。', '默认联网体检；自留明细别发群，敏感情境请取消联网勾选。'],
    shameless: ['本地对话语义脱敏自查：统计近 30 天对话类别与占比，不出原句。', '不让 Agent 读原句；不输出对话、文件名或项目路径。', '回本账单加餐随本档自动开启并锁定。'],
  };

  // Which reversed-sample software and ports illustrate each self-check toggle.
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
    const flags = ['--scan', network ? null : '--offline', '--no-star-prompt', `--profile ${id}`,
      bill ? `--token-bill --plan-usd ${planUsd}` : null, '--report-html cloudmirror-local.html'].filter(Boolean).join(' ');
    return [
      `请从 ${repo} 取得 CloudMirror，先读 SKILL.md 和安全边界，然后用 ${id} 档替我做只读本机自查。`,
      `在仓库运行 python3 scripts/client_check.py ${flags}。`,
      `网络：${network ? '允许访问 4 个 Claude 核心域名、cloudflare.com 与 ipinfo.io 等公开端点做匿名出口体检；不带 Cookie、Token 或设备标识，远端会看到本机出口 IP。' : '全程离线，0 联网。'}`,
      `账单：${bill ? `只读本机 .jsonl 里的用量数字，按 $${planUsd} 月费估算近 30 天回本；不含网页版和手机版用量。` : '不加账单开关。'}`,
      id === 'shameless'
        ? '我确认允许本地脱敏语义计数；不要自行打开聊天记录原句，也不要把本机报告交给云端模型。'
        : '不要打开对话记录原句。',
      '不要上传、改系统或覆盖文件；只告诉我报告在本机怎么打开，并区分看到了、没看到、没查成和本档未查。不要推断封号概率。',
      network
        ? '提醒：本次已开启联网体检，远端会看到出口 IP；把扫描输出交给云端 Agent 会进入模型商上下文。敏感情境请取消联网，只在本机打开报告。'
        : '提醒：本次指令带 --offline，全程 0 联网；若把扫描输出交给云端 Agent 仍会进入模型商上下文。',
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
    { key: 'dust', label: '吃灰 <1×', ratio: 0.2 },
    { key: 'breakeven', label: '刚回本 1–3×', ratio: 2 },
    { key: 'emperor', label: '重度 6–12×', ratio: 8 },
    { key: 'sect', label: '拉满 12–25×', ratio: 18 },
    { key: 'god', label: '神仙 50×+', ratio: 60 },
  ];
  const USAGE_ALIAS = { under: 'dust', over: 'breakeven' };

  function cleanExtraUsd(extraUsd) {
    const n = typeof extraUsd === 'number' ? extraUsd : Number(String(extraUsd ?? '').trim());
    if (!Number.isFinite(n) || n < 0 || n > 5000) return 0;
    return Math.floor(n);
  }

  function computeMonthlyCost(planKey, baseUsd, appleTax, extraUsd) {
    const personal = planKey === 'Pro' || planKey === 'Max' || planKey === 'Ultra';
    const base = Number(baseUsd);
    const safeBase = Number.isFinite(base) && base > 0 ? base : 0;
    const taxed = !!(appleTax && personal);
    const subscriptionUsd = taxed ? Math.round(safeBase * 1.25) : safeBase;
    const extra = cleanExtraUsd(extraUsd);
    return { planKey, baseUsd: safeBase, appleTax: taxed, extraUsd: extra, subscriptionUsd, totalUsd: subscriptionUsd + extra };
  }

  function computePowerTier(ratio) {
    const n = Number(ratio), r = Number.isFinite(n) && n > 0 ? n : 0;
    const raw = [
      '0.3|Lv.0 慈善家|钱按月扣，风扇没转。~这月吃灰。~花钱买安慰。|别问，问就是又给资本主义做贡献了。~活没干。~显眼没用。',
      '1|Lv.1 续费股东|每月准时打款还没用够本，Dario 做梦都能笑醒。~还差一口气。~算力没用完。|钱交了活没干。~没回本。~纯凑融资。',
      '3|Lv.2 回本新手|刚把月费吃回来。~勉强没亏。~环境干净。|能活一天算一天。~先回个本。~好歹回本。',
      '6|Lv.3 羊毛老手|干出 3 倍起。~花小钱办大事。~环境干净。|显眼环境好几倍。~红线狠薅。~几倍装兜。',
      '12|Lv.4 烧卡大户|花两百干出上两千刀。~六倍起步。~风扇直升机。|脚踩红线干出六倍。~上千刀。~照样冒烟。',
      '25|Lv.5 显卡杀手|斗宗强者恐怖如斯。~十几倍起步。~几千刀。|红线上蹦迪，勤备份。~十几倍别浪。~干穿机柜。',
      '50|Lv.6 羊毛王者|二十多倍，电表倒转。~算力拉满。~Dario 失眠。|几十倍。~干穿电表。~往死里造。',
      'inf|Lv.7 机房终结者|五十倍起步，Dario 提着网线钳赶来。~调度拉闸。~吃穿机房。|红线极限蹦迪。~拔网线。~烧穿机房。',
    ];
    const hit = raw.map((line) => line.split('|')).find((row) => row[0] === 'inf' || r < Number(row[0]));
    return { name: hit[1], ratio: r, calm: hit[2].split('~'), loud: hit[3].split('~') };
  }

  function money(n) {
    const v = Math.round(Number(n) * 100) / 100;
    return Number.isInteger(v) ? String(v) : v.toFixed(2);
  }
  function pickLine(list, index) {
    const i = Math.abs(Math.floor(Number(index) || 0)) % list.length;
    return list[i];
  }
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

  function buildAdvice(planName, usage, known, hasUnsure, entry) {
    const tips = [];
    const team = planName === 'TeamStd' || planName === 'TeamPrem';
    if (planName === 'prospect') {
      tips.push('先在官方支持地区按月付试水，别急着买年付或来路不明的共享号。');
      tips.push(known.includes('local_tools') || known.includes('virtual_host')
        ? '开发机装了代理或 Docker 不必硬拆，先去 03 了解本机线索与违规的区别。'
        : '准备开通前记住：代码和重要对话勤备份，官方违规封禁通常不退。');
      if (hasUnsure) tips.push('看不懂术语很正常，先去 03 用基础档离线看一遍报告，再决定要不要上高档月费。');
      else tips.push('若打算主力用终端 Claude Code，它不在去年桌面 185 项检查范围内。');
      return tips.slice(0, 3);
    }
    if (planName === 'banned') {
      if (team) tips.push(TEAM_TIP);
      tips.push('先核对官方申诉与退款条款：违规封禁按条款不退；非违规终止且官网直购可按剩余订阅时间申请比例退款。');
      tips.push('别只清浏览器缓存就用同一台电脑、同一个出口 IP 重开新号。');
      tips.push('去 03 让 Agent 跑全链路环境体检，并在换机或清理前后各拍一次快照做对比。');
      return tips.slice(0, 3);
    }
    if (hasUnsure && known.length < 2) {
      tips.push('看不懂选项完全正常，本页已标为「环境未知」，不会误判你环境清爽。');
      tips.push('去 03 用推荐的基础档离线跑一遍，脚本会按「看到了 / 没看到 / 没查成」给你白话清单。');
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

  function sanitizeHolder(raw) {
    return Array.from(String(raw ?? '').replace(/[\u0000-\u001f\u007f]/g, '').replace(/\s+/gu, ' ').trim()).slice(0, 24).join('');
  }

  function receiptModel(plans, quadrants, planName, usage, selected, entry, holder = '', options = {}) {
    const model = receiptModelBase(plans, quadrants, planName, usage, selected, entry, options || {});
    model.holder = sanitizeHolder(holder);
    const region = options && options.region;
    const regionName = region && region !== 'off' && region !== 'CN' ? (REGION_PICKS.find((row) => row[0] === region) || [])[1] : '';
    const busted = model.key === 'banned' || model.key.startsWith('unknown_') || model.key.startsWith('check_');
    const greet = !region || region === 'off' ? ''
      : region === 'CN' ? '你好，我的中国朋友'
      : regionName ? (busted ? `模拟${regionName}穿帮 · 你好，我的中国朋友` : `你好，我的${regionName}朋友`)
      : '';
    model.regionGreeting = greet;
    model.regionHot = region === 'CN' || (!!regionName && busted);
    model.displayHolder = greet && model.holder ? `${greet} · 持票人：${model.holder}` : greet || (model.holder ? `持票人：${model.holder}` : '');
    if (model.holder) model.shares = model.shares.map((share) => `${model.holder}｜${share}`);
    return model;
  }

  function receiptModelBase(plans, quadrants, planName, usage, selected, entry, options) {
    const opt = options && typeof options === 'object' ? options : {};
    const list = Array.isArray(selected) ? selected : [];
    const hasUnsure = list.includes(UNSURE_ID);
    const known = list.filter((id) => id !== UNSURE_ID);
    const row = classifyEnvironment(list);
    const legacyBanned = planName === 'banned' && !opt.planKey;
    const banned = !!(opt.banned || planName === 'banned');
    const resolvedName = legacyBanned ? 'prospect' : planName;
    const plan = legacyBanned ? null : planRecord(plans, resolvedName);
    const cost = computeMonthlyCost(plan ? plan.key : 'prospect', plan ? plan.base : 0, opt.appleTax, legacyBanned ? 0 : opt.extraUsd);
    const felt = usageRatio(usage);
    const column = felt >= 1 ? 'over' : 'under';
    const adviceName = banned ? 'banned' : (plan ? plan.key : 'prospect');
    let advice = buildAdvice(adviceName, column === 'over' ? 'over' : 'under', known, hasUnsure, entry);
    if (plan && (plan.key === 'TeamStd' || plan.key === 'TeamPrem')) advice = [TEAM_TIP, ...advice].slice(0, 3);
    const loud = row === 'check';
    const freeAccount = !plan || plan.key === 'prospect';
    let key, memeKey, stampedKey, title, quote, note, tierName;
    if (banned && legacyBanned) {
      key = 'banned'; memeKey = 'check_under'; stampedKey = 'check_under'; title = quadrants.check_under;
      tierName = '天使投资人 · 血本无归';
      quote = '别问，问就是又给资本主义做贡献了。';
      note = '大部分封禁按官方条款不退月费；若属非违规终止且官网直购，可按剩余订阅时间申请比例退款。';
    } else if (banned) {
      key = 'banned'; memeKey = 'check_under'; stampedKey = 'check_under'; title = quadrants.check_under;
      tierName = '天使投资人 · 血本无归';
      quote = freeAccount ? pickLine(BANNED_FREE, opt.quoteIndex) : pickLine(BANNED_PAID, opt.quoteIndex)(money(cost.totalUsd));
      note = freeAccount
        ? '一分钱没掏号先没了，主打一个零成本体验风控——先查清本机线索再开新号。'
        : '大部分封禁按官方条款不退月费；若属非违规终止且官网直购，可按剩余订阅时间申请比例退款。';
    } else if (freeAccount) {
      key = 'prospect'; memeKey = 'steady_under'; stampedKey = null; tierName = '观望党 · 钱包健在'; title = tierName;
      quote = pickLine(PROSPECT_QUOTES, opt.quoteIndex);
      note = '观望期不需要纠结回本，先把环境边界和付费方式看明白。';
    } else if (row === 'unknown') {
      const tier = computePowerTier(felt);
      key = 'unknown_' + column; memeKey = column === 'over' ? 'steady_over' : 'steady_under'; stampedKey = null;
      tierName = tier.name; title = '环境未知 · 建议本机实测'; quote = pickLine(tier.calm, opt.quoteIndex);
      note = `你勾选了「看不懂 / 不确定」，在未确认前不会把你判成「环境清爽」。每月实付 $${money(cost.totalUsd)}。`;
    } else {
      const tier = computePowerTier(felt);
      key = row + '_' + column; memeKey = key; stampedKey = key; tierName = tier.name; title = quadrants[key];
      quote = pickLine(loud ? tier.loud : tier.calm, opt.quoteIndex);
      note = `每月实付 $${money(cost.totalUsd)}。`;
    }
    if (cost.appleTax) note += APPLE_NOTE;
    const ticket = legacyBanned ? '刚被封号（血本无归）' : ticketText(plan, cost, banned);
    const environment = envTextOf(row, known, hasUnsure);
    const usd = !plan || plan.key === 'prospect' ? (cost.extraUsd ? cost.totalUsd : null) : cost.totalUsd;
    const paid = `战力段位：${tierName}`;
    const shares = banned || (plan && plan.key === 'prospect') ? [
      `${ticket}｜${title}\n「${quote}」\n自查与避坑：${host} #自测梗图`,
      `今天状态：${ticket}，拿到「${title}」。${quote}\n来测测：${host}（自测，不是账号体检）`,
      `${ticket} · ${title}\n${quote}\nSelf-check, not an account audit. ${host} #ClaudeCode`,
    ] : [
      `${ticket}｜${title}\n「${quote}」\n扫码测你是哪个象限：${host} #自测梗图`,
      `今天结账：${ticket}，拿到「${title}」。${quote}\n你是哪一象限？${host}（自测，不是账号体检）`,
      `${ticket} · ${title}\n${quote}\nSelf-check, not an account audit. ${host} #ClaudeCode`,
    ];
    const envChip = row === 'unknown' ? '环境未知' : `环境${row === 'steady' ? '清爽' : '显眼'}`;
    return { key, memeKey, stampedKey, title, quote, note, ticket, usd, tierName, envChip, environment, paid, advice, shares };
  }

  function drawQr(ctx, spec, x, y, size) {
    const n = spec.size, module = size / (n + 4);
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(x, y, size, size);
    ctx.fillStyle = '#25221c';
    for (let r = 0; r < n; r += 1) {
      for (let c = 0; c < n; c += 1) {
        if (spec.rows[r][c] === '1') ctx.fillRect(x + (c + 2) * module, y + (r + 2) * module, Math.ceil(module), Math.ceil(module));
      }
    }
  }

  function wrapTokens(ctx, value, max) {
    const tokens = String(value).match(/\$[\d.,]+(?:\/月)?|[A-Za-z0-9._%+-]+|\s|\S/g) || [''];
    const lines = [];
    let line = '';
    for (const tok of tokens) {
      if (tok === '\n') { lines.push(line); line = ''; continue; }
      if (!line && tok === ' ') continue;
      if (line && ctx.measureText(line + tok).width > max) {
        lines.push(line.trimEnd());
        line = tok === ' ' ? '' : tok;
      } else line += tok;
      if (ctx.measureText(line).width > max) {
        let chunk = '';
        for (const ch of line) {
          if (chunk && ctx.measureText(chunk + ch).width > max) { lines.push(chunk); chunk = ch; }
          else chunk += ch;
        }
        line = chunk;
      }
    }
    if (line || !lines.length) lines.push(line);
    return lines;
  }

  async function drawReceipt(model, quadrants, qr, meme) {
    const canvas = document.createElement('canvas');
    canvas.width = 1080;
    canvas.height = 1440;
    const ctx = canvas.getContext('2d');
    const ink = '#25221c', red = '#a52e1c', paper = '#f9f0dc';
    const font = `"Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif`;
    const text = (value, size, x, y, color = ink, max = 900, weight = 700) => {
      ctx.fillStyle = color;
      ctx.font = `${weight} ${size}px ${font}`;
      for (const line of wrapTokens(ctx, value, max)) { ctx.fillText(line, x, y); y += size * 1.4; }
      return y;
    };
    ctx.fillStyle = paper;
    ctx.fillRect(0, 0, 1080, 1440);
    ctx.strokeStyle = ink;
    ctx.lineWidth = 3;
    ctx.strokeRect(48, 48, 984, 1344);
    const rule = (y) => {
      ctx.setLineDash([10, 7]);
      ctx.beginPath(); ctx.moveTo(90, y); ctx.lineTo(990, y); ctx.stroke();
      ctx.setLineDash([]);
    };
    const now = new Date();
    const ym = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    const greet = model.regionGreeting || '';
    text(`CLOUDMIRROR 云镜 · RISK CHECK · ${ym}`, 25, 90, 118, red, model.holder ? 590 : 900);
    text('CLAUDE 风控体检小票', model.holder ? 48 : (greet ? 52 : 58), 90, model.holder ? 186 : 196);
    if (model.holder) {
      ctx.fillStyle = 'rgba(165, 46, 28, 0.06)';
      ctx.fillRect(706, 94, 284, 130);
      ctx.strokeStyle = red;
      ctx.strokeRect(706, 94, 284, 130);
      ctx.fillStyle = red;
      ctx.textAlign = 'center';
      ctx.font = `700 22px ${font}`;
      ctx.fillText('持票人 · HOLDER', 848, 132);
      let size = 34;
      ctx.font = `700 ${size}px ${font}`;
      while (size > 18 && ctx.measureText(model.holder).width > 256) ctx.font = `700 ${--size}px ${font}`;
      ctx.fillText(model.holder, 848, 186);
      ctx.textAlign = 'left';
      ctx.strokeStyle = ink;
      if (greet) text(greet, 21, 90, 236, red, 590);
    } else if (greet) text(greet, 26, 90, 244, red, 900);
    rule(model.holder || greet ? 272 : 250);
    if (meme?.complete && meme.naturalWidth) ctx.drawImage(meme, 90, 290, 360, 360);
    else { ctx.strokeRect(90, 290, 360, 360); text('梗图加载中', 30, 270, 478, ink, 200, 400); }
    let ry = 338;
    const putLine = (value, size, color = ink, weight = 700, gap = 14) => {
      ctx.fillStyle = color;
      ctx.font = `${weight} ${size}px ${font}`;
      for (const line of wrapTokens(ctx, value, 500)) { ctx.fillText(line, 490, ry); ry += size * 1.32; }
      ry += gap;
    };
    putLine(model.environment, 28, ink, 700, 8);
    putLine(`套餐：${model.ticket}`, 24, ink, 600, 8);
    putLine(model.paid, 26, red, 700, 10);
    putLine(model.title, model.title.length > 8 ? 36 : 46, red, 800, 0);
    rule(700);
    const quoteEndY = text(`「${model.quote}」`, 34, 90, 748, red, 900, 700);
    text(model.note, 24, 90, Math.max(812, quoteEndY + 8), ink, 900, 500);
    text(AXIS_LINE, 22, 90, 932, ink, 900, 500);
    QUADRANT_ORDER.forEach((key, i) => {
      const x = 90 + i % 2 * 450, y = 955 + Math.floor(i / 2) * 112, hit = key === model.stampedKey;
      if (hit) { ctx.fillStyle = red; ctx.fillRect(x, y, 450, 112); }
      ctx.strokeRect(x, y, 450, 112);
      text((hit ? '✓ ' : '') + quadrants[key], 24, x + 18, y + 68, hit ? paper : ink, 410);
    });
    rule(1196);
    text('Dario = Claude 母公司 Anthropic CEO', 24, 90, 1246, ink, 700, 500);
    text(host, 34, 90, 1292, red, 700);
    text(DISCLAIMER, 21, 90, 1332, ink, 700, 500);
    text('不代表账号安全、封禁或退款判定。', 21, 90, 1362, ink, 700, 500);
    drawQr(ctx, qr, 822, 1212, 168);
    return canvas.toDataURL('image/png');
  }

  async function copy(text, area, status, hideOnSuccess) {
    let copied = false;
    if (navigator.clipboard?.writeText) {
      try { await navigator.clipboard.writeText(text); copied = true; } catch (error) { /* Permission rejected. */ }
    }
    if (!area.isConnected || !hideOnSuccess && area.value !== text) return;
    if (!copied) {
      area.hidden = false;
      area.value = text;
      area.focus();
      area.select();
      try { copied = document.execCommand('copy') === true; } catch (error) { /* Clipboard unavailable. */ }
    }
    if (hideOnSuccess && copied) area.hidden = true;
    // CLIPBOARD-COPY-FALLBACK: preserve the selected, manual-copy text on denial.
    status.textContent = copied ? '已复制' : '复制受限，请长按/Ctrl+C 手动复制';
  }

  // Rule-pack subset: **bold** and `code` become real nodes; no HTML strings are parsed.
  function rich(doc, value) {
    const fragment = doc.createDocumentFragment();
    const pattern = /\*\*(.+?)\*\*|`([^`]+)`/g;
    let last = 0, match;
    while ((match = pattern.exec(value)) !== null) {
      if (match.index > last) fragment.appendChild(doc.createTextNode(value.slice(last, match.index)));
      const node = doc.createElement(match[1] !== undefined ? 'strong' : 'code');
      node.textContent = match[1] !== undefined ? match[1] : match[2];
      fragment.appendChild(node);
      last = pattern.lastIndex;
    }
    fragment.appendChild(doc.createTextNode(value.slice(last)));
    return fragment;
  }

  // Plain-language cards. Rule ids stay; titles in rules/anthropic.json are not shown.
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
      title: '网络出口国家、DNS 与代理分流',
      checks: '具体查 Claude 四个核心域名出口国家是否一致、是否落在不支持地区（如 CN/HK）、IPv4/IPv6 与直连/代理是否跨国分流，以及公开机房特征。',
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
      for (const other of tabs) {
        const on = other === tab;
        other.classList.toggle('is-active', on);
        other.setAttribute('aria-selected', String(on));
        other.tabIndex = on ? 0 : -1;
        panels.get(other.getAttribute('aria-controls')).hidden = !on;
      }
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
    // Tab 1: the six rule groups in plain words.
    const evidence = (level) => `证据 ${level}`;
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
      meta.textContent = evidence(rule.evidence_level);
      card.append(head, checks, normal, meta);
      return card;
    }));
    doc.getElementById('rule-version').textContent = `规则库 v${manifest.rules_version} · 核查基准 ${manifest.updated_at} · A/B 官方与源码实锤，C 限定实测，D 云端黑盒不可见。`;

    // Tab 2: sample software and ports, with eight buckets and a keyword search.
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

    // Tab 3: what each client can reach, from the audited surfaces.
    const surface = (id) => anthro.surfaces.find((item) => item.id === id);
    const reach = {
      desktop: '套着浏览器外壳的桌面程序：能读本机进程、hosts、设备与硬件标识。',
      web: '浏览器沙盒：拿不到进程表、hosts、硬件序列号；站点能看到出口 IP 与浏览器特征。',
      mobile: '按系统权限：曾授权的位置等；Keychain / Keystore 里的应用标识。',
      cli: '以你的系统用户权限跑本地命令；公开样本未见重探针，默认不传硬件 ID。',
    };
    const row = (cells, tag) => {
      const tr = doc.createElement('tr');
      for (const cell of cells) {
        const node = doc.createElement(tag);
        if (typeof cell === 'string') node.textContent = cell; else node.append(cell);
        tr.append(node);
      }
      return tr;
    };
    const cell = (text) => { const p = doc.createElement('p'); p.append(rich(doc, text)); return p; };
    doc.getElementById('client-table').append(
      doc.createElement('thead'),
      doc.createElement('tbody'));
      doc.querySelector('#client-table thead').append(row(['客户端', '能碰到的本机信息', '公开证实的内容〔证据〕', '现状与待核'], 'th'));
    for (const [id, label, ids] of [['desktop', 'Claude 桌面版', ['desktop']], ['web', '网页版', ['web']], ['mobile', '手机 App', ['ios', 'android']], ['cli', 'Claude Code 终端', ['cli']]]) {
      doc.querySelector('#client-table tbody').append(row([label, reach[id], cell(ids.map((i) => surface(i).evidence).join('\n')), cell(ids.map((i) => surface(i).scope_note).join('\n'))], 'td'));
    }
    doc.getElementById('client-notes').textContent = '「能碰到」是技术边界，不等于实际采集；实际发什么取决于版本、远程开关与权限设置。';
  }

  function initQuiz(doc, anthro, quadrants, qr) {
    const plans = anthro.model_pricing.plans;
    const memes = Object.fromEntries(QUADRANT_ORDER.map((key) => {
      const image = new Image();
      image.alt = `${quadrants[key]} 漫画`;
      image.src = `memes/${key}.webp`;
      return [key, image];
    }));
    const stage = doc.getElementById('quiz-stage');
    const state = { planKey: 'Ultra', usage: 'dust', env: new Set(), entries: new Set(['cli']), holder: '', appleTax: false, extraRaw: '', banned: false, region: 'SG', quoteIndex: 0 };
    let paintSeq = 0;
    const defaults = Object.entries(plans).find(([, usd]) => usd === anthro.model_pricing.default_plan_usd);
    if (defaults) state.planKey = defaults[0];
    const dialog = doc.getElementById('receipt-dialog');
    const preview = doc.getElementById('receipt-image');
    let png = '';
    const group = (title, options) => {
      const wrap = doc.createElement('div');
      wrap.className = 'quiz-block';
      const label = doc.createElement('p');
      label.className = 'kicker';
      label.textContent = title;
      const buttons = doc.createElement('div');
      buttons.className = 'quiz-options';
      buttons.setAttribute('role', 'group');
      buttons.setAttribute('aria-label', title);
      buttons.append(...options);
      wrap.append(label, buttons);
      return wrap;
    };
    const selectedEnv = () => [...ENV_TOGGLES, UNSURE_ID].filter((id) => state.env.has(id));
    const costOptions = () => ({ appleTax: state.appleTax, extraUsd: state.extraRaw, banned: state.banned, region: state.region, quoteIndex: state.quoteIndex });
    const currentModel = (withHolder) => receiptModel(plans, quadrants, state.planKey, state.usage, selectedEnv(), [...state.entries], withHolder ? state.holder : '', costOptions());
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
      const heading = doc.createElement('h3');
      heading.tabIndex = -1;
      heading.textContent = model.title;
      const chips = doc.createElement('div');
      chips.className = 'status-chips';
      const mkChip = (txt, accent) => Object.assign(doc.createElement('span'), { className: 'status-chip' + (accent ? ' is-accent' : ''), textContent: txt });
      chips.append(mkChip(model.envChip), mkChip(model.ticket, true), mkChip(model.tierName));
      const quote = doc.createElement('blockquote');
      quote.className = 'receipt-quote';
      quote.textContent = model.quote;
      const note = doc.createElement('p');
      note.className = 'receipt-note';
      note.textContent = model.note;
      const darioNote = doc.createElement('p');
      darioNote.className = 'dario-note';
      darioNote.textContent = 'Dario = Claude 母公司 Anthropic CEO。';
      const adviceBox = doc.createElement('div');
      adviceBox.className = 'advice-box';
      const adviceTitle = doc.createElement('h4');
      adviceTitle.textContent = '给你的避坑建议';
      const adviceList = doc.createElement('ul');
      for (const tip of model.advice) {
        const li = doc.createElement('li');
        li.textContent = tip;
        adviceList.append(li);
      }
      adviceBox.append(adviceTitle, adviceList);
      const ctaWrap = doc.createElement('div');
      ctaWrap.className = 'quiz-cta';
      const cta = doc.createElement('a');
      cta.className = 'btn ticket-button';
      cta.href = '#agent-copy';
      cta.textContent = '想拿带真实出口国家 + 实测账单 + 钢印的真小票？去 03 一键给 Agent ↓';
      cta.addEventListener('click', () => {
        const select = doc.getElementById('bill-plan');
        const apple = doc.getElementById('bill-apple');
        const extra = doc.getElementById('bill-extra');
        if (!select || state.planKey === 'prospect') return;
        select.value = state.planKey;
        if (apple) apple.checked = !!state.appleTax;
        if (extra) extra.value = String(cleanExtraUsd(state.extraRaw));
        select.dispatchEvent(new Event('change', { bubbles: true }));
      });
      ctaWrap.append(cta);
      const actions = doc.createElement('div');
      actions.className = 'quiz-actions';
      const download = doc.createElement('a');
      download.className = 'btn';
      download.href = png;
      download.download = 'cloudmirror-receipt.png';
      download.textContent = '下载小票图片';
      const show = doc.createElement('button');
      show.type = 'button';
      show.className = 'btn';
      show.textContent = '微信长按保存图片';
      show.addEventListener('click', () => { preview.src = png; dialog.showModal(); });
      actions.append(download, show);
      const reshuffle = doc.createElement('button');
      reshuffle.type = 'button';
      reshuffle.className = 'btn';
      reshuffle.textContent = '🎲 换一句吐槽';
      reshuffle.addEventListener('click', () => { state.quoteIndex += 1; render(); });
      const disclaimer = doc.createElement('p');
      disclaimer.className = 'small muted';
      disclaimer.textContent = DISCLAIMER;
      const holderRow = doc.createElement('div');
      holderRow.className = 'holder-row';
      const holderField = doc.createElement('label');
      holderField.className = 'holder-field';
      holderField.textContent = '小票署名（可选）';
      const holderInput = doc.createElement('input');
      holderInput.id = 'receipt-holder';
      holderInput.type = 'text';
      holderInput.maxLength = 24;
      holderInput.autocomplete = 'off';
      holderInput.placeholder = '填昵称或 @ID，仅本地出图，不上传';
      holderInput.value = state.holder;
      const holderSummary = doc.createElement('p');
      holderSummary.className = 'small';
      const updateHolder = () => {
        state.holder = sanitizeHolder(holderInput.value);
        holderSummary.textContent = currentModel(true).displayHolder;
        repaint();
      };
      holderInput.addEventListener('input', updateHolder);
      holderInput.addEventListener('compositionend', updateHolder);
      holderSummary.textContent = currentModel(true).displayHolder;
      holderField.append(holderInput);
      holderRow.append(holderField, reshuffle);
      const regionLabel = doc.createElement('p');
      regionLabel.className = 'region-label';
      regionLabel.textContent = '你在假装自己是哪国“精神居民”？';
      const regionHint = doc.createElement('p');
      regionHint.className = 'region-hint';
      regionHint.textContent = '环境清爽 = 伪装稳住了；环境显眼或已封号 = 穿帮，在 Dario 眼里你就是中国朋友';
      const regionWrap = doc.createElement('div');
      regionWrap.className = 'region-picks';
      regionWrap.setAttribute('role', 'group');
      regionWrap.setAttribute('aria-label', regionLabel.textContent);
      for (const [id, name] of REGION_PICKS) regionWrap.append(choice(name, state.region === id, () => { state.region = id; }));
      regionWrap.append(choice('不显示', state.region === 'off', () => { state.region = 'off'; }));
      side.append(heading, chips, quote, note, darioNote, adviceBox, regionLabel, regionHint, regionWrap, holderRow, holderSummary, actions, ctaWrap, disclaimer);
      const imageWrap = doc.createElement('figure');
      imageWrap.className = 'receipt-preview';
      const image = doc.createElement('img');
      image.alt = 'CLAUDE 风控体检小票';
      image.src = png;
      imageWrap.append(image);
      wrap.append(side, imageWrap);
      return wrap;
    };
    function render() {
      const selected = selectedEnv();
      const picked = [...state.entries];
      const model = currentModel(false);
      const readout = environmentReadout(anthro, selected, picked);
      const readoutBox = document.createElement('div');
      readoutBox.className = 'env-readout';
      const title = document.createElement('h4');
      title.textContent = readout.title;
      const list = document.createElement('ul');
      for (const line of readout.lines) {
        const li = document.createElement('li');
        li.textContent = line;
        list.append(li);
      }
      readoutBox.append(title, list);
      const hideUsage = state.banned || state.planKey === 'prospect';
      const entryGroup = group('① 你平时从哪些端用 Claude？（可多选）', Object.entries(ENTRIES).map(([id, item]) => choice(item.label, state.entries.has(id), () => {
        if (state.entries.has(id)) { if (state.entries.size > 1) state.entries.delete(id); }
        else state.entries.add(id);
      })));
      entryGroup.dataset.quizBlock = 'entry';
      const env = group('② 环境风控线索：以下哪些你电脑上有？（可多选，看不懂直接勾最后一项）', [
        ...ENV_TOGGLES.map((id) => choice(ENV_LABELS[id], state.env.has(id), () => { state.env.has(id) ? state.env.delete(id) : state.env.add(id); })),
        choice(UNSURE_LABEL, state.env.has(UNSURE_ID), () => { state.env.has(UNSURE_ID) ? state.env.delete(UNSURE_ID) : state.env.add(UNSURE_ID); }, { className: 'btn-unsure' }),
      ]);
      env.dataset.quizBlock = 'env';
      env.lastChild.classList.add('env');
      if (state.env.has(UNSURE_ID)) {
        const bar = doc.createElement('div');
        bar.className = 'unsure-cta';
        const desc = doc.createElement('p');
        desc.textContent = '不用懂术语：把指令贴给任意 Agent，就能自动跑只读体检，出带真实出口地区和账单的红钢印小票。';
        const barActions = doc.createElement('div');
        barActions.className = 'unsure-cta-actions';
        const copyBtn = doc.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn ticket-button';
        copyBtn.textContent = '一键复制给 Agent 替我查';
        const copyStatus = doc.createElement('span');
        copyStatus.className = 'copy-feedback';
        copyStatus.setAttribute('role', 'status');
        const copyFallback = doc.createElement('textarea');
        copyFallback.className = 'copy-text';
        copyFallback.readOnly = copyFallback.hidden = true;
        copyFallback.setAttribute('aria-label', 'Agent 指令');
        copyBtn.addEventListener('click', () => {
          const promptEl = doc.getElementById('agent-prompt');
          const text = promptEl?.value || agentPrompt('intrusive', { network: true, bill: true, planUsd: 200 });
          copy(text, copyFallback, copyStatus, true);
        });
        const jump = doc.createElement('a');
        jump.className = 'btn';
        jump.href = '#agent-copy';
        jump.textContent = '去 03 细选档位 ↓';
        barActions.append(copyBtn, jump, copyStatus);
        bar.append(desc, barActions, copyFallback);
        env.append(bar);
      }
      const note = doc.createElement('p');
      note.className = 'env-note';
      note.textContent = '勾 0–1 类已知项＝环境清爽，2 类及以上＝环境显眼；勾选「看不懂」且已知项 ≤1 时判为「环境未知」，绝不误判清爽。';
      env.append(note);
      const personal = !!(PLAN_MENU.find((item) => item.key === state.planKey) || {}).personal;
      const planButtons = PLAN_MENU.map((item) => choice(item.button, item.key === state.planKey, () => { state.planKey = item.key; }));
      const planGroup = group('③ 当前账号状态或订阅档位', planButtons);
      planGroup.dataset.quizBlock = 'plan';
      const flags = doc.createElement('div');
      flags.className = 'plan-flags';
      const bannedInput = doc.createElement('input');
      bannedInput.type = 'checkbox'; bannedInput.id = 'quiz-banned'; bannedInput.checked = state.banned;
      bannedInput.addEventListener('change', () => { state.banned = bannedInput.checked; render(); });
      const bannedLabel = doc.createElement('label');
      bannedLabel.append(bannedInput, doc.createTextNode('刚被封号（血本无归）'));
      const appleInput = doc.createElement('input');
      appleInput.type = 'checkbox'; appleInput.id = 'quiz-apple'; appleInput.checked = state.appleTax; appleInput.disabled = !personal;
      appleInput.addEventListener('change', () => { state.appleTax = appleInput.checked; render(); });
      const appleLabel = doc.createElement('label');
      appleLabel.append(appleInput, doc.createTextNode('Apple App Store 苹果税（×1.25）'));
      flags.append(bannedLabel, appleLabel);
      const extraLabel = doc.createElement('label');
      extraLabel.className = 'extra-cost';
      const extraInput = doc.createElement('input');
      extraInput.id = 'quiz-extra'; extraInput.type = 'number'; extraInput.min = '0'; extraInput.max = '5000'; extraInput.step = '1';
      extraInput.setAttribute('inputmode', 'numeric'); extraInput.setAttribute('aria-label', '额外配套月成本'); extraInput.value = state.extraRaw;
      extraInput.addEventListener('input', () => {
        state.extraRaw = extraInput.value;
        const live = currentModel(!!state.holder);
        const chips = stage.querySelectorAll('.status-chips .status-chip');
        if (chips[1]) chips[1].textContent = live.ticket;
        const liveQuote = stage.querySelector('.receipt-quote');
        if (liveQuote) liveQuote.textContent = live.quote;
        const liveNote = stage.querySelector('.receipt-note');
        if (liveNote) liveNote.textContent = live.note;
        repaint();
      });
      extraLabel.append(doc.createTextNode('每月额外配套成本（可选，+$'), extraInput, doc.createTextNode('/月）'));
      planGroup.append(flags, extraLabel);
      const usageGroup = group('④ 体感战力（决定段位与左右象限）', USAGES.map((item) => choice(item.label, !hideUsage && item.key === state.usage, () => { state.usage = item.key; }, { disabled: hideUsage })));
      usageGroup.dataset.quizBlock = 'usage';
      usageGroup.hidden = hideUsage;
      stage.replaceChildren(entryGroup, env, planGroup, usageGroup, readoutBox);
      stage.append(result());
      stage.dataset.quadrant = model.key;
      repaint();
    }
    async function repaint() {
      const seq = ++paintSeq;
      const model = currentModel(true);
      const meme = memes[model.memeKey];
      try { await meme.decode(); } catch (error) { /* Broken image: the receipt still draws with a placeholder. */ }
      if (seq !== paintSeq) return;
      const nextPng = await drawReceipt(model, quadrants, qr, meme);
      if (seq !== paintSeq) return;
      png = nextPng;
      if (dialog.open) preview.src = png;
      for (const image of stage.querySelectorAll('.receipt-preview img')) image.src = png;
      const link = stage.querySelector('.quiz-actions a');
      if (link) link.href = png;
    }
    render(false);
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
      byId('opt-bill-note').textContent = flags.bill ? `可选加餐，已勾：追加 --token-bill --plan-usd ${flags.planUsd}；只读本机 .jsonl 用量数字，不含网页/手机` : '已取消：不加账单开关（可随时再勾）';
      byId('bill-plan-note').textContent = locked ? `第三档固定开加餐 · 合计 $${cost.totalUsd}` : `合计 $${cost.totalUsd}；Team 不计苹果税`;
      byId('bill-apple-note').textContent = picked.personal ? '个人 ×1.25：$20→$25，$100→$125，$200→$250。退款找 Apple。' : 'Team 不计苹果税。';
      status.textContent = '';
    }
    for (const id of ['.profile-choices', '.opt-choices']) doc.querySelector(id).addEventListener('change', updateProfile);
    planSelect.addEventListener('change', updateProfile);
    extra.addEventListener('input', updateProfile);
    byId('copy-agent').addEventListener('click', () => copy(prompt.value, prompt, status, false));
    updateProfile();
  }

  function init() {
    const doc = document;
    const rules = window.CLOUDMIRROR_RULES;
    const anthro = rules.vendors.anthropic;
    const quadrants = anthro.buffet_quadrants;
    initAgent(doc, anthro);
    initLab(doc, anthro, rules.manifest);
    initQuiz(doc, anthro, quadrants, anthro.share_qr);
  }

  if (typeof document !== 'undefined') init();
  if (typeof module !== 'undefined' && module.exports) module.exports = { sanitizeHolder, agentPrompt, receiptModel, classifyEnvironment, environmentReadout, dictionaryEntries, computeMonthlyCost, computePowerTier, QUADRANT_ORDER, ENV_TOGGLES, DICTIONARY };
})();
