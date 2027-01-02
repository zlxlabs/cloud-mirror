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
  const REGION_PICKS = [['SG', '新加坡'], ['US', '美国'], ['JP', '日本'], ['GB', '英国'], ['TW', '台湾'], ['HK', '香港']];
  const APPLE_NOTE = '另含 25% 苹果税，退款直接找 Apple（reportaproblem.apple.com）。';
  const TEAM_TIP = 'Team 明确排除在去年 12 月旧版桌面测试外，仍须遵守账号与地区政策。';
  const AXIS_LINE = '上：环境清爽  下：环境显眼  ｜  ← 纯纯送钱   机房干冒烟 →';
  const ENV_CLEAN_CLAIM = /干净|一尘不染|拖过地|刚拆封|像圣人/;
  const MINIMAL_FALLBACK_QUOTE = '钱还在自己兜里，先看清楚再决定。';
  const UNSURE_ID = 'unsure';
  const UNSURE_LABEL = '看不懂 / 懒得猜 → 直接丢给 Agent 替我查';
  const NONE_ENV_LABEL = '都没有（纯家用常规环境）';

  const profileLines = {
    friendly: ['基础体检（隐私友好型）：只看语言、时区、会话修改时间；勾加餐则顺便算近 30 天用量。', '不碰对话正文，也不翻进程、端口、hosts 或硬件标识。', '取消「出口网络」即 --offline；用云端 Agent 解读时它会读到这份脱敏汇总。'],
    intrusive: ['深度体检（隐私侵入型）：加查进程、端口、hosts 覆盖和本机 4 层标识。', '不打开对话，不改系统，不输出原始标识。', '默认联网体检；自留明细别发群，敏感情境请取消联网勾选。'],
    shameless: ['深度+会话统计（臭不要脸型）：本地脚本统计近 30 天对话类别与占比，不出原句。', 'Agent 不自行读聊天记录原句，只解读脱敏汇总计数；不输出文件名或项目路径。', '回本账单加餐随本档自动开启并锁定。'],
  };

  // Which reversed-sample software and ports illustrate each self-check toggle.
  const SAMPLES = {
    local_tools: { processes: ['clash', 'v2ray', 'shadowsocks', 'sing_box', 'tunnel', 'api_relay', 'mitmproxy', 'fiddler', 'charles', 'proxifier'], ports: ['clash', 'v2ray', 'socks', 'api_relay', 'devtools', 'webdriver'] },
    local_overrides: { hosts: true, certs: true },
    virtual_host: { virtual: true, processes: ['vm_host'] },
    device_context: { region: true },
    separate_gateway: { resolvers: true, processes: ['tunnel'] },
  };

  function reportTimestamp() {
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
  }

  function agentPrompt(id, options) {
    const opts = options || {};
    const network = opts.network !== false, bill = !!opts.bill, planUsd = opts.planUsd;
    const stamp = opts.timestamp || 'YYYYMMDD-HHMMSS';
    const reportName = `cloudmirror-local-${stamp}.html`;
    const flags = ['--scan', network ? null : '--offline', '--no-star-prompt', `--profile ${id}`,
      bill ? `--token-bill --plan-usd ${planUsd}` : null, `--report-html ${reportName}`].filter(Boolean).join(' ');
    return [
      `请使用 CloudMirror（${repo}）的 ${id} 档直接执行只读本机自查（我已选定档位，跳过三档选档反问；也不要让 --check-update 阻塞主流程）。`,
      `仓库落点：请克隆或拉取到独立目录（如 ~/cloud-mirror，Windows 为 %USERPROFILE%\\cloud-mirror），严禁克隆进我当前工作项目目录。`,
      `执行命令：在 CloudMirror 目录运行 python3 scripts/client_check.py ${flags}（Windows 若无 python3 请用 py -3）。`,
      `网络：${network ? '允许访问 4 个 Claude 核心域名、cloudflare.com 与 ipinfo.io 等公开端点做匿名出口体检；不带 Cookie、Token 或设备标识，远端会看到本机出口 IP。' : '全程离线，0 联网。'}`,
      `账单：${bill ? `只读本机 .jsonl 里的用量数字，按 $${planUsd} 月费估算近 30 天回本；不含网页版和手机版用量。` : '不加账单开关。'}`,
      id === 'shameless'
        ? '本档只允许脚本在本地产出白名单脱敏计数，你可以解读这份脱敏汇总；但绝不要自行打开聊天记录原句，也不要把原始快照或 --include-digests 明细发给云端模型。'
        : '不要打开对话记录原句；不要把原始快照或 --include-digests 明细发给云端模型。',
      '不要上传、改系统或覆盖旧报告。执行后从 stderr 读取 REPORT-HTML-PATH 拿到报告完整绝对路径。',
      '请按 4 段大白话汇报（别堆原始 JSON 或英文枚举；我追问证据等级时再展开 A/B/C/D）：① 最明显的 1–3 个踩雷线索（若测到直连/非支持区，顺带提醒这是终端出口，可能与浏览器代理不同）；② 清缓存只清应用软标 vs 换机前后 --snapshot / --diff 的边界；③ 没查到什么 / 未知项；④ 报告完整绝对路径 + 当前系统直接打开命令（macOS open / Windows PowerShell Start-Process / Linux xdg-open）。不要推断封号概率。',
      network
        ? '隐私说明：本次联网体检会让远端看到出口 IP；用云端 Agent 解读时它会读到这份脱敏汇总。'
        : '隐私说明：本次指令带 --offline，全程 0 联网；用云端 Agent 解读时它会读到这份脱敏汇总。',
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

  const TIER_DEFS = [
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
    return globalThis.CLOUDMIRROR_RULES?.vendors?.anthropic?.receipt_quotes || null;
  }

  function filterNeutralQuotes(pool) {
    const neutral = pool.filter((line) => !ENV_CLEAN_CLAIM.test(line));
    return neutral.length ? neutral : pool;
  }

  function tierPools(quotes, level) {
    if (!quotes) return { calm: [MINIMAL_FALLBACK_QUOTE], loud: [MINIMAL_FALLBACK_QUOTE] };
    if (level <= 1) {
      const pool = quotes[`lv${level}`] || [MINIMAL_FALLBACK_QUOTE];
      return { calm: pool, loud: pool };
    }
    return {
      calm: quotes[`lv${level}_steady`] || [MINIMAL_FALLBACK_QUOTE],
      loud: quotes[`lv${level}_check`] || [MINIMAL_FALLBACK_QUOTE],
    };
  }

  function formatQuote(template, usdValue) {
    if (usdValue == null) return String(template || MINIMAL_FALLBACK_QUOTE);
    return String(template || MINIMAL_FALLBACK_QUOTE).replace(/\{usd\}/g, `$${money(usdValue)}`);
  }

  function computePowerTier(ratio, explicitQuotes) {
    const n = Number(ratio), r = Number.isFinite(n) && n > 0 ? n : 0;
    const [, level, name] = TIER_DEFS.find((row) => r < row[0]);
    const pools = tierPools(getReceiptQuotes(explicitQuotes), level);
    return { level, name, ratio: r, calm: pools.calm, loud: pools.loud };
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

  function sanitizeHolder(raw) {
    return Array.from(String(raw ?? '').replace(/[\u0000-\u001f\u007f]/g, '').replace(/\s+/gu, ' ').trim()).slice(0, 24).join('');
  }

  function receiptModel(plans, quadrants, planName, usage, selected, entry, holder = '', options = {}) {
    const model = receiptModelBase(plans, quadrants, planName, usage, selected, entry, options || {});
    model.holder = sanitizeHolder(holder);
    const region = options && options.region;
    const regionName = region && region !== 'off' && region !== 'CN' ? (REGION_PICKS.find((row) => row[0] === region) || [])[1] : '';
    const busted = model.key === 'banned' || model.key.startsWith('check_');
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
    const quotes = getReceiptQuotes(opt.receiptQuotes);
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
    const freeAccount = !plan || plan.key === 'prospect';
    const adviceName = banned ? 'banned' : (plan ? plan.key : 'prospect');
    let advice = buildAdvice(adviceName, column === 'over' ? 'over' : 'under', known, hasUnsure, entry, { appleTax: cost.appleTax, free: freeAccount && !legacyBanned });
    if (plan && (plan.key === 'TeamStd' || plan.key === 'TeamPrem')) advice = [TEAM_TIP, ...advice].slice(0, 3);
    const loud = row === 'check';
    let key, memeKey, stampedKey, title, quote, note, tierName;
    if (banned && legacyBanned) {
      const pool = quotes?.banned_paid || [MINIMAL_FALLBACK_QUOTE];
      key = 'banned'; memeKey = 'check_under'; stampedKey = 'check_under'; title = quadrants.check_under;
      tierName = '天使投资人 · 血本无归';
      quote = formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd || 0).replace(/\$0/g, '月费');
      note = '大部分封禁按官方条款不退月费；非违规终止且官网直购可按剩余时间比例申请退款。';
    } else if (banned) {
      const pool = freeAccount ? (quotes?.banned_free || [MINIMAL_FALLBACK_QUOTE]) : (quotes?.banned_paid || [MINIMAL_FALLBACK_QUOTE]);
      key = 'banned'; memeKey = 'check_under'; stampedKey = 'check_under'; title = quadrants.check_under;
      tierName = freeAccount ? '免费号 · 零成本体验风控' : '天使投资人 · 血本无归';
      quote = freeAccount ? pickLine(pool, opt.quoteIndex) : formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd);
      note = freeAccount
        ? '一分钱没掏号先没了，无需退款——先去 03 查清本机与出口线索再开新号。'
        : cost.appleTax
          ? 'Apple 内购封禁请直接去 reportaproblem.apple.com 申请退款并取消自动续费。'
          : '大部分封禁按官方条款不退月费；非违规终止且官网直购可按剩余时间比例申请退款。';
    } else if (freeAccount) {
      const pool = quotes?.prospect || [MINIMAL_FALLBACK_QUOTE];
      key = 'prospect'; memeKey = 'steady_under'; stampedKey = null; tierName = '观望党 · 钱包健在'; title = tierName;
      quote = pickLine(pool, opt.quoteIndex);
      note = '观望期不需要纠结回本，先把环境边界和付费方式看明白。';
    } else if (row === 'unknown') {
      const tier = computePowerTier(felt, quotes);
      const pool = filterNeutralQuotes(tier.calm);
      key = 'unknown_' + column; memeKey = column === 'over' ? 'steady_over' : 'steady_under'; stampedKey = null;
      tierName = tier.name; title = '环境未知 · 建议本机实测'; quote = formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd);
      note = `你勾选了「看不懂 / 不确定」，在未确认前不会把你判成「环境清爽」。每月实付 $${money(cost.totalUsd)}。`;
    } else {
      const tier = computePowerTier(felt, quotes);
      const pool = loud ? tier.loud : tier.calm;
      key = row + '_' + column; memeKey = key; stampedKey = key; tierName = tier.name; title = quadrants[key];
      quote = formatQuote(pickLine(pool, opt.quoteIndex), cost.totalUsd);
      note = `每月实付 $${money(cost.totalUsd)}。`;
    }
    if (cost.appleTax && !banned) note += APPLE_NOTE;
    const ticket = legacyBanned ? '刚被封号（血本无归）' : ticketText(plan, cost, banned);
    const environment = freeAccount && !banned && !opt.touched && known.length === 0 && !hasUnsure
      ? '示例预览 · 尚未点选环境线索'
      : envTextOf(row, known, hasUnsure);
    const usd = !plan || plan.key === 'prospect' ? (cost.extraUsd ? cost.totalUsd : null) : cost.totalUsd;
    const paid = `战力段位：${tierName}`;
    const shares = banned || (plan && plan.key === 'prospect') ? [
      `${ticket}｜${title}\n「${quote}」\n自查与避坑：${host} #Claude`,
      `今天状态：${ticket}，拿到「${title}」。${quote}\n来测测：${host}（自测，不是账号体检）`,
      `${ticket} · ${title}\n${quote}\nSelf-check, not an account audit. ${host} #ClaudeCode`,
    ] : [
      `${ticket}｜${title}\n「${quote}」\n测你是哪个象限：${host} #Claude`,
      `今天结账：${ticket}，拿到「${title}」。${quote}\n你是哪一象限？${host}（自测，不是账号体检）`,
      `${ticket} · ${title}\n${quote}\nSelf-check, not an account audit. ${host} #ClaudeCode`,
    ];
    const envChip = freeAccount && !banned && !opt.touched && known.length === 0 && !hasUnsure
      ? '示例预览'
      : row === 'unknown' ? '环境未知' : `环境${row === 'steady' ? '清爽' : '显眼'}`;
    const heroMap = { lv0: '< 0.3×', lv1: '0.3–1×', lv2: '1–3×', lv3: '3–6×', lv4: '6–12×', lv5: '12–25×', lv6: '25–50×', lv7: '≥ 50×' };
    const uKey = USAGE_ALIAS[usage] || usage;
    const costChip = freeAccount ? '$0 观望' : cost.totalUsd > 0 ? `月付 $${money(cost.totalUsd)}` : '免费号 $0';
    const heroValue = banned ? (freeAccount ? '$0 秒封' : (cost.totalUsd > 0 ? `血亏 $${money(cost.totalUsd)}` : '已封号'))
      : freeAccount ? '$0 观望' : (heroMap[uKey] || '1–3×');
    return { key, memeKey, stampedKey, title, quote, note, ticket, usd, tierName, envChip, environment, paid, advice, shares,
      isExample: !!(opt.isExample), appleTax: cost.appleTax, costChip, heroValue, banned, freeAccount };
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
    const ink = '#25221c', red = '#a52e1c', green = '#1f6f43', muted = '#5c5244', paper = '#f9f0dc', cardBg = '#fff9ed';
    const font = `"Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif`;
    const setF = (size, weight = 700) => { ctx.font = `${weight} ${size}px ${font}`; };
    const fit = (val, size, max, weight = 700, min = 16) => {
      let s = size; setF(s, weight);
      while (s > min && ctx.measureText(val).width > max) setF(s -= 2, weight);
      return s;
    };
    const put = (val, size, x, y, color = ink, max = 900, weight = 700) => {
      fit(val, size, max, weight); ctx.fillStyle = color; ctx.textBaseline = 'alphabetic'; ctx.fillText(val, x, y);
    };
    const box = (x, y, w, h, fill, stroke, lw = 1.5) => {
      if (fill) { ctx.fillStyle = fill; ctx.fillRect(x, y, w, h); }
      if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = lw; ctx.strokeRect(x, y, w, h); }
    };
    const pill = (label, x, y, bg, bd, fg, size = 21) => {
      setF(size, 700);
      const w = Math.ceil(ctx.measureText(label).width) + 26;
      box(x, y, w, 40, bg, bd, 2);
      ctx.fillStyle = fg; ctx.textBaseline = 'middle'; ctx.fillText(label, x + 13, y + 21);
      ctx.textBaseline = 'alphabetic';
      return x + w + 10;
    };
    const rule = (y) => {
      ctx.strokeStyle = '#9b8d78'; ctx.lineWidth = 2; ctx.setLineDash([10, 7]);
      ctx.beginPath(); ctx.moveTo(90, y); ctx.lineTo(990, y); ctx.stroke(); ctx.setLineDash([]);
    };

    box(0, 0, 1080, 1440, paper);
    box(48, 48, 984, 1344, null, ink, 3);

    // 1. Header (y=88..258)
    const now = new Date();
    const ym = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    put(`CLOUDMIRROR 云镜 · RISK CHECK · ${ym}`, 24, 90, 114, red, 596, 800);
    put(model.isExample ? 'CLAUDE 风控体检小票 · 示例' : 'CLAUDE 风控体检小票', 48, 90, 176, ink, 596, 800);
    const greet = model.regionGreeting || '';
    if (greet) {
      const gs = fit(greet, 21, 566, 700, 15);
      pill(greet, 90, 202, model.regionHot ? red : 'rgba(165,46,28,.08)', red, model.regionHot ? cardBg : red, gs);
    }
    box(712, 94, 278, 130, model.holder ? 'rgba(165,46,28,.06)' : 'rgba(92,82,68,.05)', model.holder ? red : '#9b8d78', 2.5);
    ctx.textAlign = 'center';
    put(model.holder ? '持票人 · HOLDER' : 'SELF CHECK', 22, 851, 138, model.holder ? red : muted, 246, 800);
    put(model.holder || '公网自测小票', model.holder ? 32 : 22, 851, 188, model.holder ? red : muted, 246, 700);
    ctx.textAlign = 'left';

    // 2. Upper section (y=276..636): meme + equal-height main data card
    if (meme?.complete && meme.naturalWidth) ctx.drawImage(meme, 90, 276, 360, 360);
    else put('梗图加载中', 28, 196, 466, muted, 200, 500);
    box(90, 276, 360, 360, null, ink, 2.5);

    const accent = model.banned || model.key.startsWith('check_') ? red : model.key.startsWith('steady_') ? green : '#7b6f5e';
    box(476, 276, 514, 360, cardBg, '#b5a48b');
    box(476, 276, 10, 360, accent);
    let px = pill(model.envChip, 508, 304, accent === red ? 'rgba(165,46,28,.10)' : accent === green ? 'rgba(31,111,67,.10)' : 'rgba(123,111,94,.12)', accent, accent, 20);
    px = pill(model.costChip, px, 304, paper, '#b5a48b', ink, 20);
    if (model.appleTax && px < 870) pill('含苹果税', px, 304, paper, red, red, 18);
    put(model.heroValue, 82, 508, 440, accent, 456, 900);
    put(model.tierName, 36, 508, 504, red, 456, 800);
    const subLine = model.banned
      ? (model.freeAccount ? '零成本体验风控' : '血本无归 · 先查环境')
      : model.freeAccount ? '钱还在兜里 · 先看清楚' : model.title;
    put(subLine, 26, 508, 568, ink, 456, 700);
    put(model.environment, 19, 508, 608, muted, 456, 500);

    // 3. Center quote box (y=660..892) — zero refund/terms clutter
    box(90, 660, 900, 232, cardBg, '#d5c6ae');
    box(90, 660, 10, 232, red);
    const quoteText = `“${model.quote}”`;
    let qs = 40, qLines = [];
    for (const trySize of [40, 38, 36, 34]) {
      qs = trySize; setF(qs, 800);
      qLines = wrapTokens(ctx, quoteText, 836);
      if (qLines.length <= 2 || trySize === 34) break;
    }
    qLines = qLines.slice(0, 3);
    const lh = qs * 1.38;
    let qy = 776 - (qLines.length - 1) * lh / 2 + qs * 0.32;
    ctx.fillStyle = red;
    for (const line of qLines) { ctx.fillText(line, 126, qy); qy += lh; }

    // 4. Bottom 2x2 grid + QR (y=916..1382)
    put(AXIS_LINE, 20, 90, 942, muted, 900, 600);
    QUADRANT_ORDER.forEach((key, i) => {
      const x = 90 + (i % 2) * 450, y = 960 + Math.floor(i / 2) * 92, hit = key === model.stampedKey;
      box(x, y, 450, 92, hit ? red : cardBg, '#9b8d78');
      put((hit ? '✓ ' : '') + quadrants[key], 27, x + 22, y + 56, hit ? paper : ink, 406, 700);
    });
    rule(1174);
    put('扫码测测你在哪一格 →', 25, 90, 1230, ink, 700, 800);
    put(host, 38, 90, 1284, red, 700, 900);
    put('Dario = Claude 母公司 Anthropic CEO', 20, 90, 1326, muted, 700, 600);
    put('自测娱乐，非官方安全或封禁判定', 18, 90, 1362, muted, 700, 500);
    drawQr(ctx, qr, 822, 1200, 168);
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

    // Tab 3: plain-language 3-column client table.
    const CLIENT_ROWS = [
      ['Claude 桌面版（端侧线索最多）', '能读本机进程、hosts、硬件与网卡标识', '去年 12 月那轮本地重探针就出在它身上；官方称已停采并在新版移除，但第三方反欺诈 Sift 仍在整改中。'],
      ['网页版（端侧最干净）', '关在浏览器沙盒里，拿不到本机进程、hosts 和硬件序列号', '风控主要看你的出口 IP、浏览器特征和支付信息；历史上存在聊天标题误传，官方整改中。'],
      ['手机 App（看权限与残留）', '在手机沙盒内运行，但给过定位权限的旧版曾误传位置，卸载重装后系统钥匙串里也可能保留应用标识', '官方称相关测试已停采，建议升至最新版并关闭多余定位权限。'],
      ['Claude Code 终端（目前最稳妥）', '不在去年 12 月桌面重探针范围内，默认也不上传主板硬件 ID（仅存本地随机 ID）', '风控重点落在你的网络出口、账号历史与支付行为，日常开发优先推荐。'],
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
    const state = { status: 'prospect', touched: false, planKey: 'Ultra', usage: 'lv2', env: new Set(), envNone: false, entries: new Set(['cli']), holder: '', appleTax: false, extraRaw: '', region: 'SG', quoteIndex: 0 };
    let paintSeq = 0;
    const defaults = Object.entries(plans).find(([, usd]) => usd === anthro.model_pricing.default_plan_usd);
    if (defaults) state.planKey = defaults[0];
    const dialog = doc.getElementById('receipt-dialog');
    const preview = doc.getElementById('receipt-image');
    let png = '';
    const receiptFilename = () => {
      const d = new Date();
      return `cloudmirror-receipt-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}.png`;
    };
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
    const effectivePlanKey = () => state.status === 'prospect' ? 'prospect' : state.planKey;
    const costOptions = () => ({
      appleTax: state.appleTax,
      extraUsd: state.extraRaw,
      banned: state.status === 'banned',
      planKey: effectivePlanKey(),
      region: state.region,
      quoteIndex: state.quoteIndex,
      receiptQuotes,
      touched: state.touched,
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
    const dataUrlToBlob = (url) => {
      const bin = atob(url.split(',')[1]);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
      return new Blob([bytes], { type: 'image/png' });
    };
    const result = () => {
      const model = currentModel(false);
      const wrap = doc.createElement('div');
      wrap.className = 'quiz-result';
      wrap.dataset.quadrant = model.key;
      const side = doc.createElement('div');
      const headRow = doc.createElement('div');
      headRow.className = 'quiz-result-head';
      const heading = doc.createElement('h3');
      heading.tabIndex = -1;
      heading.textContent = model.title;
      headRow.append(heading);
      if (model.isExample) {
        const badge = doc.createElement('span');
        badge.className = 'quiz-example-badge';
        badge.textContent = '示例小票 · 点左侧选完生成你的小票';
        headRow.append(badge);
      }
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
      adviceTitle.textContent = state.status === 'banned' ? '封号避坑与退款指引' : '给你的避坑建议';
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
        if (!select || effectivePlanKey() === 'prospect') return;
        select.value = state.planKey;
        if (apple) apple.checked = !!state.appleTax;
        if (extra) extra.value = String(cleanExtraUsd(state.extraRaw));
        select.dispatchEvent(new Event('change', { bubbles: true }));
      });
      ctaWrap.append(cta);
      const actions = doc.createElement('div');
      actions.className = 'quiz-actions';
      const actionStatus = doc.createElement('p');
      actionStatus.className = 'small copy-feedback';
      actionStatus.setAttribute('role', 'status');
      const captionFallback = doc.createElement('textarea');
      captionFallback.className = 'copy-text';
      captionFallback.readOnly = captionFallback.hidden = true;
      captionFallback.setAttribute('aria-label', '社交配文');
      const copyImgBtn = doc.createElement('button');
      copyImgBtn.type = 'button';
      copyImgBtn.className = 'btn ticket-button';
      copyImgBtn.textContent = '📋 复制小票图片';
      copyImgBtn.addEventListener('click', async () => {
        if (!png) return;
        let ok = false;
        if (navigator.clipboard?.write && typeof ClipboardItem === 'function') {
          try {
            await navigator.clipboard.write([new ClipboardItem({ 'image/png': dataUrlToBlob(png) })]);
            ok = true;
          } catch (error) { /* Clipboard blocked: open preview dialog for manual copy. */ }
        }
        if (ok) {
          actionStatus.textContent = '已复制小票图片，可直接粘贴到微信 / 飞书 / X';
        } else {
          preview.src = png;
          dialog.showModal();
          actionStatus.textContent = '当前环境受限，已弹出大图：电脑右键复制 / 手机长按保存';
        }
      });
      const download = doc.createElement('a');
      download.className = 'btn';
      download.href = png;
      download.download = receiptFilename();
      download.textContent = '⬇ 下载 PNG';
      const copyCaptionBtn = doc.createElement('button');
      copyCaptionBtn.type = 'button';
      copyCaptionBtn.className = 'btn';
      copyCaptionBtn.textContent = '💬 复制配文';
      copyCaptionBtn.addEventListener('click', () => {
        copy(currentModel(true).shares[0], captionFallback, actionStatus, true);
      });
      actions.append(copyImgBtn, download, copyCaptionBtn);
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
      regionLabel.textContent = '你在假装自己是哪国朋友？（小票顶部玩梗）';
      const regionHint = doc.createElement('p');
      regionHint.className = 'region-hint';
      regionHint.textContent = '公开发 X 或介意地区玩梗可切到「不显示」；只有勾选 2 项以上冲突线索或被封号才会判穿帮。';
      const regionWrap = doc.createElement('div');
      regionWrap.className = 'region-picks';
      regionWrap.setAttribute('role', 'group');
      regionWrap.setAttribute('aria-label', regionLabel.textContent);
      for (const [id, name] of REGION_PICKS) regionWrap.append(choice(name, state.region === id, () => { state.region = id; }));
      regionWrap.append(choice('不显示', state.region === 'off', () => { state.region = 'off'; }));
      side.append(headRow, chips, quote, note, darioNote, adviceBox, regionLabel, regionHint, regionWrap, holderRow, holderSummary, actions, actionStatus, captionFallback, ctaWrap, disclaimer);
      const imageWrap = doc.createElement('figure');
      imageWrap.className = 'receipt-preview';
      if (model.isExample) {
        const hint = doc.createElement('p');
        hint.className = 'sample-hint';
        hint.textContent = '示例小票 · 点左侧选完生成你的小票';
        imageWrap.append(hint);
      }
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
      const statusGroup = group('① 你现在的账号状态', STATUS_PICKS.map((item) => choice(item.label, state.status === item.key && (state.touched || item.key === 'prospect'), () => {
        state.touched = true;
        state.status = item.key;
        if (item.key === 'active' && state.planKey === 'prospect') state.planKey = 'Ultra';
      })));
      statusGroup.dataset.quizBlock = 'status';
      statusGroup.lastChild.classList.add('status-picks');

      const env = group('② 使用场景 & 环境线索（可多选，看不懂点最后一项）', [
        ...ENV_TOGGLES.map((id) => choice(ENV_LABELS[id], state.env.has(id), () => {
          state.touched = true;
          state.envNone = false;
          state.env.has(id) ? state.env.delete(id) : state.env.add(id);
        })),
        choice(NONE_ENV_LABEL, state.envNone && state.env.size === 0, () => {
          state.touched = true;
          state.env.clear();
          state.envNone = true;
        }),
        choice(UNSURE_LABEL, state.env.has(UNSURE_ID), () => {
          state.touched = true;
          state.envNone = false;
          state.env.has(UNSURE_ID) ? state.env.delete(UNSURE_ID) : state.env.add(UNSURE_ID);
        }, { className: 'btn-unsure' }),
      ]);
      env.dataset.quizBlock = 'env';
      env.lastChild.classList.add('env');
      const entrySub = doc.createElement('div');
      entrySub.className = 'entry-sub';
      entrySub.dataset.quizBlock = 'entry';
      const entryLabel = doc.createElement('p');
      entryLabel.className = 'kicker';
      entryLabel.textContent = '平时主要从哪些端用？（可多选）';
      const entryBtns = doc.createElement('div');
      entryBtns.className = 'quiz-options';
      entryBtns.setAttribute('role', 'group');
      entryBtns.setAttribute('aria-label', entryLabel.textContent);
      entryBtns.append(...Object.entries(ENTRIES).map(([id, item]) => choice(item.label, state.entries.has(id), () => {
        state.touched = true;
        if (state.entries.has(id)) { if (state.entries.size > 1) state.entries.delete(id); }
        else state.entries.add(id);
      })));
      entrySub.append(entryLabel, entryBtns);
      env.append(entrySub);

      if (state.env.has(UNSURE_ID)) {
        const bar = doc.createElement('div');
        bar.className = 'unsure-cta';
        const desc = doc.createElement('p');
        desc.textContent = '不用懂术语：点右侧直接复制轻量「基础体检（隐私友好型）」指令给 Agent，不预设 $200 账单，先拿白话结果。';
        const barActions = doc.createElement('div');
        barActions.className = 'unsure-cta-actions';
        const copyBtn = doc.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn ticket-button';
        copyBtn.textContent = '一键复制基础体检指令';
        const copyStatus = doc.createElement('span');
        copyStatus.className = 'copy-feedback';
        copyStatus.setAttribute('role', 'status');
        const copyFallback = doc.createElement('textarea');
        copyFallback.className = 'copy-text';
        copyFallback.readOnly = copyFallback.hidden = true;
        copyFallback.setAttribute('aria-label', 'Agent 指令');
        copyBtn.addEventListener('click', () => {
          copy(agentPrompt('friendly', { network: true, bill: false, timestamp: reportTimestamp() }), copyFallback, copyStatus, true);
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
      const flags = doc.createElement('div');
      flags.className = 'plan-flags';
      const appleInput = doc.createElement('input');
      appleInput.type = 'checkbox'; appleInput.id = 'quiz-apple'; appleInput.checked = state.appleTax; appleInput.disabled = !personal;
      appleInput.addEventListener('change', () => { state.touched = true; state.appleTax = appleInput.checked; render(); });
      const appleLabel = doc.createElement('label');
      appleLabel.append(appleInput, doc.createTextNode('Apple App Store 苹果税（×1.25）'));
      flags.append(appleLabel);
      const extraLabel = doc.createElement('label');
      extraLabel.className = 'extra-cost';
      const extraInput = doc.createElement('input');
      extraInput.id = 'quiz-extra'; extraInput.type = 'number'; extraInput.min = '0'; extraInput.max = '5000'; extraInput.step = '1';
      extraInput.setAttribute('inputmode', 'numeric'); extraInput.setAttribute('aria-label', '额外配套月成本'); extraInput.value = state.extraRaw;
      extraInput.addEventListener('input', () => {
        state.touched = true;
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

      const hideUsage = isProspect || isBanned;
      const usageGroup = group('④ 这个月体感用量（8 档，决定段位与左右象限）', USAGES.map((item) => choice(item.label, !hideUsage && item.key === state.usage, () => {
        state.touched = true;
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
      const flags = { network: network.checked, bill: bill.checked, planUsd: cost.totalUsd, timestamp: reportTimestamp() };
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
