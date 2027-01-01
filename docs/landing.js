/* Public landing only. The report has its own entry point and never loads this script. */
(function () {
  'use strict';

  const host = 'cloudmirror.zlxlabs.com';
  const repo = 'https://github.com/zlxlabs/cloud-mirror';
  // Row-major, "clean environment on top, loud environment below; unpaid on the left, paid-off on the right".
  const QUADRANT_ORDER = ['steady_under', 'steady_over', 'check_under', 'check_over'];
  const ENV_TOGGLES = ['local_tools', 'local_overrides', 'virtual_host', 'device_context', 'separate_gateway'];
  const DISCLAIMER = '自测梗图，未查账号或设备；分组仅作娱乐，非官方阈值。';

  const profileLines = {
    friendly: ['看语言、时区和会话文件的修改时间。', '不碰对话，也不翻进程、端口、hosts 或硬件标识。', '默认离线；出口体检可另行勾选，远端会看到请求 IP。'],
    intrusive: ['加查进程、端口、hosts 覆盖和本机标识。', '不打开对话，不改系统，不输出原始标识。', '默认离线；自留明细别发群。'],
    shameless: ['让本地脚本对最近 30 天的对话做脱敏计数（类别与占比，不出原句）。', '不让 Agent 读原句；不输出对话、文件名或项目路径。', '账单开关随本档自动开启并锁定。'],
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
    const network = !!opts.network, bill = !!opts.bill, planUsd = opts.planUsd;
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
    ].join('\n');
  }

  const ENTRIES = {
    cli: { label: '终端 Claude Code', line: '终端版 Claude Code 不在 12 月桌面测试范围内；公开样本里也没见到 Umber Finch 与 Sift。' },
    desktop: { label: '电脑桌面版', line: '185 项检查就发生在旧版桌面应用里；该测试已于 2026-12-27 停采，并在对应新版移除。' },
    web: { label: '网页版', line: '网页在浏览器沙盒里，拿不到进程表、hosts 或硬件序列号；官方承认的标题误传发生在网页与桌面端，整改中。' },
    mobile: { label: '手机 App', line: '手机另有类似测试且已停采；历史版本在曾授予位置权限时可能误传位置，官方建议升级到最新版。' },
  };
  const USAGES = [
    { key: 'under', label: '偶尔用用，月费基本没用回' },
    { key: 'over', label: '天天在用，月费早就用回了' },
  ];

  function classifyEnvironment(selected) {
    return selected.length <= 1 ? 'steady' : 'check';
  }

  function environmentReadout(anthro, selected, entry) {
    const probes = anthro.probes;
    const sample = probes.process_patterns.reversed_sample;
    const ports = probes.ports.reversed_sample;
    const rules = new Map(anthro.rules.map((rule) => [rule.id, rule]));
    const toggles = new Map(anthro.simulator.toggles.map((toggle) => [toggle.id, toggle]));
    const list = (values) => values.slice(0, 6).join('、') + (values.length > 6 ? ' 等' : '');
    const lines = [];
    for (const id of selected) {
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
      lines.push(`${rule.title}〔证据 ${rule.evidence_level}〕：${rule.plain_explanation} 样本示例：${list(samples)}。`);
    }
    return {
      title: selected.length ? `点亮了 ${selected.length} 类：旧版桌面样本看过这些` : '没有勾选任何环境项',
      lines: [...lines, ENTRIES[entry].line, '以上只说明逆向样本里有什么，不代表今天仍在采集，也不等于违规。'],
    };
  }

  function receiptModel(plans, quadrants, planName, usage, selected, entry) {
    const usd = plans[planName];
    const row = classifyEnvironment(selected);
    const key = row + '_' + usage;
    const stories = {
      steady_under: [`每月 $${usd} 准时到账，Claude 基本没加班。`, '用得少、环境也清爽，Anthropic 老板最喜欢这种续费客户。'],
      steady_over: ['我按月付费，Dario 按秒心疼。', '月费稳稳用回本，环境也清爽，属于合法重度用户天花板。'],
      check_under: [`别人订阅 Claude，我纯投资 Dario。`, `每月 $${usd} 没用几回，电脑上倒有几样旧样本里显眼的项。`],
      check_over: ['封不封再说，今天的活先让 Claude 干完。', `算力是吃回 $${usd} 月费了，电脑环境比较显眼，代码记得勤备份。`],
    };
    const [quote, note] = stories[key];
    const title = quadrants[key];
    const ticket = `${planName} $${usd}/月`;
    // The receipt prints only how many categories were lit, never which ones.
    const environment = `环境${row === 'steady' ? '清爽' : '显眼'} · 命中 ${selected.length} 类`;
    const paid = usage === 'over' ? '月费已用回' : '月费没用回';
    return { key, title, quote, note, ticket, usd, environment, paid, shares: [
      `${ticket}｜${title}\n「${quote}」\n扫码测你是哪个象限：${host} #自测梗图`,
      `今天结账：${ticket}，拿到「${title}」。${quote}\n你是哪一象限？${host}（自测，不是账号体检）`,
      `${ticket} · ${title}\n${quote}\nSelf-check, not an account audit. ${host} #ClaudeCode`,
    ] };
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
      let line = '';
      for (const char of value) {
        if (line && ctx.measureText(line + char).width > max) { ctx.fillText(line, x, y); y += size * 1.4; line = ''; }
        line += char;
      }
      ctx.fillText(line, x, y);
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
    text('CLOUDMIRROR 云镜 · SUBSCRIPTION CHECK', 28, 90, 125, red);
    text('CLAUDE 订阅体检小票', 58, 90, 212);
    rule(250);
    if (meme?.complete && meme.naturalWidth) ctx.drawImage(meme, 90, 290, 360, 360);
    else { ctx.strokeRect(90, 290, 360, 360); text('梗图加载中', 30, 270, 478, ink, 200, 400); }
    text(`套餐：${model.ticket}`, 34, 490, 350, ink, 500);
    text(`回本：${model.paid}`, 34, 490, 406, ink, 500);
    text(model.environment, 34, 490, 462, ink, 500);
    text(model.title, model.title.length > 8 ? 48 : 56, 490, 580, red, 500);
    rule(700);
    text(`「${model.quote}」`, 44, 90, 775, red);
    text(model.note, 28, 90, 845, ink, 900, 500);
    text('上：环境清爽　下：环境显眼　｜　左：没吃回月费　右：吃回月费', 26, 90, 920, ink, 900, 500);
    QUADRANT_ORDER.forEach((key, i) => {
      const x = 90 + i % 2 * 450, y = 955 + Math.floor(i / 2) * 112, hit = key === model.key;
      if (hit) { ctx.fillStyle = red; ctx.fillRect(x, y, 450, 112); }
      ctx.strokeRect(x, y, 450, 112);
      text((hit ? '印 · ' : '') + quadrants[key], 32, x + 18, y + 70, hit ? paper : ink, 414);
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

  // Everyday situations that light the same rule without anything being wrong.
  const NORMAL_CASES = {
    R1: '公司内网代理、本机开发服务器、Charles 抓包、Docker 的端口，都是常见进程与端口。',
    R2: '企业根证书、开发者给测试站改 hosts、装过抓包工具的调试迹象，都有正当用途。',
    R3: '家里人共用一台电脑、办公室多台机器共用一个网关，自然留下同一个标识。',
    R4: '租云机开发、本地跑容器、企业批量激活，都是常见的虚拟化与托管环境。',
    R5: '出差、留学或二手电脑，语言、地区和时区本来就可能不一致；台式机没有电池也正常。',
    R6: '用公共 DNS、公司网关、内网解析器，客户端配置与服务端看到的出口本来就可能不同。',
    SIFT: '只是用网页版聊过天、在手机上授予过定位权限，并不需要做错什么就会被卷入误传。',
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
      const head = doc.createElement('h3');
      head.append(doc.createElement('span'), doc.createTextNode(rule.title));
      head.firstChild.className = 'rule-id';
      head.firstChild.textContent = rule.id;
      const plain = doc.createElement('p');
      plain.textContent = rule.plain_explanation;
      const normal = doc.createElement('p');
      normal.className = 'normal';
      normal.append(doc.createElement('b'), doc.createTextNode(NORMAL_CASES[rule.id]));
      normal.firstChild.textContent = '正常反例：';
      const meta = doc.createElement('p');
      meta.className = 'small muted';
      meta.textContent = `${evidence(rule.evidence_level)} · 逆向样本能力，桌面测试已停 · ${rule.scope_note}`;
      card.append(head, plain, normal, meta);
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
        tag.className = 'sample' + (entry.local ? ' is-local' : '');
        tag.textContent = entry.local ? '本地扩展' : '样本';
        head.append(doc.createTextNode(entry.name), tag);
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

    // Tab 4: event timeline with evidence grades and the original report link.
    const list = doc.getElementById('timeline');
    list.replaceChildren(...anthro.timeline.map((event) => {
      const item = doc.createElement('li');
      item.dataset.event = event.id;
      const time = doc.createElement('time');
      time.textContent = event.date;
      const body = doc.createElement('p');
      body.append(rich(doc, event.summary));
      const grades = doc.createElement('p');
      grades.className = 'small muted';
      grades.textContent = '证据 ' + event.evidence_levels.join(' / ');
      item.append(time, body, grades);
      return item;
    }));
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
    const state = { plan: Object.keys(plans)[0], usage: 'under', env: new Set(), entry: 'cli' };
    const defaults = Object.entries(plans).find(([, usd]) => usd === anthro.model_pricing.default_plan_usd);
    if (defaults) state.plan = defaults[0];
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
    const choice = (text, isOn, pick) => {
      const node = doc.createElement('button');
      node.type = 'button';
      node.className = 'btn';
      node.textContent = text;
      node.setAttribute('aria-pressed', String(isOn));
      node.addEventListener('click', () => { pick(); render(); });
      return node;
    };
    const result = () => {
      const selected = ENV_TOGGLES.filter((id) => state.env.has(id));
      const model = receiptModel(plans, quadrants, state.plan, state.usage, selected, state.entry);
      const wrap = doc.createElement('div');
      wrap.className = 'quiz-result';
      wrap.dataset.quadrant = model.key;
      const copyArea = doc.createElement('textarea');
      copyArea.className = 'copy-text';
      copyArea.readOnly = copyArea.hidden = true;
      copyArea.setAttribute('aria-label', '小票配文');
      const feedback = doc.createElement('p');
      feedback.className = 'copy-feedback';
      feedback.setAttribute('role', 'status');
      const side = doc.createElement('div');
      const meme = doc.createElement('img');
      meme.className = 'meme-thumb';
      meme.src = memes[model.key].src;
      meme.alt = `${model.title}：原创 Dario 漫画`;
      const heading = doc.createElement('h3');
      heading.tabIndex = -1;
      heading.textContent = model.title;
      const ticket = doc.createElement('p');
      ticket.className = 'ticket-eyebrow';
      ticket.textContent = `${model.ticket} · ${model.paid} · ${model.environment}`;
      const quote = doc.createElement('blockquote');
      quote.textContent = model.quote;
      const note = doc.createElement('p');
      note.textContent = model.note;
      const matrix = doc.createElement('div');
      matrix.className = 'quadrant-grid';
      const axis = (text) => Object.assign(doc.createElement('div'), { className: 'axis', textContent: text });
      const axisLeft = axis('左：没吃回月费 →');
      const axisRight = axis('← 右：吃回月费');
      matrix.append(axisLeft, axisRight);
      for (const key of QUADRANT_ORDER) {
        const cell = doc.createElement('div');
        cell.textContent = (key === model.key ? '印 · ' : '') + quadrants[key];
        if (key === model.key) cell.className = 'stamped';
        matrix.append(cell);
      }
      const axisBottom = axis('上两格：环境清爽 · 下两格：环境显眼');
      axisBottom.className = 'axis axis-row';
      matrix.append(axisBottom);
      const actions = doc.createElement('div');
      actions.className = 'quiz-actions';
      const download = doc.createElement('a');
      download.className = 'btn';
      download.href = png;
      download.download = 'cloudmirror-receipt.png';
      download.textContent = '下载 1080×1440 PNG';
      const show = doc.createElement('button');
      show.type = 'button';
      show.className = 'btn';
      show.textContent = '微信长按保存';
      show.addEventListener('click', () => { preview.src = png; dialog.showModal(); });
      actions.append(download, show, ...['复制群聊配文', '复制朋友圈文案', '复制 X 文案'].map((label, i) => {
        const node = doc.createElement('button');
        node.type = 'button';
        node.className = 'btn';
        node.textContent = label;
        node.addEventListener('click', () => copy(model.shares[i], copyArea, feedback, true));
        return node;
      }));
      const disclaimer = doc.createElement('p');
      disclaimer.className = 'small muted';
      disclaimer.textContent = DISCLAIMER;
      side.append(meme, heading, ticket, quote, note, matrix, actions, disclaimer);
      const imageWrap = doc.createElement('figure');
      imageWrap.className = 'receipt-preview';
      const image = doc.createElement('img');
      image.alt = 'CLAUDE 订阅体检小票';
      image.src = png;
      imageWrap.append(image);
      wrap.append(side, imageWrap, copyArea, feedback);
      return wrap;
    };
    function render() {
      const selected = ENV_TOGGLES.filter((id) => state.env.has(id));
      const model = receiptModel(plans, quadrants, state.plan, state.usage, selected, state.entry);
      const readout = environmentReadout(anthro, selected, state.entry);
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
      const env = group('环境：以下哪些你电脑上有？（可多选，0 项也算）', ENV_TOGGLES.map((id) => {
        const toggle = anthro.simulator.toggles.find((item) => item.id === id);
        return choice(toggle.label, state.env.has(id), () => { state.env.has(id) ? state.env.delete(id) : state.env.add(id); });
      }));
      env.lastChild.classList.add('env');
      const note = document.createElement('p');
      note.className = 'env-note';
      note.textContent = '勾 0–1 类＝环境清爽，2 类及以上＝环境显眼。只是娱乐分组，不是官方阈值；「设备标识每台电脑都有」单列，不计入勾选数。';
      env.append(note);
      stage.replaceChildren(
        group('套餐', Object.entries(plans).map(([name, usd]) => choice(`${name} $${usd}/月`, name === state.plan, () => { state.plan = name; }))),
        group('用量体感', USAGES.map((item) => choice(item.label, item.key === state.usage, () => { state.usage = item.key; }))),
        group('你主要从哪里用 Claude？', Object.entries(ENTRIES).map(([id, item]) => choice(item.label, id === state.entry, () => { state.entry = id; }))),
        env, readoutBox);
      stage.append(result());
      stage.dataset.quadrant = model.key;
      repaint();
    }
    async function repaint() {
      const model = receiptModel(plans, quadrants, state.plan, state.usage, ENV_TOGGLES.filter((id) => state.env.has(id)), state.entry);
      const meme = memes[model.key];
      try { await meme.decode(); } catch (error) { /* Broken image: the receipt still draws with a placeholder. */ }
      if (stage.dataset.quadrant !== model.key) return;
      png = await drawReceipt(model, quadrants, qr, meme);
      for (const image of stage.querySelectorAll('.receipt-preview img')) image.src = png;
      const link = stage.querySelector('.quiz-actions a');
      if (link) link.href = png;
    }
    render(false);
    return state;
  }

  function initAgent(doc, anthro) {
    const byId = (id) => doc.getElementById(id);
    const plans = anthro.model_pricing.plans;
    const prompt = byId('agent-prompt'), status = byId('agent-feedback');
    const network = byId('opt-network'), bill = byId('opt-bill'), planSelect = byId('bill-plan');
    const el = (tag, text, className) => {
      const node = doc.createElement(tag);
      if (text) node.textContent = text;
      if (className) node.className = className;
      return node;
    };
    for (const [name, usd] of Object.entries(plans)) {
      const option = doc.createElement('option');
      option.value = String(usd);
      option.textContent = `${name} $${usd}/月`;
      planSelect.append(option);
    }
    planSelect.value = String(anthro.model_pricing.default_plan_usd);
    function updateProfile() {
      const id = doc.querySelector('input[name="agent-profile"]:checked').value;
      const locked = id === 'shameless';
      if (locked) bill.checked = true;
      bill.disabled = locked;
      const flags = { network: network.checked, bill: bill.checked, planUsd: Number(planSelect.value) };
      prompt.value = agentPrompt(id, flags);
      byId('agent-boundaries').replaceChildren(...profileLines[id].map((line) => el('li', line)));
      byId('opt-network-note').textContent = flags.network ? '已勾：去掉 --offline，访问 5 个公开端点；远端会看到你的出口 IP' : '默认不勾：指令带 --offline，全程 0 联网';
      byId('opt-bill-note').textContent = flags.bill ? `已勾：追加 --token-bill --plan-usd ${flags.planUsd}；只读本机 .jsonl 用量数字，不含网页/手机` : '默认不勾：不加账单开关';
      byId('bill-plan-note').textContent = locked ? '第三档固定开启账单' : '随账单开关一起生效';
      status.textContent = '';
    }
    for (const id of ['.profile-choices', '.opt-choices']) doc.querySelector(id).addEventListener('change', updateProfile);
    planSelect.addEventListener('change', updateProfile);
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
  if (typeof module !== 'undefined' && module.exports) module.exports = { agentPrompt, receiptModel, classifyEnvironment, environmentReadout, dictionaryEntries, QUADRANT_ORDER, ENV_TOGGLES, DICTIONARY };
})();
