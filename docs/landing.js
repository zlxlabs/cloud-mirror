/* Public landing only. The report has its own entry point and never loads this script. */
(function () {
  'use strict';

  const profiles = {
    friendly: ['看语言、时区和会话文件修改时间。', '不碰对话，也不翻进程、端口或硬件标识。', '指令默认离线；出口体检可另行授权，远端会看到请求 IP。'],
    intrusive: ['加查进程、端口、域名指路牌和本机标识。', '不打开对话文件，不改系统，不输出原始标识。', '指令默认离线；别把自留明细发群。'],
    shameless: ['干脆让你自己的 Agent 翻本地历史对话替风控大模型审你一遍——只让本地脚本做脱敏计数与账单。', '不给 Agent 读原句，不输出对话、文件名或项目路径。', '按需开启：用云端模型时，交给 Agent 的上下文经模型服务商处理。'],
  };
  const disclaimer = '自测梗图，未查账号或设备；Dario 后台心情谁也测不到，下顿还让不让进本店不知道。';
  const host = 'cloudmirror.zlxlabs.com';
  const repo = 'https://github.com/zlxlabs/cloud-mirror';

  function agentPrompt(id) {
    const extra = id === 'shameless'
      ? '我确认允许本地脱敏语义计数；不要自行打开聊天记录或把本机报告交给云端模型。'
      : '不要打开对话记录，不加账单开关；如需估算账单，另问我是否开启。';
    return `请从 ${repo} 取得 CloudMirror，先读 SKILL.md 和安全边界，然后用 ${id} 档替我做只读本机自查。${extra}\n在仓库运行 python3 scripts/client_check.py --scan --offline --no-star-prompt --profile ${id} --report-html cloudmirror-local.html。不要上传、改系统或覆盖文件；只告诉我报告在本机怎么打开，并区分看到了、没看到、没查成和本档未查。不要推断封号概率。`;
  }

  const scenes = [
    {
      title: '平时怎么吃？',
      choices: ['偶尔问几句，大概没吃回票价', '每天泡几小时，估计吃回本', '我睡了，Agent 没睡，吃出几倍票价'],
      quips: ['Dario 道谢：有你，打印机今天放假。', 'Dario 沉默：先不撤你的餐盘。', 'Dario 摇铃：后厨，再加一卷小票纸！'],
      fact: '用量这里靠自评；要比真实美元，得看本地使用量的 API 等值。',
      evidence: '参考价按模型与输入、输出、缓存分别计费。订阅不是 API 账单，超限与折扣不在此换算。',
    },
    {
      title: '你从哪扇门进？',
      choices: ['终端 CLI 纯黑框', '电脑桌面或网页', '手机 App'],
      quips: ['Dario：黑框进门不响铃，谁让你把厨房钥匙也交了？', 'Dario：看着一扇门，门后可是两栋楼。', 'Dario：先收好位置权限，餐厅不用送你回家。'],
      fact: '网页受浏览器隔离；桌面能碰更多系统信息；手机还有传感器；终端则要管好工具权限。',
      evidence: '12 月桌面实验不含终端 CLI。手机位置误传发生在曾授予位置权限的部分历史版本。',
    },
    {
      title: '群里说门口有 185 个摄像头？',
      choices: ['全拍了，我完了', '谣言，一个都没有', '185 是菜单；实机点了 26 项，桌面测试已停'],
      quips: ['Dario：把菜单都摆上，不等于桌上都端了。', 'Dario：没上满汉全席，不代表没上菜。', 'Dario：看来你真的看过这张菜单背面。'],
      fact: '185 是旧版代码字段，136 是离线输出，26 是一次实机点名。',
      evidence: '代码样本、离线实验和单次请求口径不同。官方称该桌面测试于 2026-12-27 停止。',
    },
    {
      title: '为了防偷窥动过手脚吗？',
      choices: ['没动，按原样用', '改 hosts 给摄像头贴胶带', '清缓存重装，试着当新客'],
      quips: ['Dario：默认菜单，请拿好。', 'Dario：胶带买了，顾客还没吃到饭。', 'Dario：换了餐盘，不是换了一家店。'],
      fact: '旧桌面测试会看域名指路牌；清应用缓存也清不了系统和硬件标识。',
      evidence: '历史 hosts 覆盖探针与本机多层标识是不同观察面；是否关联账号由服务端决定。',
    },
    {
      title: '哪天剑真落下来，手里有什么？',
      choices: ['一张付款记录', '一篇申诉小作文', '代码有备份，备用工具照常开工'],
      quips: ['Dario：小票可以留，退款可不归小票管。', 'Dario：后厨收到了，先说能复核的事实。', 'Dario：本店打烊了，你倒是照常开饭。'],
      fact: '申诉结果与退款都不能靠小票预测；备份和可替换工具能让工作少受影响。',
      evidence: '平台总体处置和申诉数字不能外推个人结果。这里不向平台提交任何信息。',
    },
  ];

  function receiptModel(plans, quadrants, planName, answers) {
    const plan = plans[planName];
    const key = (answers[3] === 0 ? 'steady' : 'check') + (answers[0] === 0 ? '_under' : '_over');
    const stories = {
      check_under: [`钱刚交，没吃几口，环境还值得核对；这 $${plan} 可能都给后厨添小票纸了。`, `我付了 $${plan} 月费，吃自助的是 Dario。`],
      steady_under: [`自报没动过手脚，但一个月才问几句：拿你的 $${plan} 补贴重度老哥。`, '保安懒得查我，老板求我多续几年。'],
      check_over: [`Agent 吃回了 $${plan}，环境却还有待核对。Dario 的剑是比喻，不是倒计时。`, '剑在头上，虾在碗里。'],
      steady_over: [`自报没动过手脚，Agent 能吃回几倍 $${plan}，后厨的小票打印机都冒烟了。`, '我续盘，Dario 续小票纸。'],
    };
    const title = quadrants[key];
    const [subtitle, quote] = stories[key];
    const ticket = `${planName} $${plan}/月`;
    return { key, title, subtitle, quote, ticket, shares: [
      `#Dario自助餐接龙  ${ticket}｜${title}\n${quote}\n下一位晒你的小票：${host} #自测梗图`,
      `今日结账：${ticket}，拿到「${title}」印章。${quote}\n你是哪一象限？${host}（自测，不是账号体检）`,
      `Dario's Token Buffet · ${ticket} · ${title}\n${quote}\nSelf-check, not an account audit. https://${host}/ #ClaudeCode`,
    ] };
  }

  function drawReceipt(model, quadrants) {
    const canvas = document.createElement('canvas');
    canvas.width = 1080;
    canvas.height = 1440;
    const ctx = canvas.getContext('2d');
    const ink = '#25221c', red = '#a52e1c', paper = '#f9f0dc';
    const text = (value, size, x, y, color = ink, max = 900) => {
      ctx.fillStyle = color;
      ctx.font = `700 ${size}px "Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif`;
      let line = '';
      for (const char of value) {
        if (line && ctx.measureText(line + char).width > max) { ctx.fillText(line, x, y); y += size * 1.45; line = ''; }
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
    text('CLOUDMIRROR / TOKEN BUFFET', 30, 90, 119, red);
    text('Dario 自助餐 · 结账小票', 61, 90, 217);
    rule(257);
    text(`入场费：${model.ticket}`, 39, 90, 328);
    text('找零：悬剑 1 把（梗）', 33, 90, 386);
    text('横：没吃回本 → 吃回本　｜　纵：待核对 → 自报没动', 27, 90, 480);
    Object.keys(quadrants).forEach((key, i) => {
      const x = 90 + i % 2 * 450, y = 508 + Math.floor(i / 2) * 106;
      if (key === model.key) { ctx.fillStyle = red; ctx.fillRect(x, y, 450, 106); }
      ctx.strokeRect(x, y, 450, 106);
      text((key === model.key ? '印 · ' : '') + quadrants[key], 30, x + 18, y + 64, key === model.key ? paper : ink, 410);
    });
    text(model.title, 65, 90, 833, red);
    text(`「${model.quote}」`, 40, 90, 927);
    text(model.subtitle, 30, 90, 1032);
    rule(1150);
    text(`你是哪一象限？ ${host}`, 36, 90, 1220);
    text(disclaimer, 25, 90, 1305, ink, 865);
    return canvas.toDataURL('image/png');
  }

  async function copy(text, area, status, hideOnSuccess) {
    let copied = false;
    if (navigator.clipboard?.writeText) {
      try { await navigator.clipboard.writeText(text); copied = true; } catch (error) { /* Permission rejected. */ }
    }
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

  function init() {
    const byId = (id) => document.getElementById(id);
    const element = (tag, text, className) => {
      const node = document.createElement(tag);
      if (text) node.textContent = text;
      if (className) node.className = className;
      return node;
    };
    const button = (label, action, className = 'btn') => {
      const node = element('button', label, className);
      node.type = 'button';
      node.addEventListener('click', action);
      return node;
    };
    const anthro = window.CLOUDMIRROR_RULES.vendors.anthropic;
    const plans = anthro.model_pricing.plans;
    const quadrants = anthro.buffet_quadrants;
    const prompt = byId('agent-prompt'), status = byId('agent-feedback');
    function updateProfile() {
      const id = document.querySelector('input[name="agent-profile"]:checked').value;
      prompt.value = agentPrompt(id);
      byId('agent-boundaries').replaceChildren(...profiles[id].map((line) => element('li', line)));
      status.textContent = '';
    }
    document.querySelector('.profile-choices').addEventListener('change', updateProfile);
    byId('copy-agent').addEventListener('click', () => copy(prompt.value, prompt, status, false));
    updateProfile();
    byId('technical-rules').replaceChildren(...anthro.rules.map((rule) => element('li',
      `${rule.id} · ${rule.title}〔证据 ${rule.evidence_level} · ${rule.probe_status}〕：${rule.plain_explanation}`)));
    byId('technical-version').textContent = `规则库 v${window.CLOUDMIRROR_RULES.manifest.rules_version} · ${anthro.model_pricing.pricing_as_of} 价格参考`;

    const stage = byId('quiz-stage');
    let planName, answers;
    function show(...children) {
      stage.replaceChildren(...children);
      if (planName) stage.querySelector('h3')?.focus();
    }
    function heading(title) {
      const node = element('h3', title);
      node.tabIndex = -1;
      return node;
    }
    function start(focus) {
      planName = null;
      answers = [];
      delete stage.dataset.quadrant;
      const options = element('div', '', 'quiz-options');
      for (const [name, usd] of Object.entries(plans)) {
        options.append(button(`${name} $${usd}/月`, () => { planName = name; next(0); }));
      }
      const title = heading('先选你的门票');
      show(element('p', '入场 / 00', 'ticket-eyebrow'), title, options);
      if (focus) title.focus();
    }
    function next(index) {
      const scene = scenes[index];
      const options = element('div', '', 'quiz-options');
      const feedback = element('div', '', 'quiz-feedback');
      feedback.setAttribute('aria-live', 'polite');
      const title = heading(scene.title);
      scene.choices.forEach((label, choice) => options.append(button(label, () => {
        answers[index] = choice;
        for (const option of options.children) option.setAttribute('aria-pressed', String(option === options.children[choice]));
        const details = element('details');
        details.append(element('summary', '看证据依据'), element('p', scene.evidence));
        feedback.replaceChildren(element('strong', scene.quips[choice]), element('p', scene.fact), details,
          button(index === scenes.length - 1 ? '结账，打印小票' : '继续 →', () => {
            if (index === scenes.length - 1) finish(); else next(index + 1);
          }, 'btn ticket-button quiz-next'));
      })));
      const ticket = `${planName} $${plans[planName]}/月`;
      show(element('p', `${ticket} · ${index + 1} / ${scenes.length}`, 'ticket-eyebrow'), title, options, feedback);
    }
    function finish() {
      const model = receiptModel(plans, quadrants, planName, answers);
      const matrix = element('div', '', 'quadrant-grid');
      for (const [key, title] of Object.entries(quadrants)) {
        const cell = element('div', (key === model.key ? '印 · ' : '') + title);
        if (key === model.key) cell.className = 'stamped';
        matrix.append(cell);
      }
      const url = drawReceipt(model, quadrants);
      const link = element('a', '下载 PNG', 'btn');
      link.href = url;
      link.download = 'dario-buffet-receipt.png';
      const preview = button('微信长按保存', () => { byId('receipt-image').src = url; byId('receipt-dialog').showModal(); });
      const area = element('textarea', '', 'copy-text');
      area.setAttribute('aria-label', '小票配文');
      area.readOnly = area.hidden = true;
      const feedback = element('p', '', 'copy-feedback');
      feedback.setAttribute('role', 'status');
      const actions = element('div', '', 'hero-links');
      actions.append(link, preview, ...['微信群接龙', '朋友圈晒小票', 'X 开发者版'].map((label, i) =>
        button(`复制${label}`, () => copy(model.shares[i], area, feedback, true))));
      show(element('p', `入场费：${model.ticket} · 找零：悬剑 1 把`, 'ticket-eyebrow'), heading(model.title),
        element('p', model.subtitle), element('blockquote', model.quote),
        element('p', '横：是否吃回票价　｜　纵：自报环境待核对 / 没动过', 'small'), matrix,
        actions, area, feedback, element('p', disclaimer, 'small muted'), button('再玩一次', () => start(true)));
      stage.dataset.quadrant = model.key;
    }
    byId('receipt-dialog').addEventListener('close', () => byId('receipt-image').removeAttribute('src'));
    start(false);
  }

  if (typeof document !== 'undefined') init();
  if (typeof module !== 'undefined' && module.exports) module.exports = { agentPrompt, receiptModel, scenes };
})();
