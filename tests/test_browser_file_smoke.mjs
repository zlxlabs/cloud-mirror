// Required browser smoke: node --test tests/test_browser_file_smoke.mjs
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter, on, once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const fileUrl = (file) => pathToFileURL(file).href;

// Use Chrome's NUL-delimited CDP pipe; no listening socket or browser driver package.
function chromeSession(bin, profile, signal) {
  const events = new EventEmitter();
  const chrome = spawn(bin, [
    '--headless=new', '--no-first-run', '--disable-background-networking', '--disable-component-update',
    '--disable-sync', '--allow-file-access-from-files', '--remote-debugging-pipe', `--user-data-dir=${profile}`, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'], signal });
  let lastId = 0;
  let sessionId;
  let stderr = '';
  let partial = '';
  const pending = new Map();
  const closed = new Promise((resolve) => chrome.once('close', resolve));
  const rejectPending = (error) => {
    for (const { reject } of pending.values()) reject(error);
    pending.clear();
  };
  chrome.on('error', rejectPending);
  chrome.stdio[3].on('error', rejectPending);
  chrome.stderr.setEncoding('utf8').on('data', (chunk) => { stderr = (stderr + chunk).slice(-4096); });
  chrome.on('close', (code, reason) => rejectPending(new Error(`Chrome exited (${code ?? reason}): ${stderr}`)));
  chrome.stdio[4].setEncoding('utf8').on('data', (chunk) => {
    const frames = (partial + chunk).split('\0');
    partial = frames.pop();
    for (const frame of frames) {
      const msg = JSON.parse(frame);
      if (msg.id) {
        const command = pending.get(msg.id);
        if (!command) continue;
        pending.delete(msg.id);
        if (msg.error) command.reject(new Error(`${command.method}: ${msg.error.message}`));
        else command.resolve(msg.result);
      } else if (!msg.sessionId || msg.sessionId === sessionId) {
        events.emit(msg.method, msg.params);
      }
    }
  });
  const send = (method, params) => new Promise((resolve, reject) => {
    const id = ++lastId;
    pending.set(id, { method, resolve, reject });
    chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
  return {
    events, send,
    attach: async () => {
      const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
      ({ sessionId } = await send('Target.attachToTarget', { targetId, flatten: true }));
    },
    dispose: async () => { chrome.kill(); await closed; },
  };
}

test('BROWSER-FILE-SMOKE-FAILED: real CLI reports and docs render and export offline', { timeout: 120_000 }, async (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'cloudmirror-file-smoke-'));
  const scanPath = path.join(dir, 'scan.html');
  const networkPath = path.join(dir, 'network.html');
  const intrusivePath = path.join(dir, 'intrusive.html');
  const shamelessPath = path.join(dir, 'shameless.html');
  const projectsDir = path.join(dir, '.claude', 'projects');
  const diffPath = path.join(dir, 'local-diff.html');
  const snapshotPath = path.join(dir, 'before.json');
  const jsonPath = path.join(dir, 'scan.json');
  const docsUrl = fileUrl(path.join(ROOT, 'docs/report.html'));
  const publicUrl = fileUrl(path.join(ROOT, 'docs/index.html'));
  const guideUrl = fileUrl(path.join(ROOT, 'docs/guide/index.html'));
  const assertCleanBodyText = (text, label) => {
    assert.doesNotMatch(text, /(?:^|[\s,.;:!?()（）【】、，。；：|·])(?:null|undefined|NaN)(?:$|[\s,.;:!?()（）【】、，。；：|·])|\[object Object\]/,
      `${label} leaks literal null/undefined/NaN/[object Object]`);
  };
  const landingAnalytics = 'https://a7s.ai/js/a7s-privacy.js';
  const rawId = 'CANARY-CLOUDMIRROR-BROWSER';
  const digest = createHash('sha256').update(rawId).digest('hex').slice(0, 16);
  const proxyCanary = 'http://canaryuser:canarypass@proxy.example:8080';
  const transcriptCanaries = ['CANARY_SECRET_PROMPT_TEXT', 'CANARY-PROJECT-DIR', 'CANARY-TRANSCRIPT.jsonl', 'CANARY_MATCHED_TERM',
    '198.51.100.77', '这是中文注释'];
  const canaries = [rawId, '/private/canary-browser', 'CANARYHOST', '203.0.113.77', digest, '</script><img onerror=alert(1)>',
    '198.51.100.42', '2001:db8::42', proxyCanary, 'canaryuser', 'canarypass', 'RAW_CANARY_ORG', ...transcriptCanaries];
  const noCanaries = (text) => {
    for (const value of canaries) assert.ok(!text.includes(value), `browser payload leaks ${value}`);
  };
  const cliOptions = {
    encoding: 'utf8', timeout: 20_000,
    env: { ...process.env, HOME: dir, CLAUDE_CONFIG_DIR: path.join(dir, '.claude') },
    stdio: ['ignore', 'pipe', 'pipe'],
  };
  const cliPath = path.join(ROOT, 'scripts/client_check.py');
  const cli = (...args) => execFileSync('python3', [cliPath, ...args], cliOptions);

  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(path.join(dir, '.claude.json'), JSON.stringify({ userID: rawId }));
  const stdout = cli('--scan', '--offline', '--report-html', scanPath);
  const scan = JSON.parse(stdout);
  assert.equal(scan.profile, 'friendly');
  assert.equal(scan.semantic_exposure, undefined);
  writeFileSync(jsonPath, stdout);
  noCanaries(readFileSync(scanPath, 'utf8'));
  assert.equal(JSON.parse(cli('--scan', '--offline', '--profile', 'intrusive', '--report-html', intrusivePath)).profile, 'intrusive');
  const projectDir = path.join(projectsDir, transcriptCanaries[1]);
  mkdirSync(projectDir, { recursive: true });
  const now = new Date(Date.now() - 1000).toISOString();
  const assistantRow = { type: 'assistant', timestamp: now, requestId: 'r1',
    message: { id: 'm1', model: 'claude-sonnet-5', role: 'assistant', content: transcriptCanaries[0], usage: { output_tokens: 18_000_000 } } };
  writeFileSync(path.join(projectDir, transcriptCanaries[2]), [
    { type: 'user', message: { role: 'user', content: `部署到阿里云 ${transcriptCanaries[0]} </script><img onerror=alert(1)> ${transcriptCanaries[4]}` } },
    assistantRow,
    { type: 'user', message: { role: 'user', content: [{ type: 'text', text: `// ${transcriptCanaries[5]}` }] } },
    { type: 'user', message: { role: 'user', content: 'plain english' } },
    'not json',
  ].map((record) => (typeof record === 'string' ? record : JSON.stringify(record))).join('\n') + '\n');
  writeFileSync(path.join(projectDir, 'broken.jsonl'), Buffer.from([0xff, 0xfe, 0x00, 0x62]));
  const shamelessStdout = execFileSync('python3', [cliPath, '--scan', '--offline', '--profile', 'shameless', '--claude-dir', projectsDir,
    '--report-html', shamelessPath], cliOptions);
  const shameless = JSON.parse(shamelessStdout);
  assert.equal(shameless.semantic_exposure.sampled_user_messages, 3);
  assert.equal(shameless.semantic_exposure.category_hits.cn_dev_cloud_ecosystem, 1);
  assert.equal(shameless.semantic_exposure.category_hits.cjk_code_comments, 1);
  assert.equal(shameless.semantic_exposure.read_errors, 2);
  assert.equal(shameless.token_bill.estimated_api_usd, 180);
  assert.equal(shameless.token_bill.plan_usd, 200);
  assert.equal(shameless.token_bill.read_errors, 2);
  noCanaries(shamelessStdout);
  noCanaries(readFileSync(shamelessPath, 'utf8').replace(/阿里云/g, ''));
  const customPlanPath = path.join(dir, 'custom290.html');
  const custom25Path = path.join(dir, 'custom25.html');
  const billingProjects = path.join(dir, 'bill-only');
  mkdirSync(path.join(billingProjects, 'project'), { recursive: true });
  writeFileSync(path.join(billingProjects, 'project', 'usage.jsonl'), JSON.stringify(assistantRow) + '\n');
  const custom290Run = execFileSync('python3', [cliPath, '--scan', '--offline', '--token-bill', '--plan-usd', '290',
    '--claude-dir', billingProjects, '--report-html', customPlanPath], { ...cliOptions, encoding: 'utf8' });
  const custom290 = JSON.parse(custom290Run);
  assert.equal(custom290.token_bill.plan_usd, 290);
  const custom25Run = execFileSync('python3', [cliPath, '--scan', '--offline', '--token-bill', '--plan-usd', '25',
    '--claude-dir', billingProjects, '--report-html', custom25Path], { ...cliOptions, encoding: 'utf8' });
  assert.equal(JSON.parse(custom25Run).token_bill.plan_usd, 25);
  const networkStdout = execFileSync('python3', ['-c', `
import os, runpy, socket, sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(sys.argv[1]).parent))
from cloudmirror import engine

def deny_socket(event, _):
    if event.startswith('socket.') and event != 'socket.gethostname':
        raise AssertionError(event)

sys.addaudithook(deny_socket)
for key in list(os.environ):
    if key.lower().endswith('_proxy'):
        del os.environ[key]
os.environ['HTTPS_PROXY'] = sys.argv.pop(2)

def reply(host, path, proxy=None, family=socket.AF_UNSPEC, **kwargs):
    if host == 'ipinfo.io':
        return 200, b'{"ip":"198.51.100.42","country":"CN","org":"AS16509 RAW_CANARY_ORG","timezone":"Asia/Shanghai"}'
    if path == '/':
        return (401 if host == 'api.anthropic.com' else 200), b''
    assert path == '/cdn-cgi/trace'
    return 200, b'loc=CN\\ncolo=HKG\\nip=198.51.100.42' if proxy else b'loc=JP\\ncolo=NRT\\nip=2001:db8::42'

engine._network_request = reply
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
`, cliPath, proxyCanary, '--scan', '--network', '--token-bill', '--claude-dir', billingProjects, '--report-html', networkPath], cliOptions);
  const networkReport = JSON.parse(networkStdout);
  assert.equal(networkReport.token_bill.estimated_api_usd, 180);
  assert.equal(networkReport.token_bill.roi_multiple, 0.9);
  assert.equal(networkReport.network_quality.region_support, 'unsupported');
  assert.equal(networkReport.network_quality.dual_stack_consistency, 'country_mismatch');
  assert.equal(networkReport.network_quality.proxy_route_consistency, 'proxied_split_country');
  assert.equal(networkReport.network_quality.network_type_hint, 'hosting_datacenter');
  noCanaries(networkStdout);
  noCanaries(readFileSync(networkPath, 'utf8'));
  cli('--snapshot', snapshotPath);
  const local = JSON.parse(cli('--diff', snapshotPath, '--report-html', diffPath, '--include-digests'));
  assert.equal(local.local_digests.claude_json_user_id.before_digest, digest);

  const browser = chromeSession(process.env.CHROME_BIN || 'google-chrome', path.join(dir, 'profile'), t.signal);
  try {
    await browser.attach();
    const { send, events } = browser;
    const errors = [];
    const requests = [];
    events.on('Runtime.consoleAPICalled', (event) => { if (event.type === 'error') errors.push(event.type); });
    events.on('Runtime.exceptionThrown', ({ exceptionDetails }) => errors.push(exceptionDetails.exception?.description || exceptionDetails.text));
    events.on('Log.entryAdded', ({ entry }) => { if (entry.level === 'error') errors.push(entry.text); });
    events.on('Audits.issueAdded', ({ issue }) => {
      if (issue.code === 'ContentSecurityPolicyIssue') errors.push(issue.code);
    });
    events.on('Network.requestWillBeSent', ({ request }) => requests.push(request.url));
    await Promise.all(['Page', 'Runtime', 'Log', 'Audits', 'Network', 'DOM'].map((domain) => send(`${domain}.enable`)));
    await send('Network.setBlockedURLs', { urls: ['http://*', 'https://*'] });
    await send('Page.addScriptToEvaluateOnNewDocument', { source: `
      window.cspViolations = [];
      addEventListener('securitypolicyviolation', (event) => window.cspViolations.push(event.violatedDirective));
      window.cardText = [];
      window.cardFonts = [];
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
        writeText(text) {
          window.copiedMarkdown = text;
          return Promise.resolve();
        },
        write(items) {
          window.copiedImageItems = items.length;
          return Promise.resolve();
        },
      } });
      const fillText = CanvasRenderingContext2D.prototype.fillText;
      CanvasRenderingContext2D.prototype.fillText = function (text, ...args) {
        window.cardText.push(text);
        window.cardFonts.push([text, this.font]);
        return fillText.call(this, text, ...args);
      };
      const drawImage = CanvasRenderingContext2D.prototype.drawImage;
      window.drawnImages = [];
      CanvasRenderingContext2D.prototype.drawImage = function (image, ...args) {
        window.drawnImages.push([image.currentSrc || image.src, image.naturalWidth, ...args]);
        return drawImage.call(this, image, ...args);
      };
    ` });
    const js = async (expression) => {
      const evaluated = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      assert.equal(evaluated.exceptionDetails, undefined, evaluated.exceptionDetails?.exception?.description);
      return evaluated.result.value;
    };
    const open = async (url) => {
      requests.length = 0;
      const loaded = once(events, 'Page.loadEventFired', { signal: t.signal });
      const nav = await send('Page.navigate', { url });
      assert.equal(nav.errorText, undefined);
      await loaded;
    };
    const noUnexpectedRequests = (...allowed) => {
      assert.ok(requests.includes(allowed[0]), 'CDP observed the main file');
      assert.deepEqual(requests.filter((url) => !allowed.includes(url) && !/^(data|blob):/.test(url)), []);
    };
    const activeView = () => js(`document.querySelector('.view.is-active')?.id`);
    const reportHeading = () => js(`document.querySelector('.report-head h2')?.textContent`);
    const waitForCard = `new Promise(resolve => {
      const observer = new MutationObserver(() => {
        if (document.querySelector('.share-card')) { observer.disconnect(); resolve(true); }
      });
      observer.observe(document.querySelector('#report'), { childList: true, subtree: true });
    })`;

    await open(fileUrl(scanPath));
    assert.equal(await activeView(), 'report');
    assert.equal(await js('location.hash'), '#report');
    assert.equal(await reportHeading(), '本机体检单');
    assert.equal(await js(`document.querySelectorAll('.network-qc').length`), 0);
    assert.match(await js(`document.querySelector('.share-card').innerText`), /CLAUDE 风控体检小票 · 本机实测版[\s\S]*LOCAL VERIFIED[\s\S]*风控环境状态：资料不足/);
    assert.equal(await js(`document.querySelector('.technical').open`), false);
    assert.match(await js(`document.querySelector('.technical > summary').textContent`), /为什么这样判 & 设备指纹明细/);
    assert.equal(await js(`document.querySelector('.bill-panel').hidden`), true, 'no-bill scan hides cost panel');
    assert.deepEqual(await js(`[...document.querySelectorAll('.mode-switch [role=radio]')].map(b => b.dataset.mode)`), ['risk', 'manual'], 'no-bill scan hides local bill mode');
    assert.equal(await js(`document.querySelector('#local-show-bill')`), null, 'no-bill scan drops legacy overlay checkbox');
    assert.equal(await js(`document.querySelector('.bill-panel').textContent.includes('null')`), false, 'bill panel never renders literal null');
    assert.deepEqual(await js(`Array.from(document.querySelectorAll('.technical .badge-version'), node => node.textContent)`),
      [`工具 ${scan.tool_version}`, `规则库 ${scan.rules_version}`]);
    assert.equal(await js(`document.querySelector('#digest-banner').hidden`), true);
    assert.equal(await js(`document.querySelector('.badge-profile').textContent`), '档位：隐私友好型');
    assert.equal(await js(`document.querySelectorAll('.semantic').length`), 0);
    await js(`document.querySelector('.technical').open = true`);
    const scanTech = await js(`(() => {
      const t = document.querySelector('.technical');
      const text = t.innerText;
      const missingBadge = t.querySelector('.badge-state.state-missing');
      const missingColor = missingBadge ? getComputedStyle(missingBadge).color : '';
      const actions = t.querySelector('.tech-details-actions');
      const anchors = t.querySelector('.anchor-layers');
      return {
        text,
        missingColor,
        signalBeforeAnchors: text.indexOf('风控观察线索') < text.indexOf('设备身份指纹（不是风险信号'),
        qBeforeSignal: text.indexOf('对照长文 6 类风控问题') < text.indexOf('风控观察线索'),
        qCards: t.querySelectorAll('.q-card').length,
        qRiskTags: [...t.querySelectorAll('.q-tag')].filter((n) => n.textContent === '风控观察信号').length,
        qIdTags: [...t.querySelectorAll('.q-tag')].filter((n) => n.textContent === '设备身份标识 · 非风控告警').length,
        qText: t.querySelector('.q-grid')?.innerText || '',
        actionsAfterAnchors: !!(anchors && actions && (anchors.compareDocumentPosition(actions) & Node.DOCUMENT_POSITION_FOLLOWING)),
        hasCodeAnchorId: t.querySelectorAll('code.anchor-id').length,
        rulesRefClosed: t.querySelector('.rules-ref')?.open === false,
      };
    })()`);
    assert.equal(scanTech.qBeforeSignal, true, '6-question overview appears at the very top of technical details');
    assert.deepEqual([scanTech.qCards, scanTech.qRiskTags, scanTech.qIdTags], [6, 5, 1], '6 questions distinguish 5 risk signals and 1 device identity');
    assert.match(scanTech.qText, /1\. 你电脑上到底跑着些什么[\s\S]*2\. 你有没有动过它要访问的域名[\s\S]*3\. 换了账号，它还能认出这台电脑吗[\s\S]*4\. 这台电脑是自己买的，还是机房批量开的[\s\S]*5\. 系统改成了英文，机器最初是什么样[\s\S]*6\. 这台电脑用了多久，背后是真人在操作还是自动化脚本/);
    assert.match(scanTech.qText, /两个账号[\s\S]*封号后/);
    assert.doesNotMatch(scanTech.qText, /country_mismatch|proxied_split_country|hosting_datacenter|offset_diff|uncollected|unsupported/);
    assert.equal(scanTech.signalBeforeAnchors, true, 'risk signals appear before device identity fingerprints');
    assert.equal(scanTech.actionsAfterAnchors, true, 'detail export toolbar sits below anchors');
    assert.equal(scanTech.hasCodeAnchorId, 0, 'anchor ids are no longer loud code blocks');
    assert.equal(scanTech.rulesRefClosed, true, 'rules reference folds under secondary details');
    assert.notEqual(scanTech.missingColor, 'rgb(180, 35, 24)', 'missing/uncollected badge uses neutral gray, not red');
    assert.match(scanTech.text, /本次离线扫描，未测网络出口/);
    assert.match(scanTech.text, /两个账号[\s\S]*封号后/);
    assert.doesNotMatch(scanTech.text, /仅描述本地可读取状态|yetone\/magpie/);
    assertCleanBodyText(await js(`document.body.innerText`), 'scan (friendly offline)');
    assert.equal(await js(`document.querySelectorAll('.rhythm .bar').length`), 0, 'no projects directory: no histogram');
    assert.match(await js(`document.querySelector('.rhythm').innerText`), /未找到本地 projects 目录/);
    assert.match(await js(`document.querySelector('.anchor-layers').innerText`), /本档未采集/);
    assert.match(await js(`document.querySelector('.hit-list').textContent`), /本档未查/);
    assert.match(await js(`document.querySelector('.plain-result').textContent`), /本档未查/);
    assert.equal(await js(`document.querySelectorAll('#simulator, #framework, .star-link').length`), 0);
    const waitPreview = `async () => {
      const deadline = Date.now() + 3000;
      const overlay = document.querySelector('#wechat-overlay');
      const image = document.querySelector('#wechat-image');
      while (Date.now() < deadline && (!overlay.classList.contains('is-open') || !image.src.startsWith('data:image/png'))) {
        await new Promise(resolve => setTimeout(resolve, 15));
      }
      await image.decode();
      return image;
    }`;
    const preview = await js(`(async () => {
      window.drawnImages.length = 0;
      window.copiedImageItems = 0;
      // Verify green safety bar, 3 main buttons, details toggle moved inside technical section, permanent reshuffle button.
      const safeBar = document.querySelector('.safe-bar')?.textContent || '';
      const mainLabels = [...document.querySelectorAll('.share-actions button')].map(b => b.textContent);
      const sideHasDetailToggle = document.querySelector('.share-side')?.textContent?.includes('切到自留明细版') || false;
      const techHasDetailToggle = document.querySelector('.technical .tech-details-actions')?.textContent?.includes('切到自留明细版') || false;
      const shuffleBtn = document.querySelector('#local-quote-shuffle');
      const quoteBefore = document.querySelector('.local-quote-hero')?.textContent || '';
      shuffleBtn.click();
      const quoteAfter = document.querySelector('.local-quote-hero')?.textContent || '';
      // Success path for image clipboard write
      document.querySelectorAll('.share-actions button')[0].click();
      await new Promise(resolve => setTimeout(resolve, 60));
      const copySuccessStatus = document.querySelector('.share-side .copy-feedback').textContent;
      // Fallback path when ClipboardItem write is rejected (e.g. file:// restriction)
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      const image = await (${waitPreview})();
      const overlayHint = document.querySelector('#wechat-overlay p').textContent;
      const heroFont = window.cardFonts.find(([txt]) => txt.startsWith('“'))?.[1] || '';
      const poster = document.querySelector('.local-receipt-img');
      return { width: image.naturalWidth, height: image.naturalHeight, alt: image.alt, images: window.drawnImages.slice(),
        posterOk: !!(poster && poster.complete && poster.naturalWidth === 1080 && poster.naturalHeight === 1440),
        posterHint: document.querySelector('.share-card')?.textContent?.includes('电脑右键图片即可复制粘贴到微信 / X') || false,
        safeBar, mainLabels, sideHasDetailToggle, techHasDetailToggle, quoteChanged: quoteBefore !== quoteAfter,
        copySuccessStatus, copiedImageItems: window.copiedImageItems, overlayHint, heroFont };
    })()`);
    assert.deepEqual([preview.width, preview.height, preview.alt], [1080, 1440, 'CLAUDE 风控体检小票 · 本机实测版'], 'offline safePass PNG must be 1080x1440');
    assert.match(preview.safeBar, /发群安全已确认：0 IP/);
    assert.deepEqual(preview.mainLabels, ['📋 复制小票图片', '⬇ 下载 PNG', '💬 复制配文']);
    assert.equal(preview.sideHasDetailToggle, false, 'detail toggle moved out of share-side main area');
    assert.equal(preview.techHasDetailToggle, true, 'detail toggle lives inside collapsed technical section');
    assert.equal(preview.quoteChanged, true, 'no-bill receipt can shuffle quotes');
    assert.equal(preview.copiedImageItems, 1, 'clipboard.write receives PNG ClipboardItem');
    assert.match(preview.copySuccessStatus, /已复制小票图片/);
    assert.match(preview.overlayHint, /高清小票已就绪.*右键复制图片.*长按保存/);
    const heroFontPx = Number((preview.heroFont.match(/(\d+(?:\.\d+)?)px/) || [])[1] || 0);
    assert.ok(heroFontPx >= 32, `offline hero quote font ${heroFontPx}px should be >= 32px`);
    assert.equal(preview.posterOk, true, 'offline left share card renders live 1080x1440 poster <img>');
    assert.equal(preview.posterHint, true, 'offline poster shows right-click copy tip');
    assert.ok(preview.images.some(([src, w, x, y, dw, dh]) => src.startsWith('data:image/webp;base64,') && w > 0 && [x, y, dw, dh].join() === '90,276,360,360'), 'offline canvas draws decoded meme at 90,276,360,360');
    assert.equal(await js(`cardText.join(' ').includes('持票人')`), false, 'offline default receipt omits holder');
    assert.equal(await js(`cardText.join(' ').includes('示例配图 · 非账号判定')`), false, 'pure-risk offline canvas drops black meme strip');
    assert.equal(await js(`cardText.join(' ').includes('本机 6 类风控因素红绿灯（0 隐私明细）')`), true, 'pure-risk offline canvas draws 6-grid heading');
    assert.equal(await js(`cardText.join(' ').includes('已留档 · 非告警')`), true, 'pure-risk offline canvas marks device fingerprint neutral');
    assert.equal(await js(`cardText.join(' ').includes('待补核查')`), true, 'pure-risk offline canvas promotes risk status to hero');
    assert.doesNotMatch(await js(`cardText.join(' ')`), /部分统计|暂不判回本|含苹果税/);
    assert.equal(await js(`cardText.join(' ').includes('扫码测测你在哪一格')`), true, 'offline canvas includes scan lure');
    assert.match(await js(`cardText.join(' ')`), /CLOUDMIRROR 云镜[\s\S]*\d{4}-\d{2}-\d{2} \d{2}:\d{2} 北京时间/, 'offline canvas prints Beijing time');
    assert.equal(await js(`cardText.join(' ').includes('本机风控体检结论')`), true, 'offline no-bill canvas explains metric eyebrow');
    assert.equal(await js(`cardText.join(' ').includes('退款找 Apple')`), false, 'offline canvas excludes refund wording');
    assert.deepEqual(await js(`(async () => {
      document.querySelector('#wechat-close').click();
      const input = document.querySelector('#local-receipt-holder');
      const draw = async () => {
        cardText.length = 0; window.drawnImages.length = 0;
        document.querySelectorAll('.share-actions button')[0].click();
        await (${waitPreview})();
        const text = cardText.join(' ');
        const imgs = window.drawnImages.slice();
        document.querySelector('#wechat-close').click();
        return { text, imgs };
      };
      // Switch to manual mode: cumulative banned loss (free, 3x Ultra, 5x Ultra) & self-reported ROI (15x).
      document.querySelector('.mode-switch [data-mode="manual"]').click();
      document.querySelector('.plan-pills [data-plan="free"]').click();
      const freeBanned = await draw();
      document.querySelector('.plan-pills [data-plan="Ultra"]').click();
      document.querySelector('[data-ban-count="3"]').click();
      const threeUltra = await draw();
      document.querySelectorAll('.share-actions button')[2].click();
      await new Promise(resolve => setTimeout(resolve, 20));
      const threeCap = window.copiedMarkdown;
      document.querySelector('[data-ban-count="5"]').click();
      const fiveUltra = await draw();
      document.querySelector('[data-manual-tab="roi"]').click();
      document.querySelector('[data-ratio="15"]').click();
      const roi15 = await draw();
      document.querySelector('.mode-switch [data-mode="risk"]').click();
      input.focus();
      input.value = '@zlx_测试';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const signedDrawn = (await draw()).text;
      const signedOk = document.activeElement === input
        && document.querySelector('.share-card').textContent.includes('持票人：@zlx_测试')
        && signedDrawn.includes('持票人：@zlx_测试');
      input.value = '<script>alert(1)</script>';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const xssDrawn = (await draw()).text;
      const xssOk = document.querySelector('.share-card').textContent.includes('持票人：<script>alert(1)</script')
        && xssDrawn.includes('持票人：<script>alert(1)</script');
      input.value = '';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const clearedDrawn = (await draw()).text;
      const clearedOk = !document.querySelector('.share-card').textContent.includes('持票人')
        && !clearedDrawn.includes('持票人');
      return [
        signedOk, xssOk, clearedOk,
        freeBanned.text.includes('免费号 $0 秒封') && freeBanned.text.includes('零元体验风控') && freeBanned.text.includes('风控实测 · 战绩自填'),
        threeUltra.text.includes('血亏 $600') && threeUltra.text.includes('已封 3 个号 · 单号 $200') && threeUltra.text.includes('Dario 连续天使投资人') && threeUltra.text.includes('风控实测 · 战绩自填') && threeUltra.text.includes('✓ Dario 天使投资人') && threeCap.includes('血亏 $600（Dario 连续天使投资人）'),
        fiveUltra.text.includes('血亏 $1000') && fiveUltra.text.includes('Dario 领投股东'),
        roi15.text.includes('15×') && roi15.text.includes('Lv.5 显卡杀手') && roi15.text.includes('风控实测 · 战绩自填') && !roi15.text.includes('✓ '),
      ];
    })()`), [true, true, true, true, true, true, true], 'manual banned/ROI modes and holder input work cleanly');
    assert.deepEqual(await js('cspViolations'), []);
    assert.deepEqual(errors, []);
    noUnexpectedRequests(fileUrl(scanPath));

    // Verify custom --plan-usd 290 is preserved verbatim and --plan-usd 25 maps cleanly to TeamStd (no duplicate 自填 button).
    await open(fileUrl(customPlanPath));
    assert.match(await js(`document.querySelector('.bill-ratio').textContent`), /自填月成本 \$290 · 0\.6×/);
    assert.match(await js(`document.querySelector('.share-card').textContent`), /自填月成本 \$290/);
    assert.match(await js(`document.querySelector('.share-card').textContent`), /Lv\.1 续费股东/);
    await open(fileUrl(custom25Path));
    assert.match(await js(`document.querySelector('.bill-ratio').textContent`), /月费 \$25/);
    assert.equal(await js(`[...document.querySelectorAll('.plan-pills button')].some(b => b.textContent.includes('自填'))`), false, 'Team $25 has no duplicate custom button');

    await open(fileUrl(intrusivePath));
    assert.equal(await activeView(), 'report');
    assert.equal(await js(`document.querySelector('.badge-profile').textContent`), '档位：隐私侵入型');
    await js(`document.querySelector('.technical').open = true`);
    assert.equal(await js(`document.querySelectorAll('.semantic').length`), 0);
    assert.equal(await js(`document.querySelector('.anchor-layers').innerText.includes('本档未采集')`), false);
    assert.deepEqual(await js('cspViolations'), []);

    await open(fileUrl(shamelessPath));
    assert.equal(await activeView(), 'report');
    assert.equal(await js(`document.querySelector('.badge-profile').textContent`), '档位：臭不要脸型');
    await js(`document.querySelector('.technical').open = true`);
    const semanticText = await js(`document.querySelector('.semantic').innerText`);
    for (const text of ['脱敏语义暴露面', '本土云/开发生态', '代码里的中文注释', '×1', '读取失败 2', '抽样 2 个文件 / 3 条用户消息', '绝不含原句']) {
      assert.ok(semanticText.includes(text), text);
    }
    assert.equal(await js(`document.querySelector('.rhythm').innerText.includes('有修改的会话文件 2 个')`), true);
    // Low-ratio partial bill (lowP) hides local bill mode entirely and stays in pure-risk 6-grid mode.
    assert.deepEqual(await js(`[...document.querySelectorAll('.mode-switch [role=radio]')].map(b => b.dataset.mode)`), ['risk', 'manual'], 'lowP partial bill hides local bill mode');
    assert.equal(await js(`document.querySelector('.bill-body').hidden`), true, 'lowP collapses plan pills and Apple tax body');
    assert.match(await js(`document.querySelector('.bill-hint').textContent`), /\$180\.00[\s\S]*部分统计[\s\S]*手动拼战绩/);
    const shamelessPure = await js(`(async () => {
      window.drawnImages.length = 0; cardText.length = 0;
      document.querySelectorAll('.share-actions button')[2].click();
      await new Promise(resolve => setTimeout(resolve, 30));
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      const image = await (${waitPreview})();
      const dims = [image.naturalWidth, image.naturalHeight];
      document.querySelector('#wechat-close').click();
      return { width: dims[0], height: dims[1], drawn: cardText.join(' '), caption: window.copiedMarkdown, images: window.drawnImages.slice(), body: document.body.innerText };
    })()`);
    assert.deepEqual([shamelessPure.width, shamelessPure.height], [1080, 1440], 'pure-risk PNG is 1080x1440');
    assert.ok(shamelessPure.images.some(([src, w, x, y, dw, dh]) => src.startsWith('data:image/webp;base64,') && w > 0 && [x, y, dw, dh].join() === '90,276,360,360'), 'shameless offline receipt paints meme');
    assert.match(shamelessPure.drawn, /本机 6 类风控因素红绿灯（0 隐私明细）[\s\S]*另：本地已计价部分估用 \$180\.00（默认不入主位）/);
    assert.doesNotMatch(shamelessPure.drawn, /尚无可计价样本|部分统计|暂不判回本|含苹果税|示例配图 · 非账号判定|退款找 Apple|reportaproblem/);
    assert.doesNotMatch(shamelessPure.caption, /尚无可计价样本|部分统计|月付 \$200|[#*]/);
    noCanaries(shamelessPure.drawn);
    noCanaries(shamelessPure.caption);
    noCanaries(shamelessPure.body);
    const shamelessTech = await js(`document.querySelector('.technical').innerText`);
    assert.doesNotMatch(shamelessTech, /yetone\/magpie|opus: \$0\.00/);
    assert.match(shamelessTech, /sonnet: \$180\.00/);
    assertCleanBodyText(await js(`document.body.innerText`), 'scan (with partial usage)');
    assert.ok(await js(`Boolean(document.querySelector('.share-grid').compareDocumentPosition(document.querySelector('.bill-panel')) & Node.DOCUMENT_POSITION_FOLLOWING)`), 'risk share card appears before bill hint panel');
    assert.deepEqual(await js('cspViolations'), []);
    noUnexpectedRequests(fileUrl(shamelessPath));

    // Verify zero-usage bill hides local bill mode and never displays 尚无可计价样本 on receipt or caption.
    const shamelessObj = JSON.parse(shamelessStdout);
    const zeroReport = {
      ...shamelessObj,
      anchor_observations: shamelessObj.anchor_observations.map((item) => item.anchor_id === 'filesystem_uuids' ? { ...item, state: 'unsupported' } : item),
      token_bill: { ...shamelessObj.token_bill, estimated_api_usd: 0, total_tokens_m: 0, deduped_responses: 0, unpriced_responses: 0, read_errors: 0, truncated_files: 0, synthetic_ignored: 3, roi_band: 'no_usage', roi_multiple: 0, by_family: { opus: 0, sonnet: 0, haiku: 0, fable: 0, mythos: 0, other: 0 } },
    };
    const zeroPure = await js(`(async () => {
      document.querySelector('#report-reset').click();
      const rendered = ${waitForCard};
      const transfer = new DataTransfer();
      transfer.items.add(new File([${JSON.stringify(JSON.stringify(zeroReport))}], 'zero.json'));
      document.querySelector('.dropzone').dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, cancelable: true }));
      await rendered;
      document.querySelector('.technical').open = true;
      const modes = [...document.querySelectorAll('.mode-switch [role=radio]')].map(b => b.dataset.mode);
      const bodyHidden = document.querySelector('.bill-body').hidden;
      const hintText = document.querySelector('.bill-hint').textContent;
      const techText = document.querySelector('.technical').innerText;
      const billText = document.querySelector('.bill-panel').textContent;
      const unsup = document.querySelector('.badge-state.state-unsupported');
      const unsupStyle = unsup ? { text: unsup.textContent, color: getComputedStyle(unsup).color, bg: getComputedStyle(unsup).backgroundColor } : null;
      const readErr = document.querySelector('.badge-state.state-read_error');
      const readErrColor = readErr ? getComputedStyle(readErr).color : null;
      cardText.length = 0;
      document.querySelectorAll('.share-actions button')[2].click();
      await new Promise(resolve => setTimeout(resolve, 30));
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      await (${waitPreview})();
      const pureDrawn = cardText.join(' ');
      document.querySelector('#wechat-close').click();
      return { modes, bodyHidden, hintText, techText, billText, unsupStyle, readErrColor, pureDrawn, caption: window.copiedMarkdown };
    })()`);
    assert.deepEqual(zeroPure.modes, ['risk', 'manual'], 'zero-usage hides local bill mode');
    assert.equal(zeroPure.bodyHidden, true, 'zero-usage keeps bill body collapsed');
    assert.match(zeroPure.hintText, /尚无可计价样本[\s\S]*手动拼战绩/);
    assert.match(zeroPure.pureDrawn, /本机 6 类风控因素红绿灯（0 隐私明细）/);
    assert.doesNotMatch(zeroPure.pureDrawn + ' ' + zeroPure.caption, /尚无可计价样本|部分统计|吃回 \$0|Lv\.0|慈善家|含苹果税|示例配图 · 非账号判定/);
    assert.equal(zeroPure.billText.includes('null'), false, 'zero-usage bill panel never renders literal null');
    assert.doesNotMatch(zeroPure.techText, /opus: \$0\.00|yetone\/magpie/);
    assert.match(zeroPure.techText, /本机未发现近 30 天可计价的 Claude Code 用量记录/);
    assertCleanBodyText(await js(`document.body.innerText`), 'scan (zero usage)');
    assert.deepEqual(zeroPure.unsupStyle, { text: '当前系统无此项', color: 'rgb(95, 95, 92)', bg: 'rgb(241, 241, 238)' }, 'unsupported anchor uses friendly copy and neutral gray');
    if (zeroPure.readErrColor) assert.equal(zeroPure.readErrColor, 'rgb(180, 35, 24)', 'read_error badge keeps warning red');

    await open(fileUrl(networkPath));
    assert.equal(await activeView(), 'report');
    assert.equal(await js(`document.querySelectorAll('.net-matrix tbody tr').length`), 4);
    assert.equal(await js(`document.querySelectorAll('.star-link, script[src], link[href]').length`), 0);
    const offlineLinks = await js(`(() => {
      const allowed = ['https://cloudmirror.dev/', 'https://cloudmirror.dev/guide/', 'https://x.com/bylixing', 'https://github.com/zlxlabs/cloud-mirror'];
      const links = [...document.querySelectorAll('a[href^="http"]')];
      return {
        urls: [...new Set(links.map((a) => a.href))].sort(),
        allowed: [...allowed].sort(),
        bad: links.filter((a) => !allowed.includes(a.href) || a.target !== '_blank' || a.rel !== 'noopener noreferrer').map((a) => a.outerHTML),
      };
    })()`);
    assert.deepEqual(offlineLinks.bad, []);
    assert.deepEqual(offlineLinks.urls, offlineLinks.allowed);
    assert.equal(await js(`document.querySelectorAll('.brand-icon').length`), 1);
    assert.equal(await js(`Object.keys(JSON.parse(document.getElementById('cloudmirror-memes').textContent)).length`), 4);
    assert.deepEqual(await js(`JSON.parse(document.getElementById('cloudmirror-report-data').textContent).network_quality`), networkReport.network_quality);
    assert.deepEqual(await js(`['Ultra', 'Pro', 'Max'].map(name => {
      [...document.querySelectorAll('.plan-pills button')].find(node => node.textContent.startsWith(name)).click();
      return [document.querySelector('.bill-ratio').textContent, document.querySelector('.stamped').textContent];
    })`), [['月费 $200 · 0.9×', '✓ Dario 天使投资人'], ['月费 $20 · 9.0×', '✓ 在 Dario 红线上蹦迪'], ['月费 $100 · 1.8×', '✓ 在 Dario 红线上蹦迪']]);
    assert.deepEqual(await js(`[...document.querySelectorAll('.mode-switch [role=radio]')].map(b => [b.dataset.mode, b.getAttribute('aria-checked')])`), [['risk', 'false'], ['bill', 'true'], ['manual', 'false']], 'complete high-usage bill offers all 3 modes and defaults to bill');
    assert.deepEqual(await js(`(() => { const vis = (el) => getComputedStyle(el).display !== 'none' && el.getBoundingClientRect().height > 0; const tabs = document.querySelector('.manual-tabs'); const inBill = vis(tabs); document.querySelector('.mode-switch [data-mode="manual"]').click(); const inManual = vis(tabs); document.querySelector('.mode-switch [data-mode="bill"]').click(); return [inBill, inManual]; })()`), [false, true], 'bill mode hides manual tabs; manual mode shows them');
    const netToggleCheck = await js(`(async () => {
      const drawCurrent = async () => {
        cardText.length = 0; window.drawnImages.length = 0;
        navigator.clipboard.write = () => Promise.reject(new Error('denied'));
        document.querySelectorAll('.share-actions button')[0].click();
        await (${waitPreview})();
        const out = { text: cardText.join(' '), imgs: window.drawnImages.slice(), bodyHidden: document.querySelector('.bill-body').hidden };
        document.querySelector('#wechat-close').click();
        return out;
      };
      document.querySelector('.mode-switch [data-mode="risk"]').click();
      const pure = await drawCurrent();
      document.querySelector('.mode-switch [data-mode="manual"]').click();
      document.querySelector('[data-manual-tab="roi"]').click();
      document.querySelector('[data-ratio="15"]').click();
      const roi = await drawCurrent();
      document.querySelector('.mode-switch [data-mode="bill"]').click();
      const restoredStamped = document.querySelector('.stamped')?.textContent || '';
      return { pure, roi, restoredStamped, billChecked: document.querySelector('.mode-switch [data-mode="bill"]').getAttribute('aria-checked') };
    })()`);
    assert.equal(netToggleCheck.pure.bodyHidden, true, 'risk mode collapses bill body');
    assert.match(netToggleCheck.pure.text, /本机 6 类风控因素红绿灯（0 隐私明细）[\s\S]*环境显眼/);
    assert.doesNotMatch(netToggleCheck.pure.text, /0\.9×|含苹果税|示例配图 · 非账号判定/);
    assert.match(netToggleCheck.roi.text, /15×[\s\S]*Lv\.5 显卡杀手[\s\S]*风控实测 · 战绩自填[\s\S]*✓ 在 Dario 红线上蹦迪/);
    assert.equal(netToggleCheck.billChecked, 'true');
    assert.match(netToggleCheck.restoredStamped, /^✓ /);
    assert.equal(await js(`document.querySelector('.share-meme-note')`), null, 'stamped offline receipt omits example-only caption');
    const stampedPreview = await js(`(async () => {
      window.drawnImages.length = 0; cardText.length = 0;
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      await (${waitPreview})();
      const result = [window.drawnImages.slice(), cardText.join(' ')];
      document.querySelector('#wechat-close').click();
      return result;
    })()`);
    assert.ok(stampedPreview[0].some(([src, w, x, y, dw, dh]) => src.startsWith('data:image/webp;base64,') && w > 0 && [x, y, dw, dh].join() === '90,276,360,360'));
    assert.equal(stampedPreview[1].includes('示例配图 · 非账号判定'), false, 'stamped offline canvas omits pending-check caption');
    assert.match(stampedPreview[1], /本机 6 类风控因素红绿灯（0 隐私明细）/);
    assert.match(stampedPreview[1], /你好，我的中国朋友/);
    assert.match(stampedPreview[1], /扫码测测你在哪一格/);
    assert.doesNotMatch(stampedPreview[1], /198\.51\.100|HKG|RAW_CANARY|退款找 Apple/);
    assert.equal(await js(`document.querySelector('.holder-line').classList.contains('is-hot')`), true);
    assert.equal(await js(`getComputedStyle(document.querySelector('.holder-line')).color`), 'rgb(180, 35, 24)');
    const offlineCost = await js(`(() => {
      const clickPlan = (name) => [...document.querySelectorAll('.plan-pills button')].find((node) => node.textContent.startsWith(name)).click();
      const apple = document.querySelector('#offline-apple');
      const extra = document.querySelector('#offline-extra');
      clickPlan('Team');
      const teamDisabled = apple.disabled === true;
      clickPlan('Ultra');
      apple.checked = true;
      apple.dispatchEvent(new Event('change'));
      extra.focus();
      extra.value = '40';
      extra.dispatchEvent(new Event('input'));
      const focused = document.activeElement === extra;
      const ratio = document.querySelector('.bill-ratio').textContent;
      extra.value = '-8';
      extra.dispatchEvent(new Event('input'));
      const negative = document.querySelector('.bill-ratio').textContent;
      extra.value = '5001';
      extra.dispatchEvent(new Event('input'));
      const overMax = document.querySelector('.bill-ratio').textContent;
      extra.value = '40';
      extra.dispatchEvent(new Event('input'));
      const ohNote = document.querySelector('.overhead-note')?.textContent || '';
      const ohHidden = document.querySelector('.overhead-note')?.hidden ?? true;
      return { teamDisabled, focused, ratio, negative, overMax, ohNote, ohHidden, reshuffle: [...document.querySelectorAll('button')].some((node) => node.textContent.includes('换一句吐槽')) };
    })()`);
    assert.equal(offlineCost.teamDisabled, true, 'Team disables Apple tax');
    assert.equal(offlineCost.focused, true, 'extra cost input keeps focus');
    assert.match(offlineCost.ratio, /实付 \$290/);
    assert.match(offlineCost.negative, /苹果税 \$250/);
    assert.doesNotMatch(offlineCost.negative, /配套/);
    assert.match(offlineCost.overMax, /苹果税 \$250/);
    assert.equal(offlineCost.ohHidden, false, 'offline overhead note is visible when overhead > 0');
    assert.match(offlineCost.ohNote, /Claude 只收官价 \$200；多出的 \$90/);
    assert.equal(offlineCost.reshuffle, true);
    const offlineOhCanvas = await js(`(async () => {
      cardText.length = 0;
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      await (${waitPreview})();
      const text = cardText.join(' ');
      document.querySelector('#wechat-close').click();
      return text;
    })()`);
    assert.match(offlineOhCanvas, /总投入 \$290/);
    assert.match(offlineOhCanvas, /官价 \$200 · 损耗 \$90/);
    assert.match(offlineOhCanvas, /官价 \$200 \+ 损耗 \$90/);
    assert.deepEqual(await js(`(async () => {
      const box = document.querySelector('#local-show-region');
      const before = [box.checked, document.querySelector('.share-card').textContent.includes('你好，我的中国朋友')];
      box.click();
      cardText.length = 0;
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      await (${waitPreview})();
      const hiddenDrawn = cardText.join(' ');
      const hiddenCard = document.querySelector('.share-card').textContent;
      document.querySelector('#wechat-close').click();
      box.click();
      const restored = document.querySelector('.share-card').textContent.includes('你好，我的中国朋友') && box.checked;
      return [before, box.checked === false ? 'unchecked-stuck' : 'rechecked', hiddenCard.includes('你好，我的'), hiddenDrawn.includes('你好，我的中国朋友'), hiddenDrawn.includes('扫码测测你在哪一格'), restored];
    })()`), [[true, true], 'rechecked', false, false, true, true], '#local-show-region hides and restores the CN greeting on the card and PNG');
    await js(`document.querySelector('.technical').open = true`);
    const networkOrderOk = await js(`Boolean(document.querySelector('.network-qc').compareDocumentPosition(document.querySelector('.anchor-layers')) & Node.DOCUMENT_POSITION_FOLLOWING)`);
    assert.equal(networkOrderOk, true, 'network risk signals appear before device identity anchors');
    const networkText = await js(`document.querySelector('.network-qc').innerText`);
    for (const text of ['claude.ai', '401', 'HKG', '时区', 'IPv4', 'IPv6', '跨国分裂', '机房', '权威 DNS', 'WebRTC', 'ipqc.cc/claude']) {
      assert.ok(networkText.includes(text), text);
    }
    noCanaries(networkText);
    noUnexpectedRequests(fileUrl(networkPath));

    const sgReport = JSON.parse(JSON.stringify(networkReport));
    sgReport.observations = [];
    sgReport.collector_diagnostics = [{ collector_id: 'process_patterns', state: 'ok' }];
    sgReport.network_quality.egress_country = 'SG';
    sgReport.network_quality.region_support = 'supported';
    sgReport.network_quality.domain_route_consistent = 'consistent';
    sgReport.network_quality.dual_stack_consistency = 'consistent';
    sgReport.network_quality.proxy_route_consistency = 'direct_only';
    sgReport.network_quality.timezone_alignment = 'aligned';
    await js(`(async () => {
      document.querySelector('#report-reset').click();
      const rendered = ${waitForCard};
      const transfer = new DataTransfer();
      transfer.items.add(new File([${JSON.stringify(JSON.stringify(sgReport))}], 'sg.json'));
      document.querySelector('.dropzone').dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, cancelable: true }));
      await rendered;
    })()`);
    assert.equal(await js(`document.querySelector('.holder-line').textContent`), '你好，我的新加坡朋友');
    assert.equal(await js(`document.querySelector('.holder-line').classList.contains('is-hot')`), false);
    const sgDrawn = await js(`(async () => {
      cardText.length = 0;
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      await (${waitPreview})();
      const text = cardText.join(' ');
      document.querySelector('#wechat-close').click();
      return text;
    })()`);
    assert.match(sgDrawn, /你好，我的新加坡朋友/);
    assert.match(sgDrawn, /扫码测测你在哪一格/);
    assert.doesNotMatch(sgDrawn, /198\.51\.100|HKG|RAW_CANARY|退款找 Apple/);
    const sgRoi = await js(`(async () => {
      document.querySelector('.mode-switch [data-mode="manual"]').click();
      document.querySelector('[data-manual-tab="roi"]').click();
      document.querySelector('[data-ratio="15"]').click();
      cardText.length = 0;
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      await (${waitPreview})();
      const text = cardText.join(' ');
      document.querySelector('#wechat-close').click();
      return text;
    })()`);
    assert.match(sgRoi, /15×[\s\S]*Lv\.5 显卡杀手[\s\S]*风控实测 · 战绩自填[\s\S]*✓ 把 Dario 吃破产宗师/);

    const taintedNetwork = { ...networkReport, network_quality: {
      ...networkReport.network_quality, egress_country: canaries[6], ipv6_country: canaries[7], organization: canaries[11],
      proxy_env_set: proxyCanary, domains: { ...networkReport.network_quality.domains, [canaries[6]]: { raw: canaries[5] } },
    } };
    await js(`(async () => {
      document.querySelector('#report-reset').click();
      const rendered = ${waitForCard};
      const transfer = new DataTransfer();
      transfer.items.add(new File([${JSON.stringify(JSON.stringify(taintedNetwork))}], 'network.json'));
      document.querySelector('.dropzone').dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, cancelable: true }));
      await rendered;
    })()`);
    assert.doesNotMatch(await js(`document.querySelector('.share-card').textContent`), /LOCAL VERIFIED|网络出口体检|HKG|colo=/);
    assert.match(await js(`document.querySelector('.share-card').textContent`), /不含国家 \/ IP \/ 机房/);
    await js(`document.querySelector('.technical').open = true; document.querySelector('.tech-details-actions button').click();`);
    // Main share buttons stay locked to safePass even after toggling detailed view inside technical section.
    const networkShare = await js(`(async () => {
      cardText.length = 0;
      document.querySelector('.tech-details-actions button:nth-child(2)').click();
      await new Promise(resolve => setTimeout(resolve, 30));
      const detailMd = window.copiedMarkdown;
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      document.querySelectorAll('.share-actions button')[0].click();
      const image = await (${waitPreview})();
      const png = image.src;
      const safeDrawn = cardText.join(' ');
      document.querySelector('#wechat-close').click();
      document.querySelectorAll('.share-actions button')[2].click();
      await new Promise(resolve => setTimeout(resolve, 30));
      return { png, markdown: detailMd, safeDrawn, safeCaption: window.copiedMarkdown, body: document.body.innerText };
    })()`);
    assert.match(networkShare.png, /^data:image\/png;base64,iVBORw0KGgo/);
    assert.match(networkShare.markdown, /网络出口体检/);
    assert.match(networkShare.markdown, /api\.anthropic\.com/);
    assert.match(networkShare.markdown, /ipqc\.cc\/claude/);
    assert.match(networkShare.markdown, /含环境信息，请勿发群/);
    assert.doesNotMatch(networkShare.safeDrawn, /网络出口体检|api\.anthropic\.com|禁止直接对外转发/, 'main share image stays locked to safePass');
    assert.doesNotMatch(networkShare.safeCaption, /undefined|api\.anthropic\.com|网络出口体检/, 'main caption stays locked to safePass');
    noCanaries(networkShare.markdown);
    noCanaries(networkShare.safeDrawn);
    noCanaries(Buffer.from(networkShare.png.split(',')[1], 'base64').toString('utf8'));
    assert.deepEqual(await js(`(async () => {
      document.querySelector('#wechat-close').click();
      navigator.clipboard.writeText = () => Promise.reject(new Error('denied'));
      document.execCommand = () => false;
      document.querySelector('.share-actions button:nth-child(3)').click();
      await Promise.resolve();
      const area = document.querySelector('.share-side textarea');
      return [area.hidden, area.selectionEnd === area.value.length && area.selectionEnd > 0, document.querySelector('.copy-feedback').textContent];
    })()`), [false, true, '复制受限，请长按/Ctrl+C 手动复制']);
    assert.deepEqual(await js('cspViolations'), []);
    noUnexpectedRequests(fileUrl(networkPath));

    await open(fileUrl(diffPath));
    assert.equal(await activeView(), 'report');
    assert.equal(await reportHeading(), '清理验身单');
    const banner = await js(`(() => {
      const node = document.querySelector('#digest-banner');
      const style = getComputedStyle(node);
      return { text: node.innerText, display: style.display, color: style.color };
    })()`);
    assert.match(banner.text, /含本地截断哈希，禁止对外转发/);
    assert.notEqual(banner.display, 'none');
    assert.equal(banner.color, 'rgb(180, 35, 24)');
    assert.equal(await js(`document.querySelector('.bill-panel').textContent.includes('null')`), false, 'diff bill panel never renders literal null');
    await js(`document.querySelector('.technical').open = true`);
    const diffTechText = await js(`document.querySelector('.technical').innerText`);
    assert.match(diffTechText, /清理 \/ 换机前后对比（设备指纹变化）/);
    assert.doesNotMatch(diffTechText, /单机单号正常使用时，下面这些标识/);
    assertCleanBodyText(await js(`document.body.innerText`), 'diff report');
    noCanaries(await js('document.body.innerText'));
    assert.deepEqual(await js('cspViolations'), []);
    noUnexpectedRequests(fileUrl(diffPath));

    await open(docsUrl);
    assert.equal(await activeView(), 'report');
    assert.equal(await js(`document.querySelectorAll('#simulator, #framework, .star-link').length`), 0);
    const { root } = await send('DOM.getDocument');
    const { nodeId } = await send('DOM.querySelector', { nodeId: root.nodeId, selector: '#report-file' });
    const pickerCard = js(waitForCard);
    await send('DOM.setFileInputFiles', { nodeId, files: [jsonPath] });
    await pickerCard;
    assert.equal(await reportHeading(), '本机体检单');
    await js(`document.querySelector('#report-reset').click()`);
    const tainted = { ...local, note: canaries.join(' '), details: [{ source: canaries[1] }] };
    await js(`(async () => {
      const rendered = ${waitForCard};
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(new File([${JSON.stringify(JSON.stringify(tainted))}], 'local-diff.json'));
      document.querySelector('.dropzone').dispatchEvent(new DragEvent('drop', { dataTransfer, cancelable: true }));
      await rendered;
    })()`);
    assert.equal(await reportHeading(), '清理验身单');
    assert.match(await js(`document.querySelector('#digest-banner').innerText`), /禁止对外转发/);
    noCanaries(await js('document.body.innerText'));

    await js(`document.querySelector('.technical').open = true; document.querySelector('.tech-details-actions button').click();`);
    await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dir, eventsEnabled: true });
    const begin = once(events, 'Browser.downloadWillBegin', { signal: t.signal });
    const progress = on(events, 'Browser.downloadProgress', { signal: t.signal });
    await js(`document.querySelector('.share-actions button:nth-child(2)').click()`);
    const [{ suggestedFilename }] = await begin;
    assert.match(suggestedFilename, /^cloudmirror-receipt-\d{8}-\d{4}\.png$/, 'offline download uses Beijing timestamp filename');
    for await (const [{ state }] of progress) {
      assert.notEqual(state, 'canceled', 'PNG download canceled');
      if (state === 'completed') break;
    }
    const png = readFileSync(path.join(dir, suggestedFilename));
    assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
    assert.ok(png.length > 1024);
    const drawn = await js(`cardText.join(' ')`);
    assert.match(drawn, /CLOUDMIRROR|CloudMirror/);
    assert.match(drawn, /cloudmirror\.dev/);
    assert.doesNotMatch(drawn, /禁止直接对外转发/, 'main download button always exports safePass PNG');
    noCanaries(drawn);
    assert.deepEqual(await js('cspViolations'), []);
    const reportMemes = ['steady_under', 'steady_over', 'check_under', 'check_over'].map((k) => new URL(`memes/${k}.webp`, docsUrl).href);
    noUnexpectedRequests(docsUrl, ...['data.js', 'receipt.js', 'app.js', 'styles.css'].map((asset) => new URL(asset, docsUrl).href), ...reportMemes);
    assert.deepEqual(errors, []);

    // Exercise the actual outbound script request without contacting the analytics service.
    await send('Network.setBlockedURLs', { urls: [] });
    await send('Fetch.enable', { patterns: [{ urlPattern: 'http*', requestStage: 'Request' }] });
    events.on('Fetch.requestPaused', ({ request, requestId }) => {
      const reply = request.url === landingAnalytics
        ? send('Fetch.fulfillRequest', { requestId, responseCode: 200,
          responseHeaders: [{ name: 'Content-Type', value: 'application/javascript' }], body: '' })
        : send('Fetch.failRequest', { requestId, errorReason: 'Aborted' });
      reply.catch((error) => errors.push(error.message));
    });
    const assets = ['data.js', 'receipt.js', 'landing.js', 'styles.css', 'landing.css', 'favicon.svg'].map((asset) => new URL(asset, publicUrl).href);
    const memes = ['steady_under', 'steady_over', 'check_under', 'check_over'].map((key) => new URL(`memes/${key}.webp`, publicUrl).href);
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    await open(publicUrl);
    assertCleanBodyText(await js(`document.body.innerText`), 'landing index.html');
    assert.equal(await js('document.querySelectorAll("main > section").length'), 5);
    assert.deepEqual(await js(`[...document.querySelectorAll("main > section")].map(s => s.id || 'hero')`), ['hero', 'quiz', 'agent-copy', 'lab', 'articles']);
    assert.deepEqual(await js(`['quiz', 'simulator', 'agent-copy', 'lab', 'framework', 'report', 'articles'].map(id => !!document.getElementById(id))`), [true, true, true, true, true, true, true]);
    assert.match(await js('document.title'), /容易触发风控吗？/);
    assert.doesNotMatch(await js('document.title'), /月费吃回本了吗/);
    assert.match(await js('document.querySelector("h1").innerText'), /容易触发风控吗？/);
    assert.deepEqual(await js(`[document.querySelector('link[rel="icon"]')?.getAttribute('href'), document.querySelectorAll('.landing-brand svg.brand-icon').length, (() => { const img = document.querySelector('.hero-sample img.sample-meme'); return [img?.getAttribute('src'), img?.complete && img?.naturalWidth > 0]; })()]`), ['favicon.svg', 1, ['memes/check_under.webp', true]], 'public landing loads favicon, brand SVG, and hero sample meme');
    assert.match(await js('document.querySelector(".hero-sample").innerText'), /CLOUDMIRROR 云镜[\s\S]*\d{4}-\d{2}-\d{2} \d{2}:\d{2} 北京时间[\s\S]*CLAUDE 风控体检小票[\s\S]*你好，我的中国朋友[\s\S]*LOCAL VERIFIED[\s\S]*环境显眼[\s\S]*核查 9 项[\s\S]*封号战损（通常不退月费）[\s\S]*血亏 \$200[\s\S]*刚交月费就撞风控 · 还没回本[\s\S]*「.+」[\s\S]*Dario 天使投资人[\s\S]*去 02 拿同款小票/);
    const heroQuoteCheck = await js(`(() => {
      const pool = window.CLOUDMIRROR_RULES.vendors.anthropic.receipt_quotes.banned_paid.map((q) => '「' + q.replace(/\\{usd\\}/g, '$200') + '」');
      const heroText = document.querySelector('.hero-sample .sample-quote')?.textContent || '';
      const quizPool = window.CLOUDMIRROR_RULES.vendors.anthropic.receipt_quotes.prospect;
      const before = document.querySelector('.receipt-quote')?.textContent || '';
      const btn = [...document.querySelectorAll('.holder-row button')].find((b) => b.textContent.includes('换一句吐槽'));
      btn.click();
      const after = document.querySelector('.receipt-quote')?.textContent || '';
      return { heroInPool: pool.includes(heroText), beforeInPool: quizPool.includes(before), afterInPool: quizPool.includes(after), changed: before !== after };
    })()`);
    assert.deepEqual(heroQuoteCheck, { heroInPool: true, beforeInPool: true, afterInPool: true, changed: true }, 'hero and quiz quotes pick from pool and reshuffle to a distinct line');
    assert.match(await js('document.querySelector(".hero-copy").innerText'), /不是玄学猜封号[\s\S]*有据可查[\s\S]*两条用法[\s\S]*只读开源/);
    assert.equal(await js('document.querySelectorAll(".hero .faq, .hero-lead").length'), 0, 'hero drops the dense lead and the three FAQ cards');
    const heroBox = async (width, height = 900, mobile = false) => {
      await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile });
      return js(`(() => {
        const box = (sel) => { const r = document.querySelector(sel).getBoundingClientRect(); return { x: r.x, y: r.y, r: r.right, b: r.bottom, w: r.width, h: r.height }; };
        const brand = box('.sample-brand'), time = box('.sample-time'), topbar = box('.sample-topbar');
        const title = box('.sample-title'), stamp = box('.sample-stamp'), holder = box('.sample-holder');
        const meme = box('.sample-meme'), risk = box('.sample-risk'), visual = box('.sample-visual');
        const overlap = (a, b) => a.x < b.r - 1 && b.x < a.r - 1 && a.y < b.b - 1 && b.y < a.b - 1;
        const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth || document.body.scrollWidth > document.documentElement.clientWidth;
        return {
          brandTime: overlap(brand, time), brandTimeGap: Math.round(time.x - brand.r),
          topbarStamp: overlap(topbar, stamp), topbarStampGap: Math.round(stamp.y - topbar.b),
          stampTitle: overlap(stamp, title), stampTitleGap: Math.round(stamp.x - title.r),
          stampHolder: overlap(stamp, holder), stampHolderGap: Math.round(stamp.x - holder.r),
          memeRisk: overlap(meme, risk), gap: Math.round(risk.x - meme.r),
          slack: Math.round(visual.w - meme.w - risk.w), riskW: Math.round(risk.w), memeW: Math.round(meme.w),
          overflow,
        };
      })()`);
    };
    for (const [width, height, mobile] of [[390, 844, true], [768, 900, false], [1024, 900, false], [1280, 900, false], [1360, 920, false]]) {
      const box = await heroBox(width, height, mobile);
      assert.equal(box.overflow, false, `no horizontal overflow at ${width}`);
      assert.equal(box.brandTime, false, `brand overlaps timestamp at ${width}`);
      assert.ok(box.brandTimeGap >= 4, `brand/time gap ${box.brandTimeGap} at ${width}`);
      assert.equal(box.topbarStamp, false, `eyebrow bar overlaps stamp at ${width}`);
      assert.ok(box.topbarStampGap >= 4, `eyebrow/stamp gap ${box.topbarStampGap} at ${width}`);
      assert.equal(box.stampTitle, false, `LOCAL VERIFIED overlaps title at ${width}`);
      assert.ok(box.stampTitleGap >= 4, `stamp/title gap ${box.stampTitleGap} at ${width}`);
      assert.equal(box.stampHolder, false, `LOCAL VERIFIED overlaps 你好，我的中国朋友 at ${width}`);
      assert.ok(box.stampHolderGap >= 4, `stamp/holder gap ${box.stampHolderGap} at ${width}`);
      assert.equal(box.memeRisk, false, `meme overlaps risk box at ${width}`);
      assert.ok(box.gap >= 8 && box.gap <= 20, `hero visual gap ${box.gap} at ${width}`);
      assert.ok(box.slack >= 8 && box.slack <= 28, `hero visual dead space ${box.slack} at ${width}`);
      assert.ok(box.riskW >= 150 && box.riskW <= 340, `risk column ${box.riskW} at ${width}`);
      assert.ok(box.memeW >= 90, `meme width ${box.memeW} at ${width}`);
    }
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    assert.deepEqual(await js(`[...document.querySelectorAll('#quiz-stage > .quiz-block')].map(node => node.dataset.quizBlock)`), ['status', 'env', 'plan', 'usage'], 'quiz order is status -> env -> plan -> usage');
    // Verify initial unopened state is prospect example, NOT Ultra $200 / 环境清爽 / 穿帮!
    assert.equal(await js(`document.querySelector('#quiz-stage').dataset.quadrant`), 'prospect');
    assert.match(await js(`document.querySelector('.quiz-example-badge')?.textContent || ''`), /示例小票/);
    assert.match(await js(`document.querySelector('.sample-hint')?.textContent || ''`), /示例小票/);
    assert.doesNotMatch(await js(`[...document.querySelectorAll('.status-chips .status-chip')].map(n => n.textContent).join(' ') + ' ' + (document.querySelector('.holder-row + p')?.textContent || '')`), /环境清爽|穿帮|Ultra \$200/);
    assert.equal(await js(`document.querySelector('[data-quiz-block="plan"]').hidden`), true, 'initial prospect hides plan block');
    assert.equal(await js(`document.querySelector('[data-quiz-block="usage"]').hidden`), true, 'initial prospect hides usage block');
    assert.deepEqual(await js(`[...document.querySelectorAll('.opt-choices input[type=checkbox]')].map(node => node.id)`), ['opt-network', 'opt-bill', 'bill-apple'], 'network option precedes bill bonus and Apple tax');
    assert.match(await js(`document.querySelector('.profile-choices').innerText`), /① 基础体检（隐私友好型）[\s\S]*② 深度体检（隐私侵入型 · 推荐）[\s\S]*③ 深度\+会话统计（臭不要脸型）/);
    assert.equal(await js(`document.querySelector('#copy-agent').textContent`), '一键复制，发给你的 Agent');
    assert.doesNotMatch(await js(`document.querySelector('#agent-title').textContent`), /1080×1440/);
    assert.match(await js(`document.querySelector('#agent-title + p').textContent`), /Antigravity[\s\S]*Kimi Code[\s\S]*WorkBuddy/);
    assert.equal(await js(`document.body.innerText.includes('把上面的指令')`), false);
    assert.equal(await js(`document.body.innerText.includes('专业版：给想较真的你')`), false);
    assert.equal(await js(`document.body.innerText.includes('Umber Finch')`), false, 'default visible page hides Umber Finch inside collapsed lab tab');
    assert.equal(await js(`document.querySelectorAll("input[type=file], #cloudmirror-report-data").length`), 0);
    const fits = () => js(`[document.documentElement.scrollWidth, document.body.scrollWidth].every(width => width <= document.documentElement.clientWidth)`);
    assert.equal(await fits(), true, 'desktop: no horizontal overflow');
    // Single Agent path: intrusive + network + bill are the full-chain default. Unchecking network adds --offline.
    assert.deepEqual(await js(`[...document.querySelectorAll('.run-panel')].filter(node => !node.hidden).map(node => node.id)`), ['run-agent']);
    assert.equal(await js(`document.querySelector('#run-terminal, #tab-counts, .run-tabs')`), null);
    assert.equal(await js(`document.querySelector('#opt-bill').checked`), true, 'opt-bill checked by default');
    assert.equal(await js(`document.querySelector('#opt-network').checked`), true, 'opt-network checked by default');
    assert.equal(await js(`document.querySelector('input[name="agent-profile"]:checked').value`), 'intrusive');
    assert.match(await js(`document.querySelector('#agent-copy').innerText`), /用 cloud-mirror 拍快照并在清理后做对比/);
    assert.match(await js(`document.querySelector('#agent-copy').innerText`), /github\.com\/zlxlabs\/cloud-mirror/);
    const promptOf = async (script) => js(`(async () => {
      ${script}
      await Promise.resolve();
      return [document.querySelector('#agent-prompt').value, document.querySelector('#opt-bill').disabled, document.querySelector('#opt-bill').checked];
    })()`);
    const agentRuns = [];
    const click = (selector) => `document.querySelector(${JSON.stringify(selector)}).click();`;
    const pickPlan = (value) => `const select = document.querySelector('#bill-plan'); select.value = "${value}"; select.dispatchEvent(new Event("change"));`;
    for (const [id, script] of [
      ['full-default', ''], ['network-off', click('#opt-network')], ['bill-off', click('#opt-bill')], ['bill-on-20', click('#opt-bill') + pickPlan('Pro')],
      ['network-on', click('#opt-network')], ['friendly', click('input[value=friendly]')], ['shameless', click('input[value=shameless]')],
      ['shameless-offline', click('#opt-network')], ['friendly-again', click('input[value=friendly]')],
    ]) {
      const [text, locked, bill] = await promptOf(script);
      agentRuns.push({ id, text, locked, bill });
      assert.equal(text.split('\n').length, 5, `${id} prompt stays compact at 5 lines`);
      assert.match(text, /实测小票/);
      assert.match(text, /~\/cloud-mirror/);
      assert.match(text, /交付与交互规范/);
      assert.doesNotMatch(text, /--no-star-prompt|YYYYMMDD-HHMMSS|REPORT-HTML-PATH|4 段大白话|xdg-open/);
    }
    const [fullDefault, networkOff, billOff, bill20, networkOn, friendly, shameless, shamelessOffline, again] = agentRuns;
    assert.match(fullDefault.text, /--agent --scan --profile intrusive --token-bill --plan-usd 200 --report-html auto/);
    assert.doesNotMatch(fullDefault.text, /--offline/);
    assert.match(fullDefault.text, /匿名出口体检（远端可见 IP）/);
    assert.match(fullDefault.text, /只读本机用量数字（\$200 月费，不碰聊天正文）/);
    assert.deepEqual([fullDefault.locked, fullDefault.bill], [false, true]);
    assert.match(networkOff.text, /--agent --scan --profile intrusive --offline --token-bill --plan-usd 200 --report-html auto/);
    assert.match(networkOff.text, /全程 0 联网，仅复用已有本地副本；缺失先问我/);
    assert.doesNotMatch(networkOff.text, /匿名出口体检/);
    assert.match(billOff.text, /--agent --scan --profile intrusive --offline --report-html auto/);
    assert.doesNotMatch(billOff.text, /--token-bill|匿名出口体检|只读本机用量数字/);
    assert.deepEqual([billOff.locked, billOff.bill], [false, false]);
    assert.match(bill20.text, /--offline/);
    assert.match(bill20.text, /--token-bill --plan-usd 20 --report-html auto/);
    assert.match(bill20.text, /\$20 月费/);
    assert.match(networkOn.text, /--agent --scan --profile intrusive --token-bill --plan-usd 20 --report-html auto/);
    assert.match(networkOn.text, /匿名出口体检（远端可见 IP）/);
    assert.doesNotMatch(networkOn.text, /--offline/);
    assert.match(friendly.text, /--profile friendly/);
    assert.doesNotMatch(friendly.text, /--offline/);
    assert.deepEqual([shameless.locked, shameless.bill], [true, true], 'shameless locks the bill checkbox on');
    assert.match(shameless.text, /--token-bill --plan-usd 20 --report-html auto/);
    assert.match(shameless.text, /本地脱敏会话计数（语义研判须二次同意）/);
    assert.doesNotMatch(shameless.text, /--offline|两步法/);
    assert.match(shamelessOffline.text, /--agent --scan --profile shameless --offline --token-bill --plan-usd 20 --report-html auto/);
    assert.deepEqual([shamelessOffline.locked, shamelessOffline.bill], [true, true]);
    assert.deepEqual([again.locked, again.bill], [false, true], 'switching back keeps the bill choice but unlocks it');
    await promptOf(click('#opt-bill'));
    assert.deepEqual(await js(`(async () => {
      navigator.clipboard.writeText = () => Promise.reject(new Error('denied'));
      document.execCommand = () => false;
      const area = document.querySelector('#agent-prompt');
      document.querySelector('#copy-agent').click();
      await Promise.resolve();
      return [document.activeElement === area, area.selectionStart, area.selectionEnd === area.value.length, document.querySelector('#agent-feedback').textContent];
    })()`), [true, 0, true, '复制受限，请长按/Ctrl+C 手动复制'], 'CLIPBOARD-COPY-FALLBACK');
    assert.equal(await js(`(async () => {
      document.execCommand = () => true;
      document.querySelector('#copy-agent').click();
      await Promise.resolve();
      return document.querySelector('#agent-feedback').textContent;
    })()`), '已复制');
    assert.match(await js(`document.querySelector('#opt-network-note').textContent`), /已取消：指令带 --offline/);
    assert.match(await js(`document.querySelector('#opt-bill-note').textContent`), /已取消：不加账单开关/);
    assert.match(await js(`document.querySelector('#bill-plan-note').textContent`), /合计 \$20；Team 不计苹果税/);

    assert.deepEqual(await js(`(async () => {
      const waitDrawn = async (predicate) => {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const text = cardText.join(' ');
          if (predicate(text)) return text;
          await new Promise(resolve => setTimeout(resolve, 25));
        }
        return cardText.join(' ');
      };
      const initial = await waitDrawn((text) => text.includes('CLAUDE 风控体检小票'));
      const initialOk = initial.includes('CLAUDE 风控体检小票') && !initial.includes('持票人');
      const input = document.querySelector('#receipt-holder');
      input.focus();
      cardText.length = 0;
      input.value = '@zlx_测试';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const signedText = await waitDrawn((text) => text.includes('持票人 · HOLDER') && text.includes('@zlx_测试'));
      const signedOk = document.activeElement === input
        && document.querySelector('.quiz-result').textContent.includes('持票人：@zlx_测试')
        && signedText.includes('持票人 · HOLDER') && signedText.includes('@zlx_测试');
      cardText.length = 0;
      input.value = '<script>alert(1)</script>';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const xssText = await waitDrawn((text) => text.includes('<script>alert(1)</script'));
      const xssOk = document.activeElement === input
        && document.querySelector('.quiz-result').textContent.includes('持票人：<script>alert(1)</script')
        && xssText.includes('<script>alert(1)</script');
      cardText.length = 0;
      input.value = '';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const clearedText = await waitDrawn((text) => text.includes('CLAUDE 风控体检小票'));
      const clearedOk = !document.querySelector('.quiz-result').textContent.includes('持票人：')
        && clearedText.includes('CLAUDE 风控体检小票') && !clearedText.includes('持票人');
      return [initialOk, signedOk, xssOk, clearedOk];
    })()`), [true, true, true, true], 'public holder input keeps focus, draws badge, treats tags as text, and clears');
    assert.deepEqual(await js('cspViolations'), []);
    assert.deepEqual(errors, []);
    // Hero banned jump link switches straight to banned status and renders appeal card.
    await js(`document.querySelector('#hero-banned-jump').click()`);
    assert.equal(await js(`document.querySelector('#quiz-stage').dataset.quadrant`), 'banned');
    assert.match(await js(`document.querySelector('.appeal-card')?.textContent || ''`), /reportaproblem\.apple\.com[\s\S]*Anthropic 消费条款/);
    // Verify landing multi-account ban count UI: quick buttons, live custom input without losing focus, rank upgrade, overhead total, hidden outside banned mode.
    const banUi = await js(`(async () => {
      const waitDrawn = async (pred) => {
        const end = Date.now() + 3000;
        while (Date.now() < end) {
          const text = cardText.join(' ');
          if (pred(text)) return text;
          await new Promise((r) => setTimeout(r, 25));
        }
        return cardText.join(' ');
      };
      const hasWrap = !!document.querySelector('.ban-count-wrap');
      const quickLabels = [...document.querySelectorAll('.ban-count-row button[data-ban-count]')].map((b) => b.textContent);
      cardText.length = 0;
      document.querySelector('[data-ban-count="3"]').click();
      const threeDrawn = await waitDrawn((t) => t.includes('血亏 $600'));
      const threeChips = [...document.querySelectorAll('.status-chips .status-chip')].map((n) => n.textContent);
      const threePressed = [...document.querySelectorAll('[data-ban-count]')].filter((b) => b.getAttribute('aria-pressed') === 'true').map((b) => b.dataset.banCount);
      const custom = document.querySelector('#quiz-ban-count');
      custom.focus();
      cardText.length = 0;
      custom.value = '4';
      custom.dispatchEvent(new Event('input', { bubbles: true }));
      const keptFocus = document.activeElement === custom;
      const fourDrawn = await waitDrawn((t) => t.includes('血亏 $800'));
      const fourChips = [...document.querySelectorAll('.status-chips .status-chip')].map((n) => n.textContent);
      const fourPressed = [...document.querySelectorAll('[data-ban-count]')].filter((b) => b.getAttribute('aria-pressed') === 'true').length;
      document.querySelector('[data-ban-count="3"]').click();
      const apple = document.querySelector('#quiz-apple');
      if (!apple.checked) apple.click();
      const extra = document.querySelector('#quiz-extra');
      cardText.length = 0;
      extra.value = '30';
      extra.dispatchEvent(new Event('input', { bubbles: true }));
      const oh3Drawn = await waitDrawn((t) => t.includes('血亏 $840'));
      const oh3Note = document.querySelector('.receipt-note')?.textContent || '';
      let copied = '';
      navigator.clipboard.writeText = (t) => { copied = t; return Promise.resolve(); };
      document.querySelectorAll('.quiz-actions button')[1].click();
      await Promise.resolve();
      // Reset ban count/apple/extra and switch to active to verify ban count UI hides cleanly.
      document.querySelector('[data-ban-count="1"]').click();
      document.querySelector('#quiz-extra').value = '';
      document.querySelector('#quiz-extra').dispatchEvent(new Event('input', { bubbles: true }));
      if (document.querySelector('#quiz-apple').checked) document.querySelector('#quiz-apple').click();
      document.querySelector('[data-quiz-block="status"] .quiz-options').children[1].click();
      const hiddenInActive = !document.querySelector('.ban-count-wrap');
      return { hasWrap, quickLabels, threeDrawn, threeChips, threePressed, keptFocus, fourDrawn, fourChips, fourPressed, oh3Drawn, oh3Note, copied, hiddenInActive };
    })()`);
    assert.equal(banUi.hasWrap, true, 'landing banned mode shows ban count block');
    assert.deepEqual(banUi.quickLabels, ['1 个', '2 个', '3 个', '5 个']);
    assert.deepEqual(banUi.threePressed, ['3']);
    assert.match(banUi.threeChips[1], /Ultra \$200\/月 × 3 = 血亏 \$600/);
    assert.equal(banUi.threeChips[2], 'Dario 连续天使投资人');
    assert.ok(banUi.threeDrawn.includes('血亏 $600') && banUi.threeDrawn.includes('已封 3 号 · 单号 $200') && banUi.threeDrawn.includes('Dario 连续天使投资人') && banUi.threeDrawn.includes('3 个 Ultra · 累计血亏 $600'));
    assert.equal(banUi.keptFocus, true, 'custom ban count input keeps focus while typing');
    assert.equal(banUi.fourPressed, 0, 'custom value 4 clears preset button selection');
    assert.equal(banUi.fourChips[2], 'Dario 领投股东');
    assert.ok(banUi.fourDrawn.includes('血亏 $800') && banUi.fourDrawn.includes('Dario 领投股东'));
    assert.ok(banUi.oh3Drawn.includes('血亏 $840') && banUi.oh3Drawn.includes('封 3 号 · 实掏 $840') && banUi.oh3Drawn.includes('官价 $600 + 苹果税/配套损耗 $240（血本无归）'));
    assert.match(banUi.oh3Note, /Claude 只收官价 \$600；多出的 \$240/);
    assert.match(banUi.copied, /封号总战损：血亏 \$840（官价 \$600 \+ 苹果税\/配套损耗 \$240，Dario 连续天使投资人）/);
    assert.equal(banUi.hiddenInActive, true, 'active mode hides ban count block');
    // One-screen self-check: status -> env -> plan -> usage (8 tiers, hidden for prospect/banned).
    const heroCheck = await js(`(() => {
      const box = document.querySelector('.hero-sample');
      const txt = box?.textContent || '';
      return { txt, stampCount: txt.split('Dario 天使投资人').length - 1 };
    })()`);
    assert.match(heroCheck.txt, /北京时间/);
    assert.match(heroCheck.txt, /封号战损（通常不退月费）/);
    assert.match(heroCheck.txt, /血亏 \$200/);
    assert.equal(heroCheck.stampCount, 1, 'hero sample must not duplicate Dario 天使投资人');
    const bjtFileRe = /^cloudmirror-receipt-\d{8}-\d{4}\.png$/;
    const play = (statusIdx, plan, usage, env) => js(`(async () => {
      cardText.length = 0; drawnImages.length = 0;
      const stage = document.querySelector('#quiz-stage');
      const block = (name) => stage.querySelector('[data-quiz-block="' + name + '"] .quiz-options');
      block('status').children[${statusIdx}].click();
      const entries = () => [...block('entry').children];
      if (entries()[0].getAttribute('aria-pressed') !== 'true') entries()[0].click();
      for (const button of entries().slice(1)) if (button.getAttribute('aria-pressed') === 'true') button.click();
      const planHidden = stage.querySelector('[data-quiz-block="plan"]').hidden;
      if (!planHidden && ${plan} >= 0) block('plan').children[${plan}].click();
      const usageHidden = stage.querySelector('[data-quiz-block="usage"]').hidden;
      if (!usageHidden && ${usage} >= 0) block('usage').children[${usage}].click();
      for (const pressed of [...block('env').querySelectorAll('[aria-pressed=true]')]) pressed.click();
      for (const index of ${JSON.stringify(env)}) block('env').children[index].click();
      await new Promise(resolve => setTimeout(resolve, 300));
      const read = () => {
        const image = stage.querySelector('.receipt-preview img');
        const download = stage.querySelector('.quiz-actions a');
        const chips = [...stage.querySelectorAll('.status-chips .status-chip')].map(node => node.textContent);
        const actionLabels = [...stage.querySelectorAll('.quiz-actions > *')].map(node => node.textContent);
        return [stage.dataset.quadrant, stage.querySelector('.quiz-result h3').textContent, image.naturalWidth, image.naturalHeight,
          download.href === image.src, download.download,
          chips, stage.querySelector('.env-readout').textContent,
          [...stage.querySelectorAll('.advice-box li')].map(node => node.textContent), usageHidden,
          stage.querySelectorAll('.quiz-result .meme-thumb, .quiz-result .quadrant-grid').length, actionLabels];
      };
      const first = read();
      // Reject image clipboard write to test fallback modal preview.
      navigator.clipboard.write = () => Promise.reject(new Error('denied'));
      stage.querySelector('.quiz-actions button').click();
      await new Promise(resolve => setTimeout(resolve, 30));
      const dialogOpen = document.querySelector('#receipt-dialog').open;
      const dialogImage = document.querySelector('#receipt-image').src === stage.querySelector('.receipt-preview img').src;
      document.querySelector('#receipt-dialog').close();
      return { first, dialogOpen, dialogImage };
    })()`);
    // env indices: 0..4 clues, 5 = none, 6 = unsure
    const QUADRANTS = [
      [1, 0, 0, [5], 'steady_under', 'steady_under', 'Dario 最爱 VIP', 'Pro $20/月', true],
      [1, 1, 2, [5], 'steady_over', 'steady_over', '把 Dario 吃破产宗师', 'Max $100/月', true],
      [1, 2, 0, [0], 'steady_under', 'steady_under', 'Dario 最爱 VIP', 'Ultra $200/月', true],
      [1, 0, 0, [0, 1], 'check_under', 'check_under', 'Dario 天使投资人', 'Pro $20/月', true],
      [1, 1, 4, [0, 2, 4], 'check_over', 'check_over', '在 Dario 红线上蹦迪', 'Max $100/月', true],
      [1, 0, 0, [6], 'unknown_under', 'steady_under', '环境未知 · 建议本机实测', 'Pro $20/月', false],
      [0, -1, -1, [0], 'prospect', 'steady_under', '观望党 · 钱包健在', '免费号 $0', false],
      [2, 0, -1, [0, 1], 'banned', 'check_under', 'Dario 天使投资人', 'Pro $20 = 血亏 $20', true],
    ];
    const pngs = new Set();
    for (const [statusIdx, plan, usage, env, key, memeKey, title, ticket, stamped] of QUADRANTS) {
      const { first, dialogOpen, dialogImage } = await play(statusIdx, plan, usage, env);
      const [actualKey, actualTitle, width, height, samePng, filename, chips, readout, advice, usageHidden, dupCount, actionLabels] = first;
      assert.equal(usageHidden, key === 'prospect' || key === 'banned', `usage block hidden for ${key}`);
      assert.equal(dupCount, 0, 'left column drops duplicate mini-meme and 2x2 matrix');
      assert.deepEqual(actionLabels, ['📋 复制小票图片', '⬇ 下载 PNG', '💬 复制配文'], 'public save bar has 3 actions');
      assert.equal(chips.length, 3, 'left column renders 3 structured status chips');
      assert.deepEqual([actualKey, actualTitle, width, height, samePng, bjtFileRe.test(filename)], [key, title, 1080, 1440, true, true]);
      pngs.add(await js(`document.querySelector('.receipt-preview img').src`));
      assert.equal(chips[1], ticket, `ticket chip matches ${ticket}`);
      if (key.startsWith('unknown')) {
        assert.equal(chips[0], '环境未知');
        assert.ok(readout.includes('环境未知'), readout);
      } else if (key !== 'banned') {
        const knownCount = env.filter((i) => i < 5).length;
        assert.ok(readout.includes(knownCount ? `点亮了 ${knownCount} 类` : '没有勾选任何环境项'));
      }
      assert.ok(advice.length >= 2 && advice.length <= 3, `${key} emits 2-3 advice tips`);
      assert.equal([dialogOpen, dialogImage].every(Boolean), true, 'fallback dialog shows the same PNG');
      const drawn = await js(`cardText.splice(0).join(' | ')`);
      assert.ok(drawn.includes(title), 'receipt prints title');
      assert.match(drawn, /CLOUDMIRROR 云镜[\s\S]*\d{4}-\d{2}-\d{2} \d{2}:\d{2} 北京时间/, 'receipt prints Beijing date and time');
      if (key === 'banned') assert.ok(drawn.includes('封号战损（通常不退月费）'), 'banned receipt explains loss eyebrow');
      else if (key === 'prospect') assert.ok(drawn.includes('还没买 · 先看避坑'), 'prospect receipt explains waiting eyebrow');
      else assert.ok(drawn.includes('月费回本倍率 · 自估'), 'active receipt explains ratio eyebrow');
      assert.ok(drawn.includes('CLAUDE 风控体检小票') && drawn.includes('Dario = Claude 母公司 Anthropic CEO') && drawn.includes('cloudmirror.dev'));
      assert.ok(drawn.includes('扫码测测你在哪一格'), 'public receipt includes scan lure');
      assert.equal(drawn.includes('退款找 Apple') || drawn.includes('reportaproblem'), false, 'public receipt excludes refund text');
      assert.equal(drawn.includes('环境：环境'), false, 'receipt must not duplicate 环境： prefix');
      assert.equal(drawn.includes('印 · '), false, 'receipt must use ✓ instead of 印 · ');
      if (key === 'banned') assert.ok(drawn.includes('血亏 $20'), 'banned receipt prints giant loss value');
      if (stamped) {
        assert.ok(drawn.includes(`✓ ${title}`), 'receipt canvas stamps the hit quadrant');
        assert.ok(drawn.includes('10 秒快测 6 类风控因素预览') && drawn.includes('实测后留档 · 非告警'), 'stamped quiz receipt keeps 6-grid preview above 2x2 quadrants');
      } else {
        assert.equal(drawn.includes('✓ '), false, 'unstamped receipt omits ✓ stamp');
        assert.ok(drawn.includes('10 秒快测 6 类风控因素预览') && drawn.includes('实测后留档 · 非告警'), 'unstamped quiz receipt draws 6-grid preview');
      }
      const images = await js(`drawnImages.splice(0)`);
      assert.ok(images.some(([src, w, x, y, dw, dh]) => src.endsWith(`${memeKey}.webp`) && w === 420 && [x, y, dw, dh].join() === '90,276,360,360'), `meme ${memeKey} painted at 90,276,360,360`);
    }
    assert.equal(pngs.size, QUADRANTS.length, 'every plan/quadrant combination paints its own receipt');
    const uxPolish = await js(`(async () => {
      // Switch to active so 8 usage tiers are visible.
      document.querySelector('[data-quiz-block="status"] .quiz-options').children[1].click();
      const envButtons = [...document.querySelectorAll('[data-quiz-block="env"] .quiz-options button')].map(n => n.textContent);
      const planButtons = [...document.querySelectorAll('[data-quiz-block="plan"] .quiz-options button')].map(n => n.textContent);
      const usageButtons = [...document.querySelectorAll('[data-quiz-block="usage"] .quiz-options button')].map(n => n.textContent);
      const regionLabel = document.querySelector('.region-label').textContent;
      const regionButtons = [...document.querySelectorAll('.region-picks button')].map(n => n.textContent);
      const ctaText = document.querySelector('.quiz-cta a').textContent;
      // Check unsure action strip copies friendly lightweight prompt (no $200 hardcoded).
      const unsure = document.querySelector('[data-quiz-block="env"] .btn-unsure');
      if (unsure.getAttribute('aria-pressed') !== 'true') unsure.click();
      const hasStrip = !!document.querySelector('.unsure-cta');
      let copied = '';
      navigator.clipboard.writeText = (text) => { copied = text; return Promise.resolve(); };
      document.querySelector('.unsure-cta button').click();
      await Promise.resolve();
      const stripFeedback = document.querySelector('.unsure-cta .copy-feedback').textContent;
      unsure.click();
      const stripGone = !document.querySelector('.unsure-cta');
      // Check social caption copy button works.
      document.querySelectorAll('.quiz-actions button')[1].click();
      await Promise.resolve();
      const captionCopied = copied;
      // Check $220 is never split mid-token on canvas
      cardText.length = 0;
      [...document.querySelectorAll('[data-quiz-block="plan"] .quiz-options button')].find(n => n.textContent.startsWith('Ultra')).click();
      const apple = document.querySelector('#quiz-apple');
      if (apple.checked) apple.click();
      const extra = document.querySelector('#quiz-extra');
      extra.value = '20';
      extra.dispatchEvent(new Event('input'));
      await new Promise(resolve => setTimeout(resolve, 250));
      const drawn220 = cardText.slice();
      return { envButtons, planButtons, usageButtons, regionLabel, regionButtons, ctaText, hasStrip, copied, captionCopied, stripFeedback, stripGone, drawn220 };
    })()`);
    assert.ok(uxPolish.envButtons[0].includes('Clash') && uxPolish.envButtons[1].includes('hosts') && uxPolish.envButtons[2].includes('VPS') && uxPolish.envButtons[3].includes('国行 / 港行 Mac') && uxPolish.envButtons[4].includes('Tailscale'));
    assert.equal(uxPolish.envButtons[5], '都没有（纯家用常规环境）');
    assert.equal(uxPolish.envButtons[6], '看不懂 / 懒得猜 → 直接丢给 Agent 替我查');
    assert.equal(uxPolish.usageButtons.length, 8, 'active mode renders all 8 usage tiers Lv.0-Lv.7');
    assert.ok(uxPolish.usageButtons[0].includes('Lv.0') && uxPolish.usageButtons[7].includes('Lv.7'));
    assert.equal(uxPolish.regionLabel, '你在假装自己是哪里的朋友？（小票顶部玩梗）');
    assert.deepEqual(uxPolish.regionButtons, ['新加坡', '美国', '日本', '英国', '不显示']);
    assert.equal(uxPolish.ctaText, '想拿带真实出口地区 + 实测账单 + 钢印的真小票？去 03 一键给 Agent ↓');
    assert.equal(uxPolish.hasStrip, true);
    assert.equal(uxPolish.stripFeedback, '已复制');
    assert.equal(uxPolish.stripGone, true);
    const pubCapLines = uxPolish.captionCopied.split('\n');
    assert.equal(pubCapLines.length, 5, 'public caption copy emits 4 lines + 1 blank line');
    assert.ok(pubCapLines[0].startsWith('「') && pubCapLines[0].endsWith('」'));
    assert.equal(pubCapLines[1], '');
    assert.doesNotMatch(uxPolish.captionCopied, /[#*]/);
    const blogCheck = await js(`(() => {
      const navGuide = document.querySelector('header nav a[href="./guide/"]');
      const firstCard = document.querySelector('#articles .article-grid a');
      const heroLink = document.querySelector('.hero-sources a[href="./guide/"]');
      const allExt = [...document.querySelectorAll('a[href^="https://"]')];
      return {
        navText: navGuide?.textContent,
        navHref: navGuide?.getAttribute('href'),
        navTarget: navGuide?.getAttribute('target'),
        firstHref: firstCard?.getAttribute('href'),
        firstTarget: firstCard?.getAttribute('target'),
        firstTitle: firstCard?.querySelector('strong')?.textContent,
        firstSub: firstCard?.querySelector('span')?.textContent,
        heroHref: heroLink?.getAttribute('href'),
        heroTarget: heroLink?.getAttribute('target'),
        extCount: allExt.length,
        xCount: document.querySelectorAll('a[href="https://x.com/bylixing"]').length,
        badExt: allExt.filter(a => a.target !== '_blank' || a.rel !== 'noopener noreferrer').map(a => a.href),
      };
    })()`);
    assert.deepEqual(blogCheck, {
      navText: '深度长文', navHref: './guide/', navTarget: null,
      firstHref: './guide/', firstTarget: null,
      firstTitle: '全景长文 · 185 个监控字段，到底哪一条会让你封号？',
      firstSub: '站内图文完整版（11 张图解 · 不跳出站外）',
      heroHref: './guide/', heroTarget: null,
      extCount: 14,
      xCount: 3,
      badExt: [],
    });
    assert.ok(uxPolish.drawn220.some(line => line.includes('$220')), '$220 stays intact in a single canvas line');
    assert.equal(uxPolish.drawn220.some(line => /\$2$/.test(line)), false, 'canvas never breaks $220 into $2 / 20');
    const liveCost = await js(`(async () => {
      const buttons = () => [...document.querySelectorAll('[data-quiz-block="plan"] .quiz-options button')];
      buttons().find((node) => node.textContent.startsWith('Ultra')).click();
      const apple = document.querySelector('#quiz-apple');
      if (!apple.checked) apple.click();
      const extra = document.querySelector('#quiz-extra');
      extra.focus();
      extra.value = '30';
      extra.dispatchEvent(new Event('input'));
      const focused = document.activeElement === extra;
      const ticket = document.querySelectorAll('.status-chips .status-chip')[1].textContent;
      const ohNote = document.querySelector('.receipt-note')?.textContent || '';
      buttons().find((node) => node.textContent.startsWith('Team 标准')).click();
      const teamDisabled = document.querySelector('#quiz-apple').disabled === true;
      const teamTicket = document.querySelectorAll('.status-chips .status-chip')[1].textContent;
      const teamAdvice = document.querySelector('.advice-box').textContent;
      cardText.length = 0;
      buttons().find((node) => node.textContent.startsWith('Ultra')).click();
      const bill = document.querySelector('#opt-bill');
      if (!bill.checked) bill.click();
      const cta = document.querySelector('.quiz-cta a');
      cta.addEventListener('click', (event) => event.preventDefault(), { capture: true });
      cta.click();
      const agentOhNote = document.querySelector('#bill-apple-note')?.textContent || '';
      await new Promise(resolve => setTimeout(resolve, 250));
      return { focused, ticket, ohNote, agentOhNote, teamDisabled, teamTicket, teamAdvice, prompt: document.querySelector('#agent-prompt').value, drawnOh: cardText.slice().join(' ') };
    })()`);
    assert.equal(liveCost.focused, true, 'public extra cost field keeps focus');
    assert.match(liveCost.ticket, /实付 \$280/);
    assert.match(liveCost.ohNote, /Claude 只收官价 \$200；多出的 \$80/);
    assert.match(liveCost.agentOhNote, /Claude 只收官价 \$200；多出的 \$80/);
    assert.match(liveCost.drawnOh, /总投入 \$280/);
    assert.match(liveCost.drawnOh, /官价 \$200 · 损耗 \$80/);
    assert.equal(liveCost.teamDisabled, true);
    assert.match(liveCost.teamTicket, /Team 标准 \$25/);
    assert.doesNotMatch(liveCost.teamTicket, /苹果税/);
    assert.match(liveCost.prompt, /--plan-usd 280/);
    assert.match(liveCost.teamAdvice, /12 月旧版桌面测试/);
    // Test unsure strip copies friendly profile prompt (not intrusive/$200).
    const unsurePrompt = await js(`(async () => {
      let out = '';
      navigator.clipboard.writeText = (text) => { out = text; return Promise.resolve(); };
      document.querySelector('[data-quiz-block="env"] .btn-unsure').click();
      document.querySelector('.unsure-cta button').click();
      await Promise.resolve();
      document.querySelector('[data-quiz-block="env"] .btn-unsure').click();
      return out;
    })()`);
    assert.match(unsurePrompt, /--profile friendly/);
    assert.doesNotMatch(unsurePrompt, /--plan-usd 200/);
    assert.deepEqual(await js(`(() => {
      const buttons = () => [...document.querySelectorAll('[data-quiz-block="entry"] .quiz-options button')];
      const on = () => buttons().filter((button) => button.getAttribute('aria-pressed') === 'true').map((button) => button.textContent);
      buttons()[1].click();
      const two = on().length;
      buttons()[0].click();
      const desktopOnly = on();
      const desktop = buttons().find((button) => button.textContent === '电脑桌面版');
      desktop.click();
      const cleared = on().length;
      buttons()[0].click();
      return [two, desktopOnly.length, desktopOnly[0], cleared, desktop.disabled, on()];
    })()`), [2, 1, '电脑桌面版', 0, false, ['终端 Claude Code']], 'entry multi-select toggles freely including empty');
    await play(1, 1, 2, [0, 2, 4]);
    assert.equal(await js(`document.querySelector('#quiz-stage').dataset.quadrant`), 'check_over');
    assert.match(await js(`document.querySelector('#quiz-stage .env-readout').textContent`), /样本示例：clash/);
    assert.equal(await js(`location.hash`), '#quiz');

    // Four-tab evidence lab: checks, dictionary, client comparison, counts and timeline.
    const lab = async (id) => {
      await js(`document.querySelector('[data-tab="${id}"]').click()`);
      return js(`[...document.querySelectorAll('.lab-panel')].filter(node => !node.hidden).map(node => node.id)`);
    };
    assert.deepEqual(await lab('checks'), ['lab-checks']);
    assert.equal(await js(`document.querySelectorAll('#rule-cards .rule-card').length`), 6);
    assert.deepEqual(await js(`[...document.querySelectorAll('#rule-cards .rule-card')].map(node => node.dataset.rule)`), ['R1', 'R2', 'R3', 'R4', 'R5', 'R6']);
    const ruleText = await js(`document.querySelector('#rule-cards').textContent`);
    assert.ok(ruleText.includes('正常也会命中：'));
    for (const marker of ['Clash', '7890', '10808', 'hosts', 'Charles', 'Machine UUID', 'Docker', '东八区', 'CN/HK']) assert.ok(ruleText.includes(marker), marker);
    assert.equal(ruleText.includes('185'), false, 'rule cards do not splash the retired count');
    assert.equal(await js(`document.querySelectorAll('#lab .faq-fold').length`), 3);
    assert.equal(await js(`document.querySelector('#lab .faq-fold').open`), false);
    assert.match(await js(`document.querySelector('.evidence-bar').textContent`), /A\/B 官方披露与源码实锤/);
    assert.equal(await js(`document.body.innerText.includes('口径速览')`), false);
    assert.match(await js(`document.querySelector('#rule-version').textContent`), /规则库 v/);
    assert.deepEqual(await lab('dict'), ['lab-dict']);
    assert.equal(await js(`document.querySelectorAll('#dict-filters button').length`), 9);
    const search = async (value) => js(`(async () => {
      const input = document.querySelector('#dict-search');
      input.value = ${JSON.stringify(value)};
      input.dispatchEvent(new Event('input'));
      await new Promise(resolve => setTimeout(resolve, 0));
      return [...document.querySelectorAll('#dict-results .dict-item')].map(node => [node.dataset.key, node.className, node.textContent]);
    })()`);
    const clash = await search('clash');
    assert.ok(clash.some(([key, , text]) => key === 'clash' && text.includes('代理与翻墙') && text.includes('7890')), 'clash hits the reversed sample with its port');
    assert.ok(clash.some(([key, , text]) => key === 'proxy_and_vpn' && text.includes('本地补充')), 'clash also hits the local extension');
    const oneApi = await search('one-api');
    assert.deepEqual(oneApi.map(([key]) => key), ['api_relay']);
    assert.ok(oneApi[0][2].includes('接口中转与账号切换') && oneApi[0][2].includes('8317'));
    assert.equal((await search('zzz-nothing')).length, 0);
    assert.equal(await js(`document.querySelector('#dict-results .dict-empty').textContent`), '没有匹配的软件或端口。');
    await js(`const input = document.querySelector('#dict-search'); input.value = ''; input.dispatchEvent(new Event('input')); document.querySelector('#dict-filters button:nth-child(2)').click()`);
    assert.deepEqual(await js(`[...document.querySelectorAll('#dict-results .dict-item')].map(node => node.dataset.key).sort()`),
      ['clash', 'proxifier', 'proxy_and_vpn', 'shadowsocks', 'sing_box', 'socks', 'squid', 'tunnel', 'v2ray']);
    assert.equal(await js(`[...document.querySelectorAll('#dict-filters button')].filter(node => node.getAttribute('aria-pressed') === 'true').length`), 1);
    assert.deepEqual(await lab('clients'), ['lab-clients']);
    assert.equal(await js(`document.querySelectorAll('#client-table thead th').length`), 3, '3-column plain-language client table');
    assert.equal(await js(`document.querySelectorAll('#client-table tbody tr').length`), 4);
    const clientTableText = await js(`document.querySelector('#lab-clients').innerText`);
    for (const jargon of ['umber-finch.bin', 'ion-dist.asar', '20.3155.1', 't2003.bin', 'android_mossy_pebble', 'OTEL_RESOURCE_INCLUDE_HOST']) {
      assert.equal(clientTableText.includes(jargon), false, `client table must drop jargon ${jargon}`);
    }
    assert.match(await js(`document.querySelector('#client-notes a').href`), /references\/01-claude-probes\.md$/);
    assert.match(await js(`document.querySelector('#lab .faq-folds').textContent`), /这里的检测能预测封号吗？准不准？/);
    assert.match(await js(`document.querySelector('#lab .faq-folds').textContent`), /reportaproblem\.apple\.com/);
    assert.equal(await js(`document.querySelector('[data-tab="counts"], #lab-counts, #timeline')`), null);
    assert.match(await js(`document.querySelector('a[href^="https://symbolic.software/"]').textContent`), /Symbolic Software/);
    await js(`document.querySelector('#tab-checks').focus()`);
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowRight', code: 'ArrowRight', windowsVirtualKeyCode: 39 });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'ArrowRight', code: 'ArrowRight', windowsVirtualKeyCode: 39 });
    assert.equal(await js(`document.activeElement.dataset.tab`), 'dict');
    assert.deepEqual(await lab('checks'), ['lab-checks']);

    assert.equal(requests.filter((url) => url === landingAnalytics).length, 1);
    assert.ok(memes.every((url) => requests.includes(url)), 'all four memes load');
    noUnexpectedRequests(publicUrl, landingAnalytics, ...assets, ...memes);
    assert.deepEqual(errors, []);

    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await open(publicUrl);
    assert.equal(await fits(), true, 'mobile: no horizontal overflow');
    assert.ok(await js(`document.documentElement.scrollHeight > 1000`));
    const mobileAudit = await js(`(() => {
      const vis = (el) => { if (!el) return false; const s = getComputedStyle(el); const r = el.getBoundingClientRect(); return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0; };
      const nav = document.querySelector('.landing-nav').getBoundingClientRect();
      const sample = document.querySelector('.hero-sample').getBoundingClientRect();
      const statusBtns = [...document.querySelectorAll('.status-picks .btn')].map((b) => Math.round(b.getBoundingClientRect().top));
      const posterTop = Math.round(document.querySelector('.receipt-preview img').getBoundingClientRect().top);
      const adviceTop = Math.round(document.querySelector('.advice-box').getBoundingClientRect().top);
      return {
        navH: Math.round(nav.height),
        sampleTop: Math.round(sample.top),
        sampleBottom: Math.round(sample.bottom),
        heroPointsVisible: vis(document.querySelector('.hero-points')),
        mobilePillsVisible: vis(document.querySelector('.hero-mobile-pills')),
        saveTipVisible: vis(document.querySelector('.mobile-save-tip')),
        saveTipText: document.querySelector('.mobile-save-tip')?.textContent || '',
        relayTipVisible: vis(document.querySelector('.mobile-relay-tip')),
        relayTipText: document.querySelector('.mobile-relay-tip')?.textContent || '',
        statusRowSpread: Math.max(...statusBtns) - Math.min(...statusBtns),
        posterAboveAdvice: posterTop < adviceTop,
      };
    })()`);
    assert.ok(mobileAudit.navH <= 64, `mobile topbar height ${mobileAudit.navH}px must be <= 64px`);
    assert.ok(mobileAudit.sampleTop < 460 && mobileAudit.sampleBottom <= 900, `mobile hero sample (${mobileAudit.sampleTop}..${mobileAudit.sampleBottom}) must sit in first screen`);
    assert.equal(mobileAudit.heroPointsVisible, false, 'mobile hides verbose hero-points');
    assert.equal(mobileAudit.mobilePillsVisible, true, 'mobile shows compact trust pills');
    assert.equal(mobileAudit.saveTipVisible, true, 'mobile shows WeChat long-press save tip');
    assert.match(mobileAudit.saveTipText, /微信里直接长按上方小票图片/);
    assert.equal(mobileAudit.relayTipVisible, true, 'mobile shows WeChat file transfer relay tip');
    assert.match(mobileAudit.relayTipText, /微信文件传输助手/);
    assert.ok(mobileAudit.statusRowSpread <= 4, `mobile status picks stay in 1 row (spread ${mobileAudit.statusRowSpread}px)`);
    assert.equal(mobileAudit.posterAboveAdvice, true, 'mobile 02 puts poster image above advice box');
    const holderRect = await js(`(() => {
      const r = document.querySelector('.holder-field input').getBoundingClientRect();
      return { w: Math.round(r.width), h: Math.round(r.height) };
    })()`);
    assert.ok(holderRect.h >= 32 && holderRect.h <= 56, `mobile holder input height ${holderRect.h}px must be 32..56px`);
    assert.ok(holderRect.w >= 300, `mobile holder input width ${holderRect.w}px must be >= 300px`);
    // Verify A7s anonymous events fire on real interactions and never leak holder nickname.
    const a7sAudit = await js(`(async () => {
      window.a7s.q = [];
      const nick = document.querySelector('#receipt-holder');
      nick.value = 'CANARY_NICK_99';
      nick.dispatchEvent(new Event('input', { bubbles: true }));
      // Trigger failure paths first: failed clipboard copy must NOT fire copy events.
      navigator.clipboard.writeText = () => Promise.reject(new Error('denied'));
      document.execCommand = () => false;
      document.querySelector('#copy-agent').click();
      await Promise.resolve();
      const afterFail = (window.a7s.q || []).map((a) => a[0]);
      // Trigger success paths across 02 / 03 / 04.
      navigator.clipboard.writeText = () => Promise.resolve();
      document.querySelector('[data-quiz-block="status"] .quiz-options').children[2].click();
      const banTeam = [...document.querySelectorAll('.appeal-card a')].find((a) => a.textContent === '查雷点');
      banTeam.addEventListener('click', (e) => e.preventDefault(), { capture: true });
      banTeam.click();
      document.querySelector('[data-quiz-block="status"] .quiz-options').children[1].click();
      [...document.querySelectorAll('.holder-row button')].find((b) => b.textContent.includes('换一句吐槽')).click();
      document.querySelectorAll('.quiz-actions button')[1].click();
      document.querySelector('#copy-agent').click();
      await new Promise((r) => setTimeout(r, 30));
      document.querySelector('[data-tab="dict"]').click();
      const raw = JSON.stringify(window.a7s.q || []);
      const events = (window.a7s.q || []).map((a) => [a[0], a[1]]);
      return { afterFail, raw, events };
    })()`);
    assert.deepEqual(a7sAudit.afterFail, [], 'failed copy must not emit agent_prompt_copied');
    assert.equal(a7sAudit.raw.includes('CANARY_NICK_99'), false, 'a7s queue must never contain holder nickname');
    const eventMap = new Map();
    for (const [name, props] of a7sAudit.events) {
      if (!eventMap.has(name)) eventMap.set(name, []);
      eventMap.get(name).push(props);
    }
    assert.deepEqual(eventMap.get('quiz_started'), [{ account_status: 'banned' }], 'quiz_started fires only once on first click');
    assert.deepEqual(eventMap.get('ban_help_clicked'), [{ channel: 'team' }]);
    assert.ok(eventMap.get('receipt_quote_rerolled')?.length === 1 && eventMap.get('receipt_quote_rerolled')[0].quadrant);
    assert.ok(eventMap.get('receipt_shared')?.some((p) => p.method === 'copy_caption' && typeof p.has_region === 'boolean'));
    assert.ok(eventMap.get('agent_prompt_copied')?.some((p) => p.profile && (p.network === 'on' || p.network === 'off') && (p.bill === 'on' || p.bill === 'off')));
    assert.deepEqual(eventMap.get('lab_tab_switched'), [{ tab: 'dict' }]);
    await play(1, 2, 2, [0, 1, 2]);
    assert.equal(await js(`document.querySelector('#quiz-stage').dataset.quadrant`), 'check_over');
    await lab('clients');
    assert.equal(await fits(), true, 'client table does not overflow at 390px');
    await lab('dict');
    assert.equal(await fits(), true);
    assert.deepEqual(errors, []);
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    await open(guideUrl);
    assertCleanBodyText(await js(`document.body.innerText`), 'guide/index.html');
    const guideLinks = await js(`(() => {
      const allExt = [...document.querySelectorAll('a[href^="http"]')];
      return {
        xCount: document.querySelectorAll('a[href="https://x.com/bylixing"]').length,
        badExt: allExt.filter(a => a.target !== '_blank' || a.rel !== 'noopener noreferrer').map(a => a.href),
      };
    })()`);
    assert.deepEqual(guideLinks, { xCount: 3, badExt: [] });
    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    assert.equal(await fits(), true, 'guide mobile: no horizontal overflow');
    assert.deepEqual(errors, []);
  } finally {
    await browser.dispose();
  }
});
