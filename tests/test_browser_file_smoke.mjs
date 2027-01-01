// Required browser smoke: node --test tests/test_browser_file_smoke.mjs
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter, on, once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
    '--disable-sync', '--remote-debugging-pipe', `--user-data-dir=${profile}`, 'about:blank',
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
  const diffPath = path.join(dir, 'local-diff.html');
  const snapshotPath = path.join(dir, 'before.json');
  const jsonPath = path.join(dir, 'scan.json');
  const docsUrl = fileUrl(path.join(ROOT, 'docs/index.html'));
  const rawId = 'CANARY-CLOUDMIRROR-BROWSER';
  const digest = createHash('sha256').update(rawId).digest('hex').slice(0, 16);
  const canaries = [rawId, '/private/canary-browser', 'CANARYHOST', '203.0.113.77', digest, '</script><img onerror=alert(1)>'];
  const noCanaries = (text) => {
    for (const value of canaries) assert.ok(!text.includes(value), `browser payload leaks ${value}`);
  };
  const cli = (...args) => execFileSync('python3', [path.join(ROOT, 'scripts/client_check.py'), ...args], {
    encoding: 'utf8', timeout: 20_000,
    env: { ...process.env, HOME: dir, CLAUDE_CONFIG_DIR: path.join(dir, '.claude') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(path.join(dir, '.claude.json'), JSON.stringify({ userID: rawId }));
  const stdout = cli('--scan', '--report-html', scanPath);
  const scan = JSON.parse(stdout);
  writeFileSync(jsonPath, stdout);
  noCanaries(readFileSync(scanPath, 'utf8'));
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
    events.on('Runtime.exceptionThrown', ({ exceptionDetails }) => errors.push(exceptionDetails.text));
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
      const fillText = CanvasRenderingContext2D.prototype.fillText;
      CanvasRenderingContext2D.prototype.fillText = function (text, ...args) {
        window.cardText.push(text);
        return fillText.call(this, text, ...args);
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
    const tab = (name) => js(`new Promise(resolve => {
      addEventListener('hashchange', () => resolve(location.hash), { once: true });
      document.querySelector('[data-view="${name}"]').click();
    })`);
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
    assert.match(await js(`document.querySelector('.share-card').innerText`), /CloudMirror/);
    assert.equal(await js(`document.querySelector('#badge-rules').textContent`), `规则库 v${scan.rules_version}`);
    assert.equal(await js(`document.querySelector('#badge-tool').textContent`), `工具 ≥ v${scan.tool_version}`);
    assert.equal(await js(`document.querySelector('#digest-banner').hidden`), true);
    assert.equal(await tab('framework'), '#framework');
    assert.equal(await activeView(), 'framework');
    assert.ok(await js(`document.querySelectorAll('#framework h2').length`) > 1);
    assert.equal(await tab('simulator'), '#simulator');
    assert.equal(await activeView(), 'simulator');
    assert.ok(await js(`document.querySelectorAll('#simulator input[type=checkbox]').length`) > 0);
    assert.equal(await tab('report'), '#report');
    assert.equal(await activeView(), 'report');
    const preview = await js(`(async () => {
      document.querySelectorAll('.share-actions button')[1].click();
      const image = document.querySelector('#wechat-image');
      await image.decode();
      return image.naturalWidth;
    })()`);
    assert.ok(preview > 0, 'PNG preview must load under the strict CSP');
    assert.deepEqual(await js('cspViolations'), []);
    noUnexpectedRequests(fileUrl(scanPath));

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
    noCanaries(await js('document.body.innerText'));
    assert.deepEqual(await js('cspViolations'), []);
    noUnexpectedRequests(fileUrl(diffPath));

    await open(docsUrl);
    assert.equal(await activeView(), 'simulator');
    assert.equal(await tab('framework'), '#framework');
    assert.equal(await activeView(), 'framework');
    assert.equal(await tab('report'), '#report');
    assert.equal(await activeView(), 'report');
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

    await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dir, eventsEnabled: true });
    const progress = on(events, 'Browser.downloadProgress', { signal: t.signal });
    await js(`document.querySelector('.share-actions button').click()`);
    for await (const [{ state }] of progress) {
      assert.notEqual(state, 'canceled', 'PNG download canceled');
      if (state === 'completed') break;
    }
    const png = readFileSync(path.join(dir, 'cloudmirror-diff-card.png'));
    assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
    assert.ok(png.length > 1024);
    const drawn = await js(`cardText.join(' ')`);
    assert.match(drawn, /CloudMirror/);
    assert.match(drawn, /禁止直接对外转发/);
    noCanaries(drawn);
    assert.deepEqual(await js('cspViolations'), []);
    noUnexpectedRequests(docsUrl, ...['data.js', 'app.js', 'styles.css'].map((asset) => new URL(asset, docsUrl).href));
    assert.deepEqual(errors, []);
  } finally {
    await browser.dispose();
  }
});
