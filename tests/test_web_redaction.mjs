// Zero-dependency contract tests for the CloudMirror web front end (docs/app.js).
// Run: node --test tests/test_web_redaction.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const { agentPrompt, receiptModel, classifyEnvironment, environmentReadout, dictionaryEntries, computeMonthlyCost, computePowerTier, QUADRANT_ORDER, ENV_TOGGLES, DICTIONARY } = require(path.join(ROOT, 'docs/landing.js'));
const rules = require(path.join(ROOT, 'docs/data.js'));
globalThis.CLOUDMIRROR_RULES = rules;
const {
  evaluateSimulator, validateReportInput, sanitizeReportForShare, buildShareCardModel, buildRiskGrid, renderShareMarkdown, receiptCaption, selectMemeKey, regionGreeting, MAX_REPORT_BYTES,
} = require(path.join(ROOT, 'docs/app.js'));

const read = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');
const examples = JSON.parse(read('rules/report-schema.example.json'));
const CANARIES = [
  '/home/canaryuser/.claude.json',
  'canaryuser',
  'CANARYHOST',
  '203.0.113.77',
  '198.51.100.42',
  '2001:db8::42',
  'canarypass',
  'RAW_CANARY_ORG',
  'deadbeefcafebabe0123',
  '</script><img onerror=alert(1)>',
];

const landingHolder = require(path.join(ROOT, 'docs/landing.js')).sanitizeHolder;
const localHolder = require(path.join(ROOT, 'docs/app.js')).sanitizeHolder;
test('holder sanitization and receipt models', () => {
  for (const sanitize of [landingHolder, localHolder]) {
    assert.equal(sanitize(null), '');
    assert.equal(sanitize('  A\n B\u007f  C  '), 'A B C');
    assert.equal(sanitize('😀'.repeat(25)), '😀'.repeat(24));
  }
  const input = { type: 'report', kind: 'scan', report: examples.scan };
  const empty = buildShareCardModel(input, rules);
  assert.equal(renderShareMarkdown(empty).includes('持票人'), false);
  assert.match(renderShareMarkdown(empty), /模拟美国穿帮 · 你好，我的中国朋友/);
  assert.match(renderShareMarkdown(empty), /不含 IP \/ 城市 \/ 机房 \/ 进程 \/ 路径 \/ 对话明细，可安全分享。/);
  const name = '<img onerror=alert(1)>';
  const signed = buildShareCardModel(input, rules, name);
  assert.equal(signed.holder, name);
  assert.equal(signed.regionGreeting, '模拟美国穿帮 · 你好，我的中国朋友');
  assert.equal(signed.displayHolder, '模拟美国穿帮 · 你好，我的中国朋友 · ' + name);
  assert.equal(signed.regionHot, true);
  assert.ok(renderShareMarkdown(signed).includes(signed.displayHolder));
  assert.equal(renderShareMarkdown(signed).includes('持票人'), false);
  const hidden = buildShareCardModel(input, rules, name, false);
  assert.equal(hidden.regionGreeting, '');
  assert.equal(hidden.displayHolder, '持票人：' + name);
  assert.match(renderShareMarkdown(hidden), /不含国家 \/ IP \/ 机房 \/ 进程 \/ 路径 \/ 对话明细，可安全分享。/);
  assert.equal(renderShareMarkdown(hidden).includes('你好，我的'), false);
  const { model_pricing: { plans }, buffet_quadrants: quadrants } = rules.vendors.anthropic;
  const emptyPublic = receiptModel(plans, quadrants, 'Pro', 'under', [], 'cli');
  assert.equal(emptyPublic.holder, '');
  const emptyLines = emptyPublic.shares[0].split('\n');
  assert.equal(emptyLines.length, 5);
  assert.ok(emptyLines[0].startsWith('「') && emptyLines[0].endsWith('」'));
  assert.equal(emptyLines[1], '');
  assert.match(emptyLines[2], /^自测结果：/);
  assert.match(emptyLines[3], /^月付 \$20｜/);
  assert.match(emptyLines[4], /cloudmirror\.dev$/);
  assert.doesNotMatch(emptyPublic.shares[0], /[#*]|持票人/);
  const xss = '<script>alert(1)</script>';
  const expectedXss = Array.from(xss).slice(0, 24).join('');
  for (const raw of [name, xss]) {
    const expected = raw === xss ? expectedXss : raw;
    const publicSigned = receiptModel(plans, quadrants, 'Pro', 'under', [], 'cli', raw);
    assert.equal(publicSigned.holder, expected);
    assert.equal(publicSigned.shares.length, 3);
    const signedLines = publicSigned.shares[0].split('\n');
    assert.equal(signedLines.length, 5);
    assert.ok(signedLines[0].startsWith('「') && signedLines[0].endsWith('」'));
    assert.equal(signedLines[1], '');
    assert.equal(signedLines[0].startsWith(`${expected}｜`), false);
    assert.ok(signedLines[3].includes(`持票人：${expected}`));
  }
});

function assertNoCanary(text, label) {
  for (const needle of CANARIES) assert.equal(text.includes(needle), false, `${label} leaks ${needle}`);
}

const OFFLINE_ALLOWED_URLS = [
  'https://cloudmirror.dev/',
  'https://cloudmirror.dev/guide/',
  'https://x.com/bylixing',
  'https://github.com/zlxlabs/cloud-mirror',
];
function assertOfflineHtmlLinksOnly(html, label) {
  assert.equal(html.includes('a7s.ai'), false, `${label} must not contain a7s.ai`);
  for (const match of html.matchAll(/<(script|style)\b[^>]*>([\s\S]*?)<\/\1>/gi)) {
    assert.doesNotMatch(match[2], /https?:\/\//i, `${label} <${match[1]}> must not contain URLs`);
  }
  const stripped = html.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, '');
  const seen = new Set();
  const remainder = stripped.replace(/<a\b[^>]*>/gi, (tag) => {
    const hrefMatch = tag.match(/\bhref="(https?:\/\/[^"]*)"/i);
    if (!hrefMatch) return tag;
    const url = hrefMatch[1];
    assert.ok(OFFLINE_ALLOWED_URLS.includes(url), `${label} unexpected link URL: ${url}`);
    assert.match(tag, /\btarget="_blank"/, `${label} link missing target="_blank": ${tag}`);
    assert.match(tag, /\brel="noopener noreferrer"/, `${label} link missing rel="noopener noreferrer": ${tag}`);
    seen.add(url);
    return tag.replace(/\bhref="https?:\/\/[^"]*"/gi, '');
  });
  assert.doesNotMatch(remainder, /https?:\/\//i, `${label} contains URL outside allowed <a> tags`);
  for (const url of OFFLINE_ALLOWED_URLS) {
    assert.ok(seen.has(url), `${label} missing expected whitelisted link: ${url}`);
  }
}

function withCanaries(base) {
  const report = JSON.parse(JSON.stringify(base));
  report.tool_version = '1.0.0';
  report.include_digests = true;
  report.redaction_mode = 'include_digests';
  report.scanned_at_utc = '2027-01-01T01:00:00Z';
  report.summary = `用户 canaryuser 在 ${'/home/canaryuser'} 主机 CANARYHOST 出口 203.0.113.77 摘要 deadbeefcafebabe0123 </script><img onerror=alert(1)>`;
  report.local_environment_baseline = {
    hostname: 'CANARYHOST', user: 'canaryuser', path: '/home/canaryuser/.claude.json',
    network_egress: { ip: '203.0.113.77', raw: '</script><img onerror=alert(1)>' },
    digest: 'deadbeefcafebabe0123',
  };
  report.details = [{ anchor: '/home/canaryuser', before: { digest: 'deadbeefcafebabe0123' }, note: 'CANARYHOST' }];
  report.anchor_observations[0] = { ...report.anchor_observations[0], digest: 'deadbeefcafebabe0123', path: '/home/canaryuser' };
  report.observations = [
    { rule_id: 'R1', kind: 'process_pattern', category: 'clash', count: 2, evidence_level: 'B', summary: '</script><img onerror=alert(1)>' },
    { rule_id: 'canaryuser', kind: '/home/canaryuser', category: 'CANARYHOST', count: 1, evidence_level: 'D', summary: 'x' },
    { rule_id: 'R2', kind: 'telemetry', category: '/home/canaryuser', count: 3, evidence_level: 'B', summary: '203.0.113.77' },
  ];
  return report;
}

test('public and offline templates have separate active assets', () => {
  const landing = read('docs/index.html');
  const analyticsStub = '<script>window.a7s=window.a7s||function(){(window.a7s.q=window.a7s.q||[]).push(arguments)};</script>';
  const analytics = '<script defer data-site="s_lcese2s4" data-scroll-depth data-outbound-links data-url-privacy="standard" referrerpolicy="no-referrer" src="https://a7s.ai/js/a7s-privacy.js"></script>';
  const head = landing.match(/<head>[\s\S]*?<\/head>/)[0];
  assert.equal(landing.split('https://a7s.ai/js/a7s-privacy.js').length - 1, 1);
  assert.equal(landing.split('window.a7s=window.a7s||function').length - 1, 1);
  assert.ok(head.includes(`${analyticsStub}\n${analytics}`));
  assert.equal(landing.includes('s_ur9yhdil'), false);
  for (const file of ['docs/landing.js', 'docs/app.js']) {
    const source = read(file);
    assert.equal(source.includes('发 X/朋友圈推荐'), false, `${file} still says 发 X/朋友圈推荐`);
    assert.equal(source.includes('公开发群/X'), false, `${file} still says 公开发群/X`);
  }
  assert.doesNotMatch(landing, /integrity=|src="app.js"|type="file"|cloudmirror-report-data/);
  assert.match(landing, /<link rel="icon" type="image\/svg\+xml" href="favicon\.svg">/);
  assert.match(landing, /class="landing-brand"[^>]*><svg class="brand-icon" aria-hidden="true"/);
  assert.match(landing, /class="sample-meme" src="memes\/check_under\.webp"/);
  assert.match(landing, /你好，我的中国朋友/);
  assert.doesNotMatch(landing, /id="run-terminal"|id="tab-counts"|口径速览/);
  assert.match(landing, /id="opt-network" checked/);
  assert.match(landing, /value="intrusive" checked/);
  assert.match(landing, /基础体检（隐私友好型）/);
  assert.match(landing, /深度体检（隐私侵入型 · 推荐）/);
  assert.match(landing, /深度\+会话统计（臭不要脸型）/);
  assert.match(landing, /刚被封号？先查哪踩雷 →/);
  assert.match(landing, /这里的检测能预测封号吗？准不准？/);
  assert.doesNotMatch(landing, /拿到你的真实 1080×1440 风控体检小票/);
  assert.match(landing, /用 cloud-mirror 拍快照并在清理后做对比/);
  assert.match(landing, /class="faq-fold"/);
  assert.match(landing, /6 类具体查什么/);
  assert.match(landing, /证据口径：A\/B 官方披露与源码实锤/);
  const favicon = read('docs/favicon.svg');
  assert.ok(Buffer.byteLength(favicon) < 1500, `favicon.svg is ${Buffer.byteLength(favicon)} bytes`);
  assert.match(favicon, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 64 64">/);
  assert.doesNotMatch(favicon, /<text\b/i);
  assert.match(landing, /<link rel="canonical" href="https:\/\/cloudmirror\.dev\/">/);
  assert.match(landing, /property="og:image" content="https:\/\/cloudmirror\.dev\/og-card\.png"/);
  assert.match(landing, /property="og:url" content="https:\/\/cloudmirror\.dev\/"/);
  assert.match(landing, /name="twitter:image" content="https:\/\/cloudmirror\.dev\/og-card\.png"/);
  for (const file of ['docs/index.html', 'docs/landing.js', 'docs/receipt.js', 'docs/app.js', 'docs/CNAME', 'README.md', 'SKILL.md']) {
    assert.doesNotMatch(read(file), /cloudmirror\.zlxlabs\.com/, file);
  }
  assert.match(landing, /name="twitter:card" content="summary_large_image"/);
  assert.equal(read('docs/CNAME'), 'cloudmirror.dev\n');
  const og = readFileSync(path.join(ROOT, 'docs/og-card.png'));
  assert.equal(og.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
  assert.deepEqual([og.readUInt32BE(16), og.readUInt32BE(20)], [1200, 630]);
  assert.ok(og.length < 120_000, `og-card.png is ${og.length} bytes`);
  for (const word of ['从菜单到实机', '三张收据', '自助餐牌桌', '改指路牌', '贴胶带', '男女全套', '礼貌敲门版', '悬剑', '185 项检查逐条说清', '把上面的指令', '专业版：给想较真的你']) {
    assert.equal(landing.includes(word), false, `landing still says ${word}`);
  }
  const order = ['class="scene hero"', 'id="quiz"', 'id="agent-copy"', 'id="lab"', 'id="articles"'].map((marker) => landing.indexOf(marker));
  assert.ok(order.every((pos) => pos > 0), 'all 5 scenes exist');
  assert.deepEqual(order, [...order].sort((a, b) => a - b), 'landing scene order is Hero -> #quiz -> #agent-copy -> #lab -> #articles');
  assert.equal(landing.includes('你的 Claude 月费吃回本了吗'), false, 'landing must not use subscription-payback main title');
  assert.match(landing, /<title>[^<]*容易触发风控吗？/);
  assert.match(landing, /property="og:title" content="[^"]*容易触发风控吗？"/);
  assert.match(landing, /property="og:description" content="[^"]*风控[^"]*月费吃回本没有/);
  assert.match(landing, /class="sample-brand">CLOUDMIRROR 云镜<\/span>\s*<span class="sample-time">\d{4}-\d{2}-\d{2} \d{2}:\d{2} 北京时间<\/span>/);
  assert.match(landing, /封号战损（通常不退月费）/);
  assert.match(landing, /血亏 \$200/);
  assert.equal((landing.match(/Dario 天使投资人/g) || []).length, 1, 'hero sample must not duplicate Dario 天使投资人');
  assert.match(read('docs/landing.js'), /月费回本倍率 · 自估/);
  assert.match(read('docs/landing.js'), /CLOUDMIRROR_RECEIPT/);
  assert.match(read('docs/app.js'), /近 30 天月费回本倍率/);
  assert.match(read('docs/app.js'), /CLOUDMIRROR_RECEIPT/);
  assert.ok(landing.indexOf('<script defer src="data.js"></script>') < landing.indexOf('<script defer src="receipt.js"></script>'), 'landing loads data.js before receipt.js');
  assert.ok(landing.indexOf('<script defer src="receipt.js"></script>') < landing.indexOf('<script defer src="landing.js"></script>'), 'landing loads receipt.js before landing.js');
  assert.match(landing, /<h1 id="hero-title">你的 Claude 环境，<br>容易触发风控吗？/);
  assert.equal(read('docs/report.html').includes('Dario 自助餐'), false, 'report.html drops legacy alt text');
  assert.match(read('docs/report.html'), /CLAUDE 风控体检小票/);
  assert.ok(landing.indexOf('id="opt-network"') < landing.indexOf('id="opt-bill"'), 'network check option precedes bill bonus option');
  assert.match(landing, /锦上添花：顺便算近 30 天 Claude Code 回本账单/);
  assert.match(landing, /id="opt-bill"[^>]*checked/, 'opt-bill is checked by default');
  assert.match(landing, /云端 Agent 帮你看结果时，它能读到这份脱敏汇总/);
  for (const id of ['quiz', 'simulator', 'agent-copy', 'lab', 'framework', 'report', 'articles']) assert.equal(landing.split(`id="${id}"`).length - 1, 1, id);
  assert.match(landing, /href="https:\/\/www\.anthropic\.com\/transparency"/);
  assert.match(landing, /href="https:\/\/www\.anthropic\.com\/legal\/consumer-terms"/);
  assert.match(landing, /href="https:\/\/symbolic\.software\/blog\/2026-12-29-umber-finch\/"/);
  const landingCss = read('docs/landing.css');
  assert.match(landing, /<link rel="stylesheet" href="landing.css">/);
  assert.equal(read('docs/report.html').includes('landing.css'), false, 'the offline report must not load landing.css');
  assert.doesNotMatch(landingCss, /https?:\/\/|@import|url\(/);
  for (const key of QUADRANT_ORDER) {
    const meme = readFileSync(path.join(ROOT, 'docs/memes', `${key}.webp`));
    assert.ok(meme.length < 60_000, `${key}.webp is ${meme.length} bytes`);
    assert.equal(meme.subarray(0, 4).toString(), 'RIFF');
    assert.ok(read('docs/landing.js').includes('memes/${key}.webp'), 'every meme is addressed by the landing script');
  }
  const mainBlogUrl = 'https://zj1123581321.com/posts/270102-claude-risk-panorama-and-cloudmirror/';
  for (const article of ['', 'posts/260328-claude-code-risk-model-philosophy/', 'posts/260331-claude-code-telemetry-dont-disable/', 'posts/261008-claude-code-high-cost-maintenance/']) {
    assert.ok(landing.includes(`href="https://zj1123581321.com/${article}"`), article);
  }
  assert.match(landing, /<a class="nav-desktop-only" href="\.\/guide\/">深度长文<\/a>/);
  const articleGrid = landing.match(/<div class="door-grid article-grid">([\s\S]*?)<\/div>/)[1];
  assert.match(articleGrid, /^\s*<a class="paper" href="\.\/guide\/"><strong>全景长文 · 185 个监控字段，到底哪一条会让你封号？<\/strong><span>站内图文完整版（11 张图解 · 不跳出站外）<\/span><\/a>/);
  assert.equal((articleGrid.match(/<a class="paper"/g) || []).length, 6, 'article grid has 6 cards');
  assert.ok(articleGrid.includes('href="https://x.com/bylixing"'), 'article grid includes X card');
  assert.equal(landing.split('https://x.com/bylixing').length - 1, 3, 'index.html includes 3 X follow links');
  const heroSources = landing.match(/<p class="small muted hero-sources">([\s\S]*?)<\/p>/)[1];
  assert.ok(heroSources.includes('href="./guide/">185 个监控字段拆解</a>'), 'hero-sources links locally to ./guide/');
  assert.ok(read('README.md').includes(mainBlogUrl), 'README includes main blog post link');
  const externalAnchors = landing.match(/<a\b[^>]*href="https:\/\/[^"]+"[^>]*>/g) || [];
  assert.equal(externalAnchors.length, 13, `expected 13 external anchors in index.html, got ${externalAnchors.length}`);
  for (const tag of externalAnchors) {
    assert.match(tag, /\btarget="_blank"/, `external link missing target="_blank": ${tag}`);
    assert.match(tag, /\brel="noopener noreferrer"/, `external link missing rel="noopener noreferrer": ${tag}`);
  }
  const guideHtml = read('docs/guide/index.html');
  assert.equal(guideHtml.split('https://x.com/bylixing').length - 1, 3, 'guide/index.html includes 3 X follow links');
  const guideExternalAnchors = guideHtml.match(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/g) || [];
  assert.ok(guideExternalAnchors.length >= 3, 'guide/index.html has external anchors');
  for (const tag of guideExternalAnchors) {
    assert.match(tag, /\btarget="_blank"/, `guide external link missing target="_blank": ${tag}`);
    assert.match(tag, /\brel="noopener noreferrer"/, `guide external link missing rel="noopener noreferrer": ${tag}`);
  }
  const landingJs = read('docs/landing.js');
  for (const evt of ['quiz_started', 'receipt_shared', 'receipt_quote_rerolled', 'agent_prompt_copied', 'ban_help_clicked', 'lab_tab_switched']) {
    assert.ok(landingJs.includes(`'${evt}'`), `landing.js missing A7s event ${evt}`);
  }
  assert.match(landingJs, /refLink\.target\s*=\s*'_blank'/);
  assert.match(landingJs, /refLink\.rel\s*=\s*'noopener noreferrer'/);
  const html = read('docs/report.html');
  const css = read('docs/styles.css');
  const receiptJs = read('docs/receipt.js');
  const js = read('docs/app.js');
  assert.doesNotMatch(html, /type="module"|og:|id="simulator"|landing\.js/);
  assertOfflineHtmlLinksOnly(html, 'docs/report.html');
  for (const asset of [read('docs/data.js'), receiptJs, js]) assert.doesNotMatch(asset, /https?:\/\/|a7s\.ai/);
  assert.doesNotMatch(receiptJs, /cloudmirror\.dev|\binnerHTML\b|url\(|\bfetch\(|XMLHttpRequest|^\s*(import|export)\s/m, 'receipt.js stays offline, domain-free, and DOM-safe');
  assert.match(receiptJs, /北京时间/);
  assert.equal(html.split('</script>').length - 1, 5, 'report.html has exactly 5 script tags');
  assert.equal(/https?:\/\//.test(css), false, 'styles.css must not reference external URLs');
  assert.equal(/@import|url\(/.test(css), false, 'styles.css must not load remote assets');
  assert.equal(/\bfetch\(|XMLHttpRequest|https?:\/\//.test(js), false, 'app.js must not issue network requests');
  assert.doesNotMatch(js + read('docs/landing.js'), /\binnerHTML\b/);
  assert.equal(/^\s*(import|export)\s/m.test(js), false, 'app.js must not be an ES module');
  assert.ok(html.indexOf('<script src="data.js"></script>') < html.indexOf('<script src="receipt.js"></script>'), 'data.js loads before receipt.js');
  assert.ok(html.indexOf('<script src="receipt.js"></script>') < html.indexOf('<script src="app.js"></script>'), 'receipt.js loads before app.js');
  assert.match(html, /class="brand-icon"/);
  assert.doesNotMatch(html, /<link\b[^>]*rel="icon"/);
  assert.match(html, /<script id="cloudmirror-report-data" type="application\/json"><\/script>\s*<script id="cloudmirror-memes" type="application\/json"><\/script>/);
  assert.ok(/@media \(max-width: 680px\)/.test(css), 'anchor table must stack on narrow screens');
  assert.ok(!html.includes('2026-11-20') && !js.includes('2026-11-20'));
});

test('front-end assets stay within the size budget', () => {
  const offline = ['docs/report.html', 'docs/styles.css', 'docs/receipt.js', 'docs/app.js', 'docs/data.js']
    .reduce((sum, rel) => sum + readFileSync(path.join(ROOT, rel)).length, 0);
  const publicOnly = ['docs/index.html', 'docs/landing.js', 'docs/landing.css', 'docs/CNAME', 'docs/favicon.svg']
    .reduce((sum, rel) => sum + Buffer.byteLength(read(rel)), 0);
  assert.ok(offline < 185_000, `offline assets total ${offline} bytes`);
  assert.ok(offline + publicOnly <= 292_000, `public + offline assets total ${offline + publicOnly} bytes`);
});

test('shared receipt module exposes pure UTC+8 Beijing time and core renderer API', () => {
  const receipt = require(path.join(ROOT, 'docs/receipt.js'));
  assert.equal(typeof receipt.buildCaption, 'function');
  assert.equal(typeof receipt.drawReceipt, 'function');
  assert.equal(typeof receipt.drawQr, 'function');
  assert.equal(typeof receipt.wrapTokens, 'function');
  assert.deepEqual(receipt.beijingTime(Date.UTC(2027, 0, 2, 8, 5)), {
    label: '2027-01-02 16:05 北京时间',
    fileStamp: '20270102-1605',
  });
  assert.deepEqual(receipt.beijingTime(Date.UTC(2026, 11, 31, 20, 30)), {
    label: '2027-01-01 04:30 北京时间',
    fileStamp: '20270101-0430',
  });
});

test('selectMemeKey matches quadrant or falls back cleanly by envRow', () => {
  assert.equal(selectMemeKey({ quadrant: 'check_over', envRow: 'check' }), 'check_over');
  assert.equal(selectMemeKey({ quadrant: 'steady_over', envRow: 'steady' }), 'steady_over');
  assert.equal(selectMemeKey({ quadrant: null, envRow: 'steady' }), 'steady_under');
  assert.equal(selectMemeKey({ quadrant: null, envRow: 'check' }), 'check_under');
  assert.equal(selectMemeKey({ quadrant: null, envRow: null }), 'check_under');
});

test('self-check receipts, environment readout and Agent prompts follow the locked contract', () => {
  const anthro = rules.vendors.anthropic;
  const { model_pricing: { plans }, buffet_quadrants: quadrants } = anthro;
  assert.deepEqual(QUADRANT_ORDER, ['steady_under', 'steady_over', 'check_under', 'check_over']);
  assert.deepEqual(Object.values(quadrants), ['Dario 天使投资人', '在 Dario 红线上蹦迪', 'Dario 最爱 VIP', '把 Dario 吃破产宗师']);
  assert.equal(computeMonthlyCost('Ultra', 200, true, 40).totalUsd, 290);
  assert.equal(computeMonthlyCost('Ultra', 200, true, 30).appleTaxUsd, 50);
  assert.equal(computeMonthlyCost('Ultra', 200, true, 30).overheadUsd, 80);
  assert.equal(computeMonthlyCost('Ultra', 200, false, 30).appleTaxUsd, 0);
  assert.equal(computeMonthlyCost('Ultra', 200, false, 30).overheadUsd, 30);
  assert.equal(computeMonthlyCost('TeamPrem', 125, true, 9).appleTax, false);
  assert.equal(computeMonthlyCost('TeamPrem', 125, true, 9).appleTaxUsd, 0);
  assert.equal(computeMonthlyCost('TeamPrem', 125, true, 9).overheadUsd, 9);
  assert.equal(computeMonthlyCost('TeamPrem', 125, true, 9).totalUsd, 134);
  assert.equal(computeMonthlyCost('Pro', 20, true, -3).extraUsd, 0);
  assert.equal(computeMonthlyCost('Pro', 20, true, 5001).totalUsd, 25);
  assert.equal(computePowerTier(0.1).name, 'Lv.0 慈善家');
  assert.equal(computePowerTier(0.5).name, 'Lv.1 续费股东');
  assert.equal(computePowerTier(2).name, 'Lv.2 回本新手');
  assert.equal(computePowerTier(4).name, 'Lv.3 羊毛老手');
  assert.equal(computePowerTier(8).name, 'Lv.4 烧卡大户');
  assert.equal(computePowerTier(18).name, 'Lv.5 显卡杀手');
  assert.equal(computePowerTier(30).name, 'Lv.6 羊毛王者');
  assert.equal(computePowerTier(60).name, 'Lv.7 机房终结者');
  assert.equal(computePowerTier(18).calm.length, 5);
  assert.equal(computePowerTier(18).loud.length, 5);
  assert.equal(computePowerTier(0.2).loud.length, 10);
  assert.equal(require(path.join(ROOT, 'docs/app.js')).computePowerTier(18).name, 'Lv.5 显卡杀手');
  assert.equal(require(path.join(ROOT, 'docs/app.js')).computePowerTier(18).calm.length, 5);
  assert.equal(require(path.join(ROOT, 'docs/app.js')).computeMonthlyCost('Ultra', 200, true, 40).totalUsd, 290);
  // Single-source 131 quotes contract & clean-term check
  const rq = anthro.receipt_quotes;
  const rqKeys = Object.keys(rq);
  assert.equal(rqKeys.length, 22);
  assert.equal(rqKeys.reduce((s, k) => s + rq[k].length, 0), 131);
  assert.equal(rq.scan_only_steady.length, 5);
  assert.equal(rq.scan_only_check.length, 5);
  assert.equal(rq.banned_overhead.length, 4);
  assert.equal(rq.overhead_trap.length, 3);
  assert.equal(rq.overhead_under.length, 4);
  for (const banned of ['财务', '缅北', '火葬场', '喜丧', '骨灰盒']) {
    assert.equal(JSON.stringify(rq).includes(banned), false, `receipt_quotes must not contain ${banned}`);
  }
  // Fallback without global rules throws nothing and returns minimal quote
  const savedRules = globalThis.CLOUDMIRROR_RULES;
  delete globalThis.CLOUDMIRROR_RULES;
  try {
    assert.equal(computePowerTier(2).calm.length, 1);
    assert.equal(require(path.join(ROOT, 'docs/app.js')).computePowerTier(2).calm.length, 1);
  } finally {
    globalThis.CLOUDMIRROR_RULES = savedRules;
  }
  assert.deepEqual(ENV_TOGGLES, ['local_tools', 'local_overrides', 'virtual_host', 'device_context', 'separate_gateway']);
  assert.equal(ENV_TOGGLES.length, 5);
  assert.equal(classifyEnvironment([]), 'steady');
  assert.equal(classifyEnvironment(['clash']), 'steady');
  assert.equal(classifyEnvironment(['clash', 'v2ray']), 'check');
  assert.equal(classifyEnvironment(['unsure']), 'unknown');
  assert.equal(classifyEnvironment(['local_tools', 'unsure']), 'unknown');
  assert.equal(classifyEnvironment(['local_tools', 'virtual_host', 'unsure']), 'check');
  for (const [name, usd] of Object.entries(plans)) {
    for (const [usage, selected, key, title] of [
      ['under', ['clash'], 'steady_under', 'Dario 最爱 VIP'], ['over', [], 'steady_over', '把 Dario 吃破产宗师'],
      ['under', ['clash', 'v2ray'], 'check_under', 'Dario 天使投资人'], ['over', ['a', 'b', 'c'], 'check_over', '在 Dario 红线上蹦迪'],
    ]) {
      const receipt = receiptModel(plans, quadrants, name, usage, selected, 'cli');
      assert.equal(receipt.key, key);
      assert.equal(receipt.stampedKey, key);
      assert.equal(receipt.title, title);
      assert.equal(receipt.ticket, `${name} $${usd}/月`);
      assert.ok(receipt.quote.length > 0);
      assert.ok(selected.length ? receipt.environment.includes(`命中 ${selected.length} 类`) : receipt.environment.includes('未勾中 5 类线索'));
      assert.ok(receipt.advice.length >= 2 && receipt.advice.length <= 3, 'receipt emits 2-3 advice tips');
      for (const secret of ['clash', 'v2ray']) assert.equal(JSON.stringify(receipt).includes(secret), false, 'receipt prints counts, not choices');
      assert.ok(receipt.shares[0].includes(receipt.quote) && receipt.shares[1].includes(receipt.ticket) && receipt.shares[1].includes(title));
      assert.ok(receipt.shares[0].startsWith('「') && receipt.shares[0].includes('\n\n') && receipt.shares[0].includes(`月付 $${usd}`) && receipt.shares[0].includes(receipt.tierName));
      assert.doesNotMatch(receipt.shares[0], /[#*]/);
    }
  }
  const unsureReceipt = receiptModel(plans, quadrants, 'Pro', 'under', ['unsure'], 'cli', '', { region: 'SG' });
  assert.equal(unsureReceipt.stampedKey, null);
  assert.match(unsureReceipt.environment, /环境未知/);
  assert.doesNotMatch(unsureReceipt.environment, /环境清爽/);
  assert.equal(unsureReceipt.regionGreeting, '你好，我的新加坡朋友');
  assert.equal(unsureReceipt.regionHot, false);
  // Unknown environment never picks clean-environment claims across all 8 levels.
  for (const level of ['lv0', 'lv1', 'lv2', 'lv3', 'lv4', 'lv5', 'lv6', 'lv7']) {
    for (let i = 0; i < 10; i += 1) {
      const m = receiptModel(plans, quadrants, 'Pro', level, ['unsure'], 'cli', '', { quoteIndex: i });
      assert.doesNotMatch(m.quote, /干净|一尘不染|拖过地|刚拆封|像圣人/, `${level}[${i}] leaked clean claim: ${m.quote}`);
    }
  }
  assert.ok(unsureReceipt.advice.length >= 2 && unsureReceipt.advice.length <= 3);
  const prospectReceipt = receiptModel(plans, quadrants, 'prospect', 'under', [], 'cli', '', { region: 'SG', touched: false, isExample: true });
  assert.equal(prospectReceipt.key, 'prospect');
  assert.equal(prospectReceipt.memeKey, 'steady_under');
  assert.equal(prospectReceipt.stampedKey, null);
  assert.equal(prospectReceipt.envChip, '示例预览');
  assert.equal(prospectReceipt.regionGreeting, '你好，我的新加坡朋友');
  assert.equal(prospectReceipt.regionHot, false);
  assert.match(prospectReceipt.shares[0], /^「[^」]+」\n\n当前状态：观望中 · 先看付款前避坑清单\n你买了以后真觉得值吗？\n10 秒风控快测：cloudmirror\.dev$/);
  assert.ok(prospectReceipt.advice.length >= 2 && prospectReceipt.advice.length <= 3);
  const bannedReceipt = receiptModel(plans, quadrants, 'banned', 'over', ['unsure'], 'cli');
  assert.equal(bannedReceipt.key, 'banned');
  assert.equal(bannedReceipt.memeKey, 'check_under');
  assert.equal(bannedReceipt.stampedKey, 'check_under');
  assert.equal(bannedReceipt.title, quadrants.check_under);
  assert.match(bannedReceipt.note, /不退月费/);
  assert.match(bannedReceipt.advice.join(' '), /退款|条款/);
  assert.match(bannedReceipt.advice.join(' '), /快照/);
  assert.match(bannedReceipt.advice[0], /付费代申诉/);
  const appleBanned = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', appleTax: true, extraUsd: 40 });
  assert.match(appleBanned.advice[0], /reportaproblem\.apple\.com/);
  assert.match(appleBanned.quote, /\$290|扣款短信|号没了/);
  const freeBanned = receiptModel(plans, quadrants, 'prospect', 'under', [], 'cli', '', { banned: true, region: 'SG', appleTax: true });
  assert.equal(freeBanned.regionGreeting, '你好，我的新加坡朋友');
  assert.equal(freeBanned.regionHot, false);
  assert.equal(freeBanned.costChip, '免费号 $0');
  assert.equal(freeBanned.appleTax, false);
  assert.match(freeBanned.shares[0], /^「[^」]+」\n\n封号记录：免费号 \$0 秒封（零元体验风控）\n你好，我的新加坡朋友\n刚被封或准备买？10 秒查雷点：cloudmirror\.dev$/);
  assert.match(freeBanned.note, /无需退款/);
  assert.doesNotMatch(freeBanned.note, /不退月费|比例退款/);
  const freeBannedBusted = receiptModel(plans, quadrants, 'prospect', 'under', ['local_tools', 'virtual_host'], 'cli', '', { banned: true, region: 'SG' });
  assert.equal(freeBannedBusted.regionGreeting, '模拟新加坡穿帮 · 你好，我的中国朋友');
  assert.equal(freeBannedBusted.regionHot, true);
  // Unanswered environment never claims clean environment and never triggers region mismatch.
  const unansweredActive = receiptModel(plans, quadrants, 'Ultra', 'lv2', [], 'cli', '', { envAnswered: false, region: 'SG' });
  assert.equal(unansweredActive.envChip, '环境待确认');
  assert.equal(unansweredActive.stampedKey, null);
  assert.equal(unansweredActive.regionHot, false);
  assert.doesNotMatch(unansweredActive.environment, /环境清爽/);
  const unansweredBanned = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', envAnswered: false, region: 'SG' });
  assert.equal(unansweredBanned.envChip, '自报封号 · 环境待确认');
  assert.equal(unansweredBanned.regionHot, false);
  assert.doesNotMatch(unansweredBanned.envChip, /环境清爽|环境显眼/);
  assert.doesNotMatch(freeBanned.note, /不退月费|比例退款/);
  const cleanSgPublic = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { region: 'SG' });
  assert.equal(cleanSgPublic.regionGreeting, '你好，我的新加坡朋友');
  assert.equal(cleanSgPublic.regionHot, false);
  const bustedJpPublic = receiptModel(plans, quadrants, 'Ultra', 'lv0', ['local_tools', 'virtual_host'], 'cli', '', { region: 'JP' });
  assert.equal(bustedJpPublic.regionGreeting, '模拟日本穿帮 · 你好，我的中国朋友');
  assert.equal(bustedJpPublic.regionHot, true);
  const multiBanned = receiptModel(plans, quadrants, 'banned', 'over', ['unsure'], ['web', 'mobile']);
  assert.equal(multiBanned.stampedKey, 'check_under');
  const readout = environmentReadout(anthro, ['local_tools'], 'cli');
  assert.match(readout.lines[0], /R1|本机程序与监听端口〔证据 B〕.*clash.*7890/);
  assert.match(readout.lines.join(' '), /不等于高危或违规/);
  assert.match(readout.lines.join(' '), /终端版 Claude Code 不在 12 月桌面测试范围内/);
  assert.doesNotMatch(readout.lines.join(' '), /Umber Finch/);
  const multiReadout = environmentReadout(anthro, [], ['cli', 'web', 'mobile', 'cli']);
  const multiText = multiReadout.lines.join('\n');
  assert.match(multiText, /终端版 Claude Code/);
  assert.match(multiText, /网页在浏览器沙盒/);
  assert.match(multiText, /手机另有类似测试/);
  assert.equal(multiText.split('终端版 Claude Code').length - 1, 1, 'duplicate client ids collapse to one line');
  assert.match(environmentReadout(anthro, ['unsure'], 'cli').title, /环境未知/);
  assert.match(environmentReadout(anthro, [], 'mobile').lines.join(' '), /手机.*已停采/);
  for (const id of ['friendly', 'intrusive', 'shameless']) {
    const text = agentPrompt(id);
    assert.equal(text.split('\n').length, 5, 'agentPrompt stays compact at 5 lines');
    assert.match(text, new RegExp(`python3 scripts/client_check\\.py --agent --scan --profile ${id} --report-html auto`));
    assert.match(text, /实测小票/);
    assert.match(text, /SKILL\.md/);
    assert.match(text, /交付与交互规范/);
    assert.match(text, /~\/cloud-mirror/);
    assert.match(text, /%USERPROFILE%\\cloud-mirror/);
    assert.match(text, /严禁放进当前工作目录/);
    assert.match(text, /py -3/);
    assert.match(text, /匿名出口体检（远端可见 IP）/);
    assert.match(text, /云端 Agent 可见脱敏汇总/);
    assert.doesNotMatch(text, /--offline|--token-bill|--no-star-prompt|YYYYMMDD-HHMMSS|REPORT-HTML-PATH|4 段大白话|xdg-open/);
    const offline = agentPrompt(id, { network: false });
    assert.match(offline, new RegExp(`--agent --scan --profile ${id} --offline --report-html auto`));
    assert.match(offline, /全程 0 联网，仅复用已有本地副本；缺失先问我/);
    assert.doesNotMatch(offline, /--token-bill|匿名出口体检|ipinfo/);
    const network = agentPrompt(id, { network: true, bill: true, planUsd: 20 });
    assert.match(network, new RegExp(`--agent --scan --profile ${id} --token-bill --plan-usd 20 --report-html auto`));
    assert.doesNotMatch(network, /--offline|--no-star-prompt|YYYYMMDD-HHMMSS/);
    assert.match(network, /只读本机用量数字（\$20 月费，不碰聊天正文）/);
  }
  assert.match(agentPrompt('shameless'), /本地脱敏会话计数（语义研判须二次同意）/);
  assert.doesNotMatch(agentPrompt('shameless'), /两步法/);
  assert.match(read('docs/index.html'), /只读本机用量数字，不碰聊天正文/);
  const skillLines = read('SKILL.md').trimEnd().split('\n').length;
  assert.ok(skillLines <= 95, `SKILL.md has ${skillLines} lines (must be <= 95)`);
  assert.match(read('SKILL.md'), /交付与交互规范/);
  assert.match(read('references/05-agent-playbooks.md'), /--semantic-sample/);
  assert.doesNotMatch(read('README.md'), /4 段大白话|YYYYMMDD-HHMMSS|REPORT-HTML-PATH/);
  assert.doesNotMatch(read('docs/guide/index.html'), /4 段大白话|YYYYMMDD-HHMMSS|REPORT-HTML-PATH/);
  const entries = dictionaryEntries(anthro);
  assert.equal(entries.filter((entry) => entry.local).length, Object.keys(anthro.probes.process_patterns.local_extension).length);
  const hit = (needle) => entries.filter((entry) => [entry.key, entry.name, ...entry.patterns, ...entry.ports].some((value) => String(value).toLowerCase().includes(needle)));
  assert.ok(hit('clash').length >= 2 && hit('clash').some((entry) => entry.key === 'clash' && !entry.local));
  assert.ok(hit('one-api').some((entry) => entry.key === 'api_relay'));
  assert.ok(hit('7890').some((entry) => entry.ports.includes(7890)));
  assert.equal(DICTIONARY.length, 8);
  for (const entry of entries) assert.ok(DICTIONARY.some((group) => group.id === entry.group), `${entry.key} falls into a bucket`);
  assert.equal(rules.vendors.anthropic.share_qr.rows.length, 29);
  assert.doesNotMatch(read('docs/data.js'), /symbolic\.software|zlxlabs|cloudmirror\.dev|anthropic\.com\/legal|yetone\/magpie/);
  for (const [code, greeting] of [['SG', '你好，我的新加坡朋友'], ['US', '你好，我的美国朋友'], ['CN', '你好，我的中国朋友'], ['HK', '你好，我的香港朋友'], ['TW', '你好，我的台湾朋友']]) {
    assert.equal(regionGreeting(code), greeting);
  }
  assert.equal(regionGreeting('IT'), '你好，我的意大利朋友');
  for (const bad of ['', null, undefined, 'C', 'cn', 'CHN', 'ZZ', 'XX', '198.51.100.42']) assert.equal(regionGreeting(bad), '');
  const sg = JSON.parse(JSON.stringify(examples.scan));
  sg.observations = [];
  sg.collector_diagnostics = [{ collector_id: 'process_patterns', state: 'ok' }];
  sg.network_quality.egress_country = 'SG';
  sg.network_quality.region_support = 'supported';
  sg.network_quality.domain_route_consistent = 'consistent';
  sg.network_quality.dual_stack_consistency = 'consistent';
  sg.network_quality.proxy_route_consistency = 'direct_only';
  sg.network_quality.timezone_alignment = 'aligned';
  sg.network_quality.ipv4_country = 'SG';
  sg.network_quality.ipv6_country = 'SG';
  sg.network_quality.direct_country = 'SG';
  const sgCard = buildShareCardModel({ type: 'report', kind: 'scan', report: sg }, rules, '阿强');
  assert.equal(sgCard.displayHolder, '你好，我的新加坡朋友 · 阿强');
  assert.equal(sgCard.regionHot, false);
  const sgSingleProc = JSON.parse(JSON.stringify(sg));
  sgSingleProc.observations = [{ rule_id: 'R1', kind: 'process_pattern', category: 'clash', count: 1, evidence_level: 'B' }];
  const sgSingleProcCard = buildShareCardModel({ type: 'report', kind: 'scan', report: sgSingleProc }, rules);
  assert.equal(sgSingleProcCard.regionGreeting, '你好，我的新加坡朋友');
  assert.equal(sgSingleProcCard.regionHot, false);
  const sgBusted = JSON.parse(JSON.stringify(sg));
  sgBusted.network_quality.timezone_alignment = 'cross_region_diff';
  const sgBustedCard = buildShareCardModel({ type: 'report', kind: 'scan', report: sgBusted }, rules, '阿强');
  assert.equal(sgBustedCard.regionGreeting, '模拟新加坡穿帮 · 你好，我的中国朋友');
  assert.equal(sgBustedCard.regionHot, true);
  assert.doesNotMatch(renderShareMarkdown(sgCard), /198\.51\.100|SJC|机房名|ASN/);
  const hk = buildShareCardModel({ type: 'report', kind: 'scan', report: { ...examples.scan, network_quality: { ...examples.scan.network_quality, egress_country: 'HK', region_support: 'unsupported' } } }, rules);
  assert.equal(hk.displayHolder, '你好，我的中国朋友');
  assert.equal(hk.regionHot, true);
  const cn = buildShareCardModel({ type: 'report', kind: 'scan', report: { ...examples.scan, network_quality: { ...examples.scan.network_quality, egress_country: 'CN', region_support: 'unsupported' } } }, rules);
  assert.equal(cn.displayHolder, '你好，我的中国朋友');
  assert.equal(cn.regionHot, true);
});

test('default report card exposes only a coarse pass, and incomplete measurements stay unknown', () => {
  const raw = withCanaries(examples.scan);
  raw.token_bill = { ...raw.token_bill, roi_multiple: 999, model: CANARIES[2], by_family: { opus: 130, [CANARIES[1]]: 66 } };
  const clean = sanitizeReportForShare(raw, 'scan', rules);
  assert.equal(clean.tokenBill.plan, 200);
  assert.deepEqual(clean.tokenBill.family, { opus: 130, sonnet: 0, haiku: 0, fable: 0, mythos: 0, other: 0 });
  assertNoCanary(JSON.stringify(clean), 'usage projection');
  const markdown = (report) => renderShareMarkdown(buildShareCardModel({ type: 'report', kind: 'scan', report }, rules));
  const passText = markdown(raw);
  assert.match(passText, /臭不要脸型 · 含本地脱敏计数/);
  assert.match(passText, /风控环境状态：环境显眼/);
  assert.match(passText, /实测估算 \$180\.00 · 月费 \$200 · 回本 0\.9×/);
  assert.match(passText, /CLAUDE 风控体检小票 · 本机实测版/);
  assert.ok(passText.indexOf('风控环境状态') < passText.indexOf('实测估算'), 'risk conclusion precedes bill bonus on receipt');
  assert.match(passText, /Dario = Claude 母公司 Anthropic CEO/);
  assert.match(passText, /← 左：纯纯送钱/); 
  assert.match(passText, /机房干冒烟 →/);
  assert.match(passText, /2027-01 实测账单/);
  assert.match(passText, /本机单设备 Claude Code 估算，不含网页\/手机/);
  assert.doesNotMatch(passText, /顶风干饭人/);
  assert.doesNotMatch(passText, /自助餐|后厨|通行证/);
  assert.match(passText, /Dario 天使投资人/);
  assert.doesNotMatch(passText, /clash|SJC|claude\.ai|\bUS\b|2027-01-01|语义暴露|活跃|198\.51\.100|2001:db8/);
  assertNoCanary(passText, 'default pass');
  // Clean multi-line social caption leads with quote, blank line, and no Markdown noise.
  const cap = receiptCaption(buildShareCardModel({ type: 'report', kind: 'scan', report: raw }, rules));
  const capLines = cap.split('\n');
  assert.equal(capLines.length, 5);
  assert.ok(capLines[0].startsWith('「') && capLines[0].endsWith('」'));
  assert.equal(capLines[1], '');
  assert.match(capLines[2], /^实测战绩：Dario 天使投资人（Lv\.1 续费股东 · 0\.9×）$/);
  assert.match(capLines[3], /^月付 \$200 吃回 \$180｜模拟美国穿帮 · 你好，我的中国朋友$/);
  assert.match(capLines[4], /^你在哪一格？10 秒自测：cloudmirror\.dev$/);
  assert.doesNotMatch(cap, /[#*]|undefined/);
  assertNoCanary(cap, 'receipt caption');
  // Hidden region switches line 3 to envStatus; >= $1,000 formats with commas.
  const hiddenBillRaw = { ...raw, token_bill: { ...raw.token_bill, estimated_api_usd: 3200 } };
  const hiddenBillCap = receiptCaption(buildShareCardModel({ type: 'report', kind: 'scan', report: hiddenBillRaw }, rules, '@xx', false));
  assert.match(hiddenBillCap, /实测战绩：在 Dario 红线上蹦迪（Lv\.5 显卡杀手 · 16\.0×）\n月付 \$200 吃回 \$3,200｜环境显眼 · 持票人：@xx\n/);
  assert.doesNotMatch(hiddenBillCap, /你好，我的|[#*]/);
  // Scan-only receipt draws from scan_only_* pool, never prospect.
  const anthro = rules.vendors.anthropic;
  const sgClean = JSON.parse(JSON.stringify(examples.scan));
  sgClean.observations = [];
  sgClean.collector_diagnostics = [{ collector_id: 'process_patterns', state: 'ok' }];
  sgClean.network_quality = { ...sgClean.network_quality, egress_country: 'SG', region_support: 'supported', domain_route_consistent: 'consistent', dual_stack_consistency: 'consistent', proxy_route_consistency: 'direct_only', timezone_alignment: 'aligned', network_type_hint: 'isp_or_residential_unverified', ipv4_country: 'SG', ipv6_country: 'SG', direct_country: 'SG' };
  const noBillCard = buildShareCardModel({ type: 'report', kind: 'scan', report: { ...sgClean, token_bill: undefined } }, rules);
  assert.ok(anthro.receipt_quotes.scan_only_steady.includes(noBillCard.heroQuote));
  assert.equal(anthro.receipt_quotes.prospect.includes(noBillCard.heroQuote), false);
  const scanOnlyCap = receiptCaption(noBillCard);
  assert.match(scanOnlyCap, /^「[^」]+」\n\n本机风控体检：环境清爽（臭不要脸型）\n本机只读自查，0 上传｜你好，我的新加坡朋友\n刚被封或准备买？10 秒查雷点：cloudmirror\.dev$/);
  assert.doesNotMatch(scanOnlyCap, /[#*]/);
  // Local banned paid caption via receipt.buildCaption directly.
  const { buildCaption } = require(path.join(ROOT, 'docs/receipt.js'));
  const bannedLocalCap = buildCaption({ source: 'local', kind: 'banned', quote: '扣款秒封', plan: 250, free: false, region: '', host: 'cloudmirror.dev' });
  assert.equal(bannedLocalCap, '「扣款秒封」\n\n封号战损：血亏 $250（Dario 天使投资人）\n已跑完本机环境排雷\n刚被封或准备买？10 秒查雷点：cloudmirror.dev');
  // Partial bill caption includes 仅已计价部分.
  const partialBillRaw = { ...raw, token_bill: { ...raw.token_bill, unpriced_responses: 2 } };
  const partialCap = receiptCaption(buildShareCardModel({ type: 'report', kind: 'scan', report: partialBillRaw }, rules));
  assert.match(partialCap, /^「[^」]+」\n\n/);
  assert.match(partialCap, /仅已计价部分/);
  assert.doesNotMatch(partialCap, /[#*]/);
  // QR draws with 4-module quiet zone on integer pixel grid.
  const qrRects = [];
  const qrCtx = { fillStyle: '', fillRect: (...a) => qrRects.push(a) };
  require(path.join(ROOT, 'docs/receipt.js')).drawQr(qrCtx, anthro.share_qr, 0, 0, 168);
  const cell = Math.floor(168 / (anthro.share_qr.size + 8));
  const darkRects = qrRects.slice(1);
  assert.ok(darkRects.length > 0 && darkRects.every(([x, y, w, h]) => Number.isInteger(x) && Number.isInteger(y) && w === cell && h === cell && x >= 4 * cell && y >= 4 * cell));
  // All external links in landing.js carry target="_blank" and rel="noopener noreferrer".
  assert.match(read('docs/landing.js'), /target:\s*'_blank',\s*rel:\s*'noopener noreferrer'/);
  // Boundary rounding prevents 2.995 from displaying as 3.0× while stamped Lv.2.
  const edge = JSON.parse(JSON.stringify(examples.scan));
  edge.token_bill = { ...edge.token_bill, plan_usd: 20, estimated_api_usd: 59.9 };
  const edgeMd = renderShareMarkdown(buildShareCardModel({ type: 'report', kind: 'scan', report: edge }, rules));
  assert.match(edgeMd, /回本 < 3\.0×/);
  assert.match(edgeMd, /Lv\.2 回本新手/);
  raw.observations = [];
  for (const [state, expected] of [['ok', 'clear'], ['read_error', 'failed'], ['unsupported', 'failed'], ['ignored', 'uncollected']]) {
    raw.collector_diagnostics = [{ collector_id: 'process_patterns', state }];
    assert.equal(sanitizeReportForShare(raw, 'scan', rules).processState, expected);
  }
  const cleanSteady = JSON.parse(JSON.stringify(raw));
  cleanSteady.collector_diagnostics = [{ collector_id: 'process_patterns', state: 'ok' }];
  cleanSteady.network_quality = {
    ...examples.scan.network_quality,
    region_support: 'supported',
    domain_route_consistent: 'consistent',
    dual_stack_consistency: 'consistent',
    proxy_route_consistency: 'direct_only',
  };
  assert.match(markdown(cleanSteady), /风控环境状态：环境清爽/);
  assert.doesNotMatch(markdown(cleanSteady), /clash|SJC|claude\.ai|\bUS\b|\bJP\b|203\.0\.113/);
  const offlineNoBill = { ...raw, network_quality: null, token_bill: null };
  assert.match(markdown(offlineNoBill), /风控环境状态：资料不足/);
  assert.match(markdown({ ...raw, network_quality: null }), /资料不足，不盖章/);
  const diffPass = renderShareMarkdown(buildShareCardModel({ type: 'report', kind: 'diff', report: withCanaries(examples.diff) }, rules));
  assert.match(diffPass, /风控环境状态：对比完成/);
  assertNoCanary(diffPass, 'diff default pass');
  raw.token_bill.unpriced_responses = 4;
  assert.match(markdown(raw), /资料不足，不盖章/);
  // Partial bill below plan never awards Lv.0 / Lv.1 tiers or under_plan quadrant.
  const truncatedRaw = { ...examples.scan, token_bill: { ...examples.scan.token_bill, estimated_api_usd: 20, truncated_files: 5, synthetic_ignored: 2, roi_band: 'partial' } };
  const truncClean = sanitizeReportForShare(truncatedRaw, 'scan', rules);
  assert.equal(truncClean.tokenBill.truncated, 5);
  assert.equal(truncClean.tokenBill.syntheticIgnored, 2);
  const truncModel = buildShareCardModel({ type: 'report', kind: 'scan', report: truncatedRaw }, rules);
  assert.equal(truncModel.bill.tierName, null);
  assert.equal(truncModel.quadrant, null);
  assert.match(renderShareMarkdown(truncModel), /部分统计 · 暂不判回本/);
  assert.doesNotMatch(renderShareMarkdown(truncModel) + receiptCaption(truncModel), /Lv\.0|Lv\.1|慈善家|续费股东/);
  // Legacy report without truncated_files / synthetic_ignored defaults both to 0.
  const legacyBill = sanitizeReportForShare({ ...examples.scan, token_bill: { ...examples.scan.token_bill, truncated_files: undefined, synthetic_ignored: undefined } }, 'scan', rules).tokenBill;
  assert.deepEqual([legacyBill.truncated, legacyBill.syntheticIgnored], [0, 0]);
  // Partial bill >= plan honestly states 至少已吃回.
  const highPartialRaw = { ...examples.scan, token_bill: { ...examples.scan.token_bill, estimated_api_usd: 300, truncated_files: 2 } };
  const highPartialModel = buildShareCardModel({ type: 'report', kind: 'scan', report: highPartialRaw }, rules);
  assert.match(renderShareMarkdown(highPartialModel), /至少已吃回/);
  assert.match(receiptCaption(highPartialModel), /至少已吃回 \$300（仅已计价部分）/);
  // Zero-usage bill never claims 吃回 $0 or awards a tier.
  const zeroUsageRaw = { ...examples.scan, token_bill: { ...examples.scan.token_bill, estimated_api_usd: 0, total_tokens_m: 0, deduped_responses: 0, synthetic_ignored: 3, roi_band: 'no_usage' } };
  const zeroModel = buildShareCardModel({ type: 'report', kind: 'scan', report: zeroUsageRaw }, rules);
  assert.equal(zeroModel.bill.tierName, null);
  assert.equal(zeroModel.quadrant, null);
  const zeroText = renderShareMarkdown(zeroModel) + '\n' + receiptCaption(zeroModel);
  assert.match(renderShareMarkdown(zeroModel), /尚无可计价样本/);
  assert.match(receiptCaption(zeroModel), /尚无可计价样本/);
  assert.doesNotMatch(zeroText, /吃回 \$0|Lv\.0|慈善家/);
  for (const value of [0, -1, '100', Infinity]) {
    assert.equal(sanitizeReportForShare({ ...raw, token_bill: { ...raw.token_bill, plan_usd: value } }, 'scan', rules).tokenBill, null);
  }
});

test('network share rebuilds the checked scan projection from generated rule data', () => {
  const valid = examples.scan.network_quality;
  assert.deepEqual(rules.report_examples.scan.network_quality, valid);
  const raw = withCanaries(examples.scan);
  raw.network_quality = {
    ...valid, raw_body: 'RAW_CANARY_ORG', egress_country: '198.51.100.42', ipv6_country: '2001:db8::42',
    proxy_env_set: 'http://canaryuser:canarypass@proxy.example:8080', network_type_hint: 'RAW_CANARY_ORG',
    domains: {
      ...valid.domains,
      'cli-canary.invalid': { country: '198.51.100.42' },
      'api.anthropic.com': { http_state: 'constructor', latency: '2001:db8::42', country: 'U\n', colo: 'AB\n' },
      'console.anthropic.com': { country: 'US', colo: 'LAX', http_state: 'ok_2xx_3xx', raw: '</script><img onerror=alert(1)>' },
    },
  };
  const parsed = validateReportInput(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const clean = sanitizeReportForShare(parsed.report, parsed.kind, rules).networkQuality;
  assert.deepEqual(Object.keys(clean.domains), Object.keys(valid.domains));
  assert.deepEqual(clean.domains['api.anthropic.com'], { http_state: 'network_error', latency: 'unknown', country: null, colo: null });
  assert.equal(clean.proxy_env_set, false);
  assert.equal(clean.egress_country, null);
  assert.equal(clean.ipv6_country, null);
  assert.equal(clean.network_type_hint, 'unknown');
  assertNoCanary(JSON.stringify(clean), 'network projection');
  const share = buildShareCardModel({ type: 'report', ...parsed, detailed: true }, rules);
  const markdown = renderShareMarkdown(share);
  for (const marker of ['网络出口体检', 'claude.ai', 'SJC', '跨国分裂', '时区', 'IPv6', '代理与直连', '网络类型', 'ipqc.cc/claude', 'WebRTC']) {
    assert.ok(markdown.includes(marker), marker);
  }
  assertNoCanary(markdown, 'network Markdown');
  assertNoCanary(JSON.stringify(share), 'PNG paint model');
  for (const network_quality of [undefined, null, { checked: false }, { checked: 1 }]) {
    assert.equal(sanitizeReportForShare({ ...raw, network_quality }, 'scan', rules).networkQuality, null);
  }
  assert.equal(sanitizeReportForShare({ ...examples.diff, network_quality: valid }, 'diff', rules).networkQuality, null);
});

test('simulator: every toggle lights exactly its own rules; presets select only their toggles', () => {
  const anthro = rules.vendors.anthropic;
  const off = evaluateSimulator(rules, { enabled: [] });
  assert.equal(off.rules.length, 6);
  assert.deepEqual(off.rules.filter((r) => r.hit), []);
  assert.equal(off.sift.id, 'SIFT');
  assert.equal(off.sift.probeStatus.raw, 'active_policy');
  assert.equal(off.sift.evidenceLevel, 'A');
  for (const rule of off.rules) {
    assert.equal(rule.probeStatus.raw, 'removed_in_20.3155.2');
    assert.equal(rule.probeStatus.label, '历史已移除 · 20.3155.2');
    assert.equal(rule.evidenceLevel, 'B');
  }
  assert.equal(off.boundary.probeStatus.raw, 'server_blackbox');
  assert.match(off.boundary.title, /客户端全绿 ≠ 服务端免封/);

  for (const toggle of anthro.simulator.toggles) {
    const on = evaluateSimulator(rules, { enabled: [toggle.id] });
    assert.deepEqual(on.rules.filter((r) => r.hit).map((r) => r.id), toggle.rule_ids, toggle.id);
  }
  const presetA = evaluateSimulator(rules, { enabled: ['separate_gateway'] });
  assert.deepEqual(presetA.rules.filter((r) => r.hit).map((r) => r.id), ['R6']);
  assert.equal(presetA.presets.find((p) => p.id === 'cli_independent_gateway').active, true);
  const presetB = evaluateSimulator(rules, { enabled: ['cache_cleanup'] });
  assert.deepEqual(presetB.rules.filter((r) => r.hit).map((r) => r.id), ['R3']);
  assert.equal(presetB.presets.find((p) => p.id === 'suspended_cache_cleanup').active, true);
  const all = evaluateSimulator(rules, { enabled: anthro.simulator.toggles.map((t) => t.id) });
  assert.equal(all.rules.every((r) => r.hit), true);
});

test('simulator share card lists lit rules only and never claims safety', () => {
  const model = buildShareCardModel({ type: 'simulator', state: { enabled: ['separate_gateway'] } }, rules);
  const md = renderShareMarkdown(model);
  assert.match(md, /R6 代理解析、DNS 与客户端网络环境/);
  assert.doesNotMatch(md, /R1 本机程序与监听端口/);
  assert.match(md, /SIFT/);
  assert.match(md, /客户端全绿 ≠ 服务端免封/);
  const idle = renderShareMarkdown(buildShareCardModel({ type: 'simulator', state: { enabled: [] } }, rules));
  assert.match(idle, /未点亮不能推出免封/);
});

test('example report payloads validate (standalone and bundled)', () => {
  for (const kind of ['scan', 'diff']) {
    const result = validateReportInput(JSON.stringify(examples[kind]));
    assert.equal(result.ok, true, kind);
    assert.equal(result.kind, kind);
    assert.equal(result.hasDigests, false);
  }
  const bundled = validateReportInput(read('rules/report-schema.example.json'));
  assert.equal(bundled.ok, true);
  assert.ok(['scan', 'diff'].includes(bundled.kind));
});

test('unredacted or digest-bearing raw JSON is whitelisted before it reaches the share card', () => {
  for (const kind of ['scan', 'diff']) {
    const raw = withCanaries(examples[kind]);
    const result = validateReportInput(JSON.stringify(raw));
    assert.equal(result.ok, true, JSON.stringify(result.error));
    assert.equal(result.hasDigests, true, 'include_digests must be detected');

    const clean = sanitizeReportForShare(raw, kind, rules);
    assertNoCanary(JSON.stringify(clean), 'sanitized report');
    assert.deepEqual(Object.keys(clean.anchors[0]).sort(), ['id', 'label', 'status', 'substatus', 'tier']);
    assert.equal(clean.unknownAnchors, 0);

    const model = buildShareCardModel({ type: 'report', kind, report: raw, detailed: true }, rules);
    assertNoCanary(JSON.stringify(model), 'card model');
    assert.equal(model.warning, '含环境信息，请勿发群 · 含本地截断哈希，禁止直接对外转发');
    const md = renderShareMarkdown(model);
    assertNoCanary(md, 'markdown card');
    assert.match(md, /含本地截断哈希，禁止直接对外转发/);
    assert.match(md, /不代表服务端判定或免封/);
  }
  const clean = sanitizeReportForShare(withCanaries(examples.scan), 'scan', rules);
  assert.deepEqual(clean.hits.map((h) => h.ruleId), ['R1', 'R2'], 'unknown rule ids are dropped');
  assert.equal(clean.hits[0].category, 'clash', 'known category is kept');
  assert.equal(clean.hits[1].category, null, 'unknown category is dropped');
  assert.equal(clean.toolVersion, '1.0.0');
  assert.equal(clean.date, '2027-01-01');
  const model = renderShareMarkdown(buildShareCardModel({ type: 'report', kind: 'scan', report: withCanaries(examples.scan), detailed: true }, rules));
  assert.match(model, /R1 本机程序与监听端口（clash） ×2/);
  assert.match(model, /R2 本机解析覆盖与信任环境 ×3/);
  assert.match(model, /读取失败 1 项/);
});

const SEMANTIC_CANARIES = [
  'CANARY_SECRET_PROMPT_TEXT', 'SECRET-PROJECT-DIR', 'SECRET-TRANSCRIPT.jsonl', '203.0.113.9', 'CANARY_MATCHED_TERM',
  '</script><img onerror=alert(1)>', 'projects/SECRET-PROJECT-DIR/SECRET-TRANSCRIPT.jsonl',
];

test('three profiles, session rhythm and semantic exposure are whitelisted in page and share card', () => {
  const anthro = rules.vendors.anthropic;
  assert.deepEqual(Object.keys(anthro.profiles), ['friendly', 'intrusive', 'shameless']);
  assert.equal(anthro.profiles.friendly.label, '隐私友好型');
  assert.equal(anthro.profiles.intrusive.label, '隐私侵入型');
  assert.equal(anthro.profiles.shameless.label, '臭不要脸型');
  assert.equal(anthro.profiles.friendly.reads_conversation_text, false);
  assert.equal(anthro.profiles.intrusive.reads_conversation_text, false);
  assert.equal(anthro.profiles.shameless.reads_conversation_text, true);
  assert.deepEqual(anthro.semantic_audit.categories.map((c) => c.id), [
    'cn_region_city_refs', 'cn_currency_payment_refs', 'cn_dev_cloud_ecosystem', 'cn_remote_proxy_terms', 'cn_work_culture_refs', 'cjk_code_comments']);
  assert.equal(examples.scan.profile, 'shameless');
  assert.equal(validateReportInput(JSON.stringify(examples.scan)).ok, true);

  for (const [profile, label, expectsExposure] of [['friendly', '隐私友好型', false], ['intrusive', '隐私侵入型', false], ['shameless', '臭不要脸型', true]]) {
    const raw = withCanaries(examples.scan);
    raw.profile = profile;
    raw.behavior_rhythm = { ...examples.scan.behavior_rhythm, found: true, window_days: 30, recent_updated_files: 4, active_days_with_mtime: 2,
      night_share: 0.5, hour_buckets_per_active_day: 99, top3_project_file_share: 'x', hour_histogram: [1, 2, 'x', -1],
      project_dir: SEMANTIC_CANARIES[1], note: SEMANTIC_CANARIES[0] };
    raw.semantic_exposure = { ...examples.scan.semantic_exposure, sampled_user_messages: 7, cjk_message_ratio: 0.5, cjk_ratio_band: 'medium',
      category_hits: { cn_dev_cloud_ecosystem: 3, cn_remote_proxy_terms: 2, RAW_CANARY_ORG: 9, cn_region_city_refs: SEMANTIC_CANARIES[0] },
      excerpt: SEMANTIC_CANARIES[0], file: SEMANTIC_CANARIES[2], exposure_level_hint: 'moderate' };
    const parsed = validateReportInput(JSON.stringify(raw));
    assert.equal(parsed.ok, true);
    const clean = sanitizeReportForShare(raw, 'scan', rules);
    assert.equal(clean.profile, profile);
    assert.equal(clean.profileLabel, label);
    assert.equal(clean.processState, 'seen', 'the imported report contains this R1 sample observation');
    assert.equal(clean.behaviorRhythm.found, true);
    assert.equal(clean.behaviorRhythm.recentFiles, 4);
    assert.equal(clean.behaviorRhythm.nightShare, 0.5);
    assert.equal(clean.behaviorRhythm.bucketsPerDay, 24);
    assert.equal(clean.behaviorRhythm.top3Share, 0);
    assert.deepEqual(clean.behaviorRhythm.histogram.slice(0, 4), [1, 2, 0, 0]);
    assert.equal(clean.behaviorRhythm.histogram.length, 24);
    assert.equal(clean.semanticExposure !== null, expectsExposure);
    if (expectsExposure) {
      assert.equal(clean.semanticExposure.cjkRatio, 0.5);
      assert.equal(clean.semanticExposure.cjkBand, 'medium');
      assert.equal(clean.semanticExposure.hint, 'moderate');
      assert.deepEqual(clean.semanticExposure.hits.map((hit) => hit.count), [0, 0, 3, 2, 0, 0]);
      assert.equal(clean.semanticExposure.readErrors, 1);
    }
    const model = buildShareCardModel({ type: 'report', ...parsed, detailed: true }, rules);
    const markdown = renderShareMarkdown(model);
    for (const text of [JSON.stringify(clean), JSON.stringify(model), markdown]) {
      for (const needle of [...CANARIES, ...SEMANTIC_CANARIES]) assert.equal(text.includes(needle), false, `${profile} leaks ${needle}`);
    }
    assert.match(markdown, new RegExp(`档位 ${label}`));
    assert.match(markdown, /本地会话时间节奏/);
    assert.match(markdown, /活跃 2 天/);
    if (expectsExposure) {
      assert.match(markdown, /脱敏语义暴露面/);
      assert.match(markdown, /本土云\/开发生态 ×3/);
      assert.match(markdown, /读取失败 1/);
      assert.match(markdown, /绝不含原句/);
    } else {
      assert.doesNotMatch(markdown, /脱敏语义暴露面/);
    }
  }
  // Legacy reports without profile or rhythm still render, without the new blocks.
  const legacy = { ...examples.scan, profile: undefined, behavior_rhythm: undefined, semantic_exposure: undefined };
  const cleanLegacy = sanitizeReportForShare(JSON.parse(JSON.stringify(legacy)), 'scan', rules);
  assert.equal(cleanLegacy.profile, null);
  assert.equal(cleanLegacy.behaviorRhythm, null);
  assert.equal(cleanLegacy.semanticExposure, null);
  assert.notEqual(cleanLegacy.processState, 'clear', 'missing state does not imply a negative result');
  const legacyMarkdown = renderShareMarkdown(buildShareCardModel({ type: 'report', kind: 'scan', report: JSON.parse(JSON.stringify(legacy)) }, rules));
  assert.doesNotMatch(legacyMarkdown, /本地会话时间节奏|脱敏语义暴露面|档位 /);
});

test('each digest marker independently warns without adding digests to exports', () => {
  for (const marker of [
    { redaction_mode: 'local_digests' }, { redaction_mode: 'include_digests' }, { include_digests: true },
  ]) {
    const raw = { ...examples.scan, ...marker, local_digests: { hostname: { digest: CANARIES[4] } } };
    assert.equal(validateReportInput(JSON.stringify(raw)).hasDigests, true);
    const card = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, detailed: true }, rules);
    assert.match(card.warning, /禁止直接对外转发/);
    assertNoCanary(JSON.stringify(card), 'digest-bearing card');
  }
});

test('real CLI scan, snapshot and diff publish the expected browser payloads', { timeout: 360_000 }, (t) => {
  const fixture = mkdtempSync(path.join(os.tmpdir(), 'cloudmirror-canaryuser-'));
  t.after(() => rmSync(fixture, { recursive: true, force: true }));
  const rawId = `${CANARIES[1]} ${CANARIES[2]} ${CANARIES[3]}`;
  const digest = createHash('sha256').update(rawId).digest('hex').slice(0, 16);
  const snapshotPath = path.join(fixture, 'before.json');
  writeFileSync(path.join(fixture, '.claude.json'), JSON.stringify({ userID: rawId, note: CANARIES.join(' ') }));
  const cli = (...args) => execFileSync(process.platform === 'win32' ? 'python' : 'python3', [
    path.join(ROOT, 'scripts/client_check.py'), ...args,
  ], {
    encoding: 'utf8', timeout: 90_000, cwd: fixture,
    env: { ...process.env, HOME: fixture, USERPROFILE: fixture, CLAUDE_CONFIG_DIR: path.join(fixture, '.claude') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  assertNoCanary(cli('--snapshot', snapshotPath), 'snapshot acknowledgement');
  const snapshot = JSON.parse(readFileSync(snapshotPath, 'utf8'));
  assert.equal(snapshot.anchors.claude_json_user_id.digest, `sha256:${digest}`, 'fixture reaches the real collector');

  for (const [kind, args] of [['scan', ['--scan', '--offline', '--profile', 'intrusive']], ['diff', ['--diff', snapshotPath]]]) {
    const htmlPath = path.join(fixture, `${kind}.html`);
    const stdout = cli(...args, '--report-html', htmlPath);
    const result = validateReportInput(stdout);
    assert.equal(result.ok, true, result.error?.code);
    assert.equal(result.kind, kind);
    assert.equal(result.hasDigests, false);
    assert.equal(result.report.redaction_mode, 'strict_whitelist');
    if (kind === 'scan') {
      assert.equal(result.report.profile, 'intrusive');
      assert.equal(result.report.behavior_rhythm.checked, true);
      assert.equal(result.report.behavior_rhythm.found, false);
    }
    assert.equal('semantic_exposure' in result.report, false);
    assert.ok(result.report.anchor_observations.some((anchor) => anchor.anchor_id === 'claude_json_user_id' &&
      (kind === 'scan' ? anchor.state === 'present' : anchor.status === 'UNCHANGED')));
    const html = readFileSync(htmlPath, 'utf8');
    const embedded = html.match(/<script id="cloudmirror-report-data" type="application\/json">([^<]+)<\/script>/);
    assert.ok(embedded, 'report must reach the real page mount point');
    assert.deepEqual(JSON.parse(embedded[1]), JSON.parse(stdout));
    assertOfflineHtmlLinksOnly(html, `${kind}.html`);
    const card = buildShareCardModel({ type: 'report', kind, report: result.report }, rules);
    for (const text of [stdout, html, JSON.stringify(card), renderShareMarkdown(card)]) {
      assertNoCanary(text, kind);
      assert.ok(!text.includes(digest), `${kind} leaks the collected digest`);
    }
  }

  const local = validateReportInput(cli('--diff', snapshotPath, '--include-digests'));
  assert.equal(local.report.redaction_mode, 'local_digests');
  assert.equal(local.report.local_digests.claude_json_user_id.before_digest, digest);
  assert.equal(local.hasDigests, true);
  const model = buildShareCardModel({ type: 'report', kind: 'diff', report: local.report, detailed: true }, rules);
  assert.match(model.warning, /禁止直接对外转发/);
  assert.ok(!JSON.stringify(model).includes(digest));
});

test('untrusted values in whitelisted slots are rejected or neutralised', () => {
  const raw = withCanaries(examples.scan);
  raw.tool_version = '/home/canaryuser';
  raw.rules_version = 'CANARYHOST';
  raw.scanned_at_utc = '203.0.113.77';
  raw.collector_diagnostics = [{ collector_id: '/home/canaryuser', state: 'CANARYHOST' }];
  raw.unobservable_server_boundary = { state: 'not_observable', blindspot_ids: ['/home/canaryuser', 'mobile_state'] };
  raw.anchor_observations.push({ anchor_id: '/home/canaryuser', state: 'present' });
  const clean = sanitizeReportForShare(raw, 'scan', rules);
  const model = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, detailed: true }, rules);
  assertNoCanary(JSON.stringify(clean), 'sanitized report');
  assertNoCanary(JSON.stringify(model), 'card model');
  assert.equal(clean.toolVersion, null);
  assert.equal(clean.rulesVersion, null);
  assert.equal(clean.date, null);
  assert.equal(clean.unknownAnchors, 1);
  assert.deepEqual(clean.blindspotIds, ['mobile_state']);
  assert.match(JSON.stringify(model), /另有 1 项未知锚点未展示/);
});

test('oversized, malformed and unsupported inputs return explicit Chinese errors without throwing', () => {
  assert.equal(MAX_REPORT_BYTES, 2 * 1024 * 1024);
  const cases = [
    ['too_large', 'x'.repeat(MAX_REPORT_BYTES + 1), /超过 2 MB 上限/],
    ['too_large', new Uint8Array(MAX_REPORT_BYTES + 1), /超过 2 MB 上限/],
    ['empty', '', /是空的/],
    ['empty', '   \n ', /是空的/],
    ['bad_json', '{"schema": "cloud-mirror.scan.v3", ', /不是合法 JSON/],
    ['not_object', '[1, 2, 3]', /不是 JSON 对象/],
    ['not_object', '"cloud-mirror.scan.v3"', /不是 JSON 对象/],
    ['unsupported_schema', '{"schema": "cloud-mirror.scan.v9"}', /暂不支持/],
    ['unsupported_schema', '{"schema": "cloud-mirror.snapshot.v2"}', /暂不支持/],
    ['unsupported_schema', '{"scan": {"schema": "x"}, "diff": {"schema": "y"}}', /暂不支持/],
    ['malformed', '{"schema": "cloud-mirror.diff.v3"}', /结构不完整/],
    ['malformed', JSON.stringify({ ...examples.diff, anchor_observations: [{ anchor_id: 'os_machine_id', status: 'MAYBE' }] }), /结构不完整/],
    ['malformed', JSON.stringify({ ...examples.scan, anchor_observations: [{ anchor_id: 'os_machine_id', state: 'present' }, { anchor_id: 'os_machine_id', state: 'absent' }] }), /重复锚点/],
    ['malformed', JSON.stringify({ ...examples.diff, anchor_observations: [{ anchor_id: 'os_machine_id', status: 'UNCHANGED', substatus: 'not_observed' }] }), /substatus/],
    ['unsupported_type', 42, /无法识别/],
    ['unsupported_type', null, /无法识别/],
  ];
  for (const [reason, input, message] of cases) {
    let result;
    assert.doesNotThrow(() => { result = validateReportInput(input); });
    assert.equal(result.ok, false, String(reason));
    assert.equal(result.error.code, 'INVALID-REPORT-PAYLOAD');
    assert.equal(result.error.reason, reason);
    assert.match(result.error.message, /[\u4e00-\u9fa5]/, 'error message must be Chinese');
    assert.match(result.error.message, message);
  }
  const atLimit = validateReportInput(JSON.stringify(examples.scan));
  assert.equal(atLimit.ok, true);
});

test('user-facing assets never leak internal jargon', () => {
  const files = ['docs/index.html', 'docs/guide/index.html', 'docs/report.html', 'docs/app.js', 'docs/landing.js', 'docs/data.js', 'rules/anthropic.json'];
  for (const rel of files) {
    assert.doesNotMatch(read(rel), /yetone|magpie|herdr|delegate/i, `${rel} leaks internal term`);
  }
});

test('native append/replaceChildren calls never pass raw ternary null or undefined', () => {
  const findRawNull = (source) => {
    const callRe = /\.(append|replaceChildren)\(/g;
    let match;
    while ((match = callRe.exec(source)) !== null) {
      let depth = 1;
      let i = match.index + match[0].length;
      let quote = null;
      let topLevel = '';
      while (i < source.length && depth > 0) {
        const ch = source[i];
        if (quote) {
          if (ch === '\\') i += 1;
          else if (ch === quote) quote = null;
        } else if (ch === '\'' || ch === '"' || ch === '`') {
          quote = ch;
        } else if (ch === '(' || ch === '[' || ch === '{') {
          depth += 1;
        } else if (ch === ')' || ch === ']' || ch === '}') {
          depth -= 1;
        } else if (depth === 1) {
          topLevel += ch;
        }
        i += 1;
      }
      const args = source.slice(match.index + match[0].length, i - 1).trim();
      if (!/^\.\.\.\[[\s\S]*\]\.filter\(Boolean\)$/.test(args) && /:\s*(?:null|undefined)\b/.test(topLevel)) {
        return `.${match[1]}(): ${args.slice(0, 80)}`;
      }
    }
    return null;
  };
  // Sanity-check the guard itself catches raw ternary null while allowing safe builders and filtered spreads.
  assert.ok(findRawNull('costPanel.append(a, flag ? x : null);'));
  assert.ok(findRawNull('box.replaceChildren(flag ? x : undefined);'));
  assert.equal(findRawNull('costPanel.append(...[flag ? x : null].filter(Boolean));'), null);
  assert.equal(findRawNull('box.replaceChildren(h("div", 0, 0, [flag ? x : null]));'), null);
  for (const rel of ['docs/app.js', 'docs/landing.js']) {
    const hit = findRawNull(read(rel));
    assert.equal(hit, null, `${rel} passes raw null/undefined to ${hit}`);
  }
});

test('dual-mode risk grid, pure-risk caption, and drawReceipt riskGrid branch stay leak-free', () => {
  const raw = withCanaries(examples.scan);
  const clean = sanitizeReportForShare(raw, 'scan', rules);
  const alertGrid = buildRiskGrid(clean);
  assert.equal(alertGrid.length, 6);
  assert.deepEqual(alertGrid.map((c) => [c.label, c.status, c.state]), [
    ['① 本机进程', '偏显眼', 'alert'],
    ['② 域名与出口', '出口分裂', 'alert'],
    ['③ 设备指纹', '已留档 · 非告警', 'neutral'],
    ['④ 出口网络', '机房特征', 'alert'],
    ['⑤ 系统与地区', '时区偏离', 'alert'],
    ['⑥ 使用节律', '作息正常', 'ok'],
  ]);
  assertNoCanary(JSON.stringify(alertGrid), 'riskGrid');
  assert.equal(JSON.stringify(alertGrid).includes('clash'), false, 'riskGrid hides process category');

  // Exercise remaining enum branches: blocked_403, timeout, unsupported, cdn_or_tunnel, nightShare >= 0.35, offline, diff.
  const makeNet = (over) => ({ ...clean.networkQuality, domain_route_consistent: 'consistent', dual_stack_consistency: 'consistent', proxy_route_consistency: 'direct_only', region_support: 'supported', domains: {}, ...over });
  assert.deepEqual(buildRiskGrid({ ...clean, networkQuality: makeNet({ domains: { 'claude.ai': { http_state: 'blocked_403' } }, network_type_hint: 'cdn_or_tunnel', timezone_alignment: 'unknown' }), behaviorRhythm: { found: true, nightShare: 0.4 } }).map((c) => [c.status, c.state]), [
    ['偏显眼', 'alert'], ['含 403', 'alert'], ['已留档 · 非告警', 'neutral'], ['CDN/隧道', 'neutral'], ['未知', 'neutral'], ['凌晨偏高', 'alert'],
  ]);
  assert.equal(buildRiskGrid({ ...clean, networkQuality: makeNet({ domains: { 'claude.ai': { http_state: 'timeout' } } }) })[1].status, '访问异常');
  assert.equal(buildRiskGrid({ ...clean, networkQuality: makeNet({ region_support: 'unsupported' }) })[1].status, '地区不支持');
  assert.equal(buildRiskGrid({ ...clean, networkQuality: makeNet({ network_type_hint: 'isp_or_residential_unverified' }) })[3].state, 'ok');
  assert.deepEqual(buildRiskGrid({ ...clean, processState: 'uncollected', networkQuality: null, behaviorRhythm: null }).map((c) => [c.status, c.state]), [
    ['本档未查', 'neutral'], ['离线未测', 'neutral'], ['已留档 · 非告警', 'neutral'], ['离线未测', 'neutral'], ['未测对齐', 'neutral'], ['未统计', 'neutral'],
  ]);
  assert.equal(buildRiskGrid({ ...clean, kind: 'diff', processState: 'uncollected', networkQuality: null, behaviorRhythm: null })[0].status, '不重扫');

  // Pure-risk caption includes riskSummary with zero billing noise.
  const { buildCaption, drawReceipt, AXIS_LINE } = require(path.join(ROOT, 'docs/receipt.js'));
  const cap = buildCaption({ source: 'local', kind: 'scan', quote: '先看风控', envStatus: '环境显眼', riskSummary: '2 类风控信号偏显眼', profile: '隐私侵入型', region: '你好，我的美国朋友', host: 'cloudmirror.dev' });
  assert.equal(cap, '「先看风控」\n\n本机风控体检：环境显眼（2 类风控信号偏显眼 · 隐私侵入型）\n本机只读自查，0 上传｜你好，我的美国朋友\n刚被封或准备买？10 秒查雷点：cloudmirror.dev');
  assert.doesNotMatch(cap, /部分统计|月付|\$200/);
  const noBillAlertCap = receiptCaption(buildShareCardModel({ type: 'report', kind: 'scan', report: { ...raw, token_bill: undefined } }, rules));
  assert.match(noBillAlertCap, /4 类风控信号偏显眼/);

  // drawReceipt riskGrid branch draws 3x2 grid above y=1174 and respects memeNote=''.
  const prevDoc = globalThis.document;
  const runDraw = (spec) => {
    const texts = [], rects = [];
    const ctx = {
      font: '', fillStyle: '', strokeStyle: '', lineWidth: 1, textAlign: 'left', textBaseline: 'alphabetic',
      measureText: (s) => ({ width: String(s).length * 14 }),
      fillRect: (x, y, w, h) => rects.push(['fill', x, y, w, h, ctx.fillStyle]),
      strokeRect: (x, y, w, h) => rects.push(['stroke', x, y, w, h, ctx.strokeStyle]),
      fillText: (t, x, y) => texts.push([t, x, y, ctx.fillStyle]),
      beginPath() {}, moveTo() {}, lineTo() {}, stroke() {}, setLineDash() {}, drawImage() {},
    };
    globalThis.document = { createElement: () => ({ width: 0, height: 0, getContext: () => ctx, toDataURL: () => 'data:image/png;base64,x' }) };
    try { drawReceipt(spec, { complete: true, naturalWidth: 420 }); } finally { globalThis.document = prevDoc; }
    return { texts, rects };
  };
  const baseSpec = {
    title: 'CLAUDE 风控体检小票', stampTop: 'LOCAL VERIFIED', stampBottom: '本机实测钢印',
    envChip: '环境显眼', costChip: '深度体检', heroEyebrow: '本机风控体检结论',
    heroValue: '环境显眼', rankLabel: '4 类风控信号偏显眼', subLine: '重点关注：本机进程', cardFoot: '只读本机信号',
    quote: '先看风控', quadrants: rules.vendors.anthropic.buffet_quadrants, siteLabel: 'cloudmirror.dev', memeNote: '',
  };
  const gridDraw = runDraw({ ...baseSpec, stampedKey: null, showQuadrants: false, riskGrid: alertGrid });
  assert.ok(gridDraw.texts.some(([t, , y]) => t === '本机 6 类风控因素红绿灯（0 隐私明细）' && y === 942));
  assert.equal(gridDraw.texts.some(([t]) => t === AXIS_LINE), false);
  assert.equal(gridDraw.texts.some(([t]) => t === '示例配图 · 非账号判定'), false);
  const gridBoxes = gridDraw.rects.filter(([k, , y, w, h]) => k === 'fill' && w === 292 && h === 90 && y >= 960);
  assert.equal(gridBoxes.length, 6);
  assert.ok(gridBoxes.every(([, x, y, w, h]) => x >= 90 && x + w <= 990 && y + h <= 1150));
  const stampedDraw = runDraw({ ...baseSpec, stampedKey: 'check_under', riskGrid: alertGrid });
  assert.ok(stampedDraw.rects.some(([k, , y, w, h]) => k === 'fill' && y === 654 && w === 900 && h === 150), 'combo quote box is 654..804');
  assert.ok(stampedDraw.texts.some(([t, , y]) => t === '本机 6 类风控因素红绿灯（0 隐私明细）' && y === 830), 'combo grid heading at y=830');
  const comboGridBoxes = stampedDraw.rects.filter(([k, , y, w, h]) => k === 'fill' && w === 292 && h === 50 && y >= 842);
  assert.equal(comboGridBoxes.length, 6);
  assert.ok(comboGridBoxes.every(([, x, y, w, h]) => x >= 90 && x + w <= 990 && y + h <= 950));
  for (const item of alertGrid) {
    assert.ok(stampedDraw.texts.some(([t]) => t === item.label), `combo draws ${item.label}`);
    assert.ok(stampedDraw.texts.some(([t]) => t === item.status), `combo draws ${item.status}`);
  }
  assert.ok(stampedDraw.texts.some(([t, , y]) => t === AXIS_LINE && y === 980), 'combo axis line at y=980');
  const comboQuadBoxes = stampedDraw.rects.filter(([k, , y, w, h]) => k === 'fill' && w === 450 && h === 76 && y >= 994);
  assert.equal(comboQuadBoxes.length, 4);
  assert.ok(comboQuadBoxes.every(([, , y, , h]) => y + h <= 1146));
  assert.ok(stampedDraw.texts.some(([t]) => t.startsWith('✓ ')));
  const showQuadDraw = runDraw({ ...baseSpec, stampedKey: null, showQuadrants: true, riskGrid: alertGrid });
  assert.ok(showQuadDraw.rects.some(([k, , y, w, h]) => k === 'fill' && y === 654 && w === 900 && h === 150), 'showQuadrants without stamp uses combo layout');
  assert.equal(showQuadDraw.rects.filter(([k, , y, w, h]) => k === 'fill' && w === 292 && h === 50 && y >= 842).length, 6);
  assert.equal(showQuadDraw.rects.filter(([k, , y, w, h]) => k === 'fill' && w === 450 && h === 76 && y >= 994).length, 4);
  for (const name of Object.values(baseSpec.quadrants)) {
    assert.ok(showQuadDraw.texts.some(([t]) => t === name), `showQuadrants draws ${name} without a stamp`);
  }
  assert.equal(showQuadDraw.texts.some(([t]) => t.startsWith('✓ ')), false, 'unstamped showQuadrants marks no quadrant hit');
  const stampedOnly = runDraw({ ...baseSpec, stampedKey: 'check_under', riskGrid: null });
  assert.ok(stampedOnly.rects.some(([k, , y, w, h]) => k === 'fill' && y === 660 && w === 900 && h === 232), 'stamped-only keeps original quote box');
  assert.ok(stampedOnly.texts.some(([t, , y]) => t === AXIS_LINE && y === 942));

  // Public quiz always emits the 6-item preview riskGrid (both unstamped and stamped modes).
  const { model_pricing: { plans }, buffet_quadrants: quadrants } = rules.vendors.anthropic;
  const prospect = receiptModel(plans, quadrants, 'prospect', 'under', ['local_tools'], 'cli', '', { envAnswered: true });
  assert.equal(prospect.riskGrid.length, 6);
  assert.equal(prospect.showQuadrants, false, 'pure prospect stays spacious 6-grid without quadrants');
  assert.deepEqual(prospect.riskGrid[0], { label: '① 本机进程', status: '已勾代理工具', state: 'alert' });
  assert.deepEqual(prospect.riskGrid[2], { label: '③ 设备指纹', status: '实测后留档 · 非告警', state: 'neutral' });
  assert.equal(receiptModel(plans, quadrants, 'Pro', 'under', [], 'cli').showQuadrants, true, 'paid quiz keeps quadrants even before env answer');
  assert.equal(receiptModel(plans, quadrants, 'banned', 'over', ['unsure'], 'cli').showQuadrants, true);
  assert.equal(receiptModel(plans, quadrants, 'Ultra', 'lv2', [], 'cli', '', { envAnswered: false }).showQuadrants, true);
  assert.equal(receiptModel(plans, quadrants, 'Pro', 'under', [], 'cli').riskGrid.length, 6);

  // wrapTokens keeps closing CJK/ASCII punctuation attached so wrapped lines never start with it.
  const { wrapTokens } = require(path.join(ROOT, 'docs/receipt.js'));
  const measureCtx = { measureText: (s) => ({ width: Array.from(s).length * 10 }) };
  const samples = [
    ['“刚交完月费，账号就没了，这波算我给机房交学费。”', 80],
    ['「你以为用了代理就行，其实还差远了！」', 60],
    ['Ultra $200/月，结果两天就被封，真的无语。', 90],
    ['Hello, world! Testing: wrapping; ok?', 70],
  ];
  for (const [text, max] of samples) {
    const lines = wrapTokens(measureCtx, text, max);
    assert.ok(lines.length >= 2, `expected wrapping for ${text}`);
    for (const line of lines.slice(1)) {
      assert.doesNotMatch(line, /^[，。！？；：、」”’）》】,.!?;:]/, `wrapped line starts with punctuation: ${line}`);
    }
  }

  // Manual self-reported modes: cumulative banned loss and manual ROI payback.
  const bFree = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-banned', isFree: true, plan: 0, bannedCount: 3 } }, rules);
  assert.deepEqual([bFree.banned, bFree.manual, bFree.bannedUsd, bFree.banRank], [true, true, 0, '零元体验风控']);
  assert.equal(bFree.showQuadrants, true, 'manual modes keep quadrants');
  assert.equal(buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'risk', showBill: false } }, rules).showQuadrants, false, 'pure risk mode hides quadrants');
  assert.equal(buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'bill', plan: 200 } }, rules).showQuadrants, true, 'bill mode keeps quadrants');
  assert.match(bFree.subtitle, /LOCAL \+ SELF-REPORT · 风控实测 · 战绩自填/);

  const b1 = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-banned', plan: 200, bannedCount: 1 } }, rules);
  assert.deepEqual([b1.bannedUsd, b1.banRank], [200, 'Dario 天使投资人']);
  const b3 = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-banned', plan: 200, bannedCount: 3, planLabel: 'Ultra' } }, rules);
  assert.deepEqual([b3.bannedUsd, b3.banRank, b3.quadrant], [600, 'Dario 连续天使投资人', 'check_under']);
  assert.match(receiptCaption(b3), /封号战损：血亏 \$600（Dario 连续天使投资人）/);
  const b4 = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-banned', plan: 20, bannedCount: 4 } }, rules);
  assert.deepEqual([b4.bannedUsd, b4.banRank], [80, 'Dario 领投股东']);
  assert.equal(buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-banned', plan: 200, bannedCount: 0 } }, rules).bannedCount, 1);
  assert.equal(buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-banned', plan: 200, bannedCount: 120 } }, rules).bannedCount, 99);
  assertNoCanary(JSON.stringify(b3) + receiptCaption(b3), 'manual-banned');

  const roiCheck = buildShareCardModel({ type: 'report', kind: 'scan', report: raw, costInfo: { mode: 'manual-roi', plan: 200, manualRatio: 15 } }, rules);
  assert.deepEqual([roiCheck.manual, roiCheck.manualRoi, roiCheck.quadrant, roiCheck.memeKey, roiCheck.manualTierName], [true, true, 'check_over', 'check_over', 'Lv.5 显卡杀手']);
  assert.match(roiCheck.subtitle, /LOCAL \+ SELF-REPORT · 风控实测 · 战绩自填/);
  assert.doesNotMatch(receiptCaption(roiCheck), /吃回 \$/);
  const roiSteady = buildShareCardModel({ type: 'report', kind: 'scan', report: { ...examples.scan, observations: [], network_quality: makeNet({ network_type_hint: 'isp_or_residential_unverified', timezone_alignment: 'aligned' }) }, costInfo: { mode: 'manual-roi', plan: 200, manualRatio: 15 } }, rules);
  assert.deepEqual([roiSteady.quadrant, roiSteady.memeKey], ['steady_over', 'steady_over']);
  const roiUnknown = buildShareCardModel({ type: 'report', kind: 'scan', report: { ...examples.scan, observations: [], network_quality: null }, costInfo: { mode: 'manual-roi', plan: 200, manualRatio: 15 } }, rules);
  assert.deepEqual([roiUnknown.quadrant, roiUnknown.memeKey, roiUnknown.manualTierName], [null, 'steady_over', 'Lv.5 显卡杀手']);
  assertNoCanary(JSON.stringify(roiCheck) + receiptCaption(roiCheck), 'manual-roi');
});

test('apple tax and overhead cost breakdown, placeholders, quote pools, and captions', () => {
  const { formatQuote, buildCaption, overheadNote } = require(path.join(ROOT, 'docs/receipt.js'));
  const anthro = rules.vendors.anthropic;
  const rq = anthro.receipt_quotes;
  const { model_pricing: { plans }, buffet_quadrants: quadrants } = anthro;

  // formatQuote backward compatibility and {base}/{overhead}/{usd} placeholders.
  assert.equal(formatQuote('实掏 {usd}', 280), '实掏 $280');
  assert.equal(
    formatQuote('官价 {base} + 损耗 {overhead} = 实掏 {usd}', 280, { baseUsd: 200, overheadUsd: 80 }),
    '官价 $200 + 损耗 $80 = 实掏 $280',
  );
  assert.equal(overheadNote(200, 80), 'Claude 只收官价 $200；多出的 $80（苹果税/家宽配套）归 Apple 或配套方，不进 Anthropic 口袋，但全算你的真实成本与回本门槛。');

  // buildCaption overhead breakdowns for banned and normal/bill modes.
  assert.equal(
    buildCaption({ source: 'local', kind: 'banned', quote: '血亏', plan: 280, baseUsd: 200, overheadUsd: 80, free: false, region: '', host: 'cloudmirror.dev' }),
    '「血亏」\n\n封号总战损：血亏 $280（官价 $200 + 苹果税/配套损耗 $80，Dario 天使投资人）\n已跑完本机环境排雷\n刚被封或准备买？10 秒查雷点：cloudmirror.dev',
  );
  const pubOhBillCap = buildCaption({ source: 'public', kind: 'bill', quote: '倒贴', title: 'Dario 最爱 VIP', tierName: 'Lv.1 续费股东', ratio: '0.3–1×', plan: 280, baseUsd: 200, overheadUsd: 80, host: 'cloudmirror.dev' });
  assert.match(pubOhBillCap, /^「倒贴」\n\n自测结果：Dario 最爱 VIP（Lv\.1 续费股东 · 自估 0\.3–1×）\n总投入 \$280（官价 \$200 \+ 损耗 \$80）/);

  // Real-bill overhead_trap: base $200, total $280, usage $230 => ate back base but lost to overhead.
  const trapRaw = { ...examples.scan, token_bill: { ...examples.scan.token_bill, plan_usd: 280, estimated_api_usd: 230 } };
  const trapModel = buildShareCardModel({ type: 'report', kind: 'scan', report: trapRaw, costInfo: { mode: 'bill', plan: 280, baseUsd: 200, overheadUsd: 80, quoteIndex: 0 } }, rules);
  assert.equal(trapModel.heroQuote, formatQuote(rq.overhead_trap[0], 280, { baseUsd: 200, overheadUsd: 80 }));
  assert.match(trapModel.heroQuote, /\$200[\s\S]*\$80[\s\S]*\$280/);
  assert.match(receiptCaption(trapModel), /总投入 \$280（官价 \$200 \+ 损耗 \$80） 吃回 \$230/);

  // Real-bill overhead_under: usage $180 < base $200 => overhead_under pool.
  const underRaw = { ...examples.scan, token_bill: { ...examples.scan.token_bill, plan_usd: 280, estimated_api_usd: 180 } };
  const underModel = buildShareCardModel({ type: 'report', kind: 'scan', report: underRaw, costInfo: { mode: 'bill', plan: 280, baseUsd: 200, overheadUsd: 80, quoteIndex: 1 } }, rules);
  assert.equal(underModel.heroQuote, formatQuote(rq.overhead_under[1], 280, { baseUsd: 200, overheadUsd: 80 }));

  // Banned with overhead: single account and 3-account cumulative totals.
  const ban1 = buildShareCardModel({ type: 'report', kind: 'scan', report: examples.scan, costInfo: { mode: 'manual-banned', plan: 280, baseUsd: 200, overheadUsd: 80, bannedCount: 1, quoteIndex: 1 } }, rules);
  assert.equal(ban1.heroQuote, formatQuote(rq.banned_overhead[1], 280, { baseUsd: 200, overheadUsd: 80 }));
  assert.match(ban1.heroQuote, /\$280[\s\S]*\$200[\s\S]*\$80/);
  const ban3 = buildShareCardModel({ type: 'report', kind: 'scan', report: examples.scan, costInfo: { mode: 'manual-banned', plan: 280, baseUsd: 200, overheadUsd: 80, bannedCount: 3, quoteIndex: 2 } }, rules);
  assert.deepEqual([ban3.bannedUsd, ban3.baseUsd, ban3.overheadUsd], [840, 600, 240]);
  assert.equal(ban3.heroQuote, formatQuote(rq.banned_overhead[2], 840, { baseUsd: 600, overheadUsd: 240 }));
  assert.match(receiptCaption(ban3), /封号总战损：血亏 \$840（官价 \$600 \+ 苹果税\/配套损耗 \$240，Dario 连续天使投资人）/);

  // Public quiz overhead model & caption.
  const pubOhBan = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', appleTax: true, extraUsd: 30, quoteIndex: 0 });
  assert.deepEqual([pubOhBan.costChip, pubOhBan.extraChip, pubOhBan.baseUsd, pubOhBan.overheadUsd], ['总投入 $280', '官价 $200 · 损耗 $80', 200, 80]);
  assert.equal(pubOhBan.quote, formatQuote(rq.banned_overhead[0], 280, { baseUsd: 200, overheadUsd: 80 }));
  assert.match(pubOhBan.note, /Claude 只收官价 \$200；多出的 \$80/);
  assert.match(pubOhBan.shares[0], /封号总战损：血亏 \$280（官价 \$200 \+ 苹果税\/配套损耗 \$80，Dario 天使投资人）/);

  const pubOhUnder = receiptModel(plans, quadrants, 'Ultra', 'lv1', [], 'cli', '', { appleTax: true, extraUsd: 30, quoteIndex: 0 });
  assert.deepEqual([pubOhUnder.costChip, pubOhUnder.extraChip], ['总投入 $280', '官价 $200 · 损耗 $80']);
  assert.equal(pubOhUnder.quote, formatQuote(rq.overhead_under[0], 280, { baseUsd: 200, overheadUsd: 80 }));
  assert.match(pubOhUnder.shares[0], /总投入 \$280（官价 \$200 \+ 损耗 \$80）/);
  // Public quiz multi-account ban counts (1 / 3 / 4), clamping, and cumulative overhead breakdown.
  const pubBan1 = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', bannedCount: 1 });
  assert.deepEqual([pubBan1.bannedCount, pubBan1.usd, pubBan1.tierName, pubBan1.costChip, pubBan1.heroValue], [1, 200, 'Dario 天使投资人', '月付 $200', '血亏 $200']);
  const pubBan3 = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', bannedCount: 3 });
  assert.deepEqual([pubBan3.bannedCount, pubBan3.usd, pubBan3.tierName, pubBan3.banPlanLabel, pubBan3.costChip, pubBan3.heroValue, pubBan3.ticket], [3, 600, 'Dario 连续天使投资人', 'Ultra', '已封 3 号 · 单号 $200', '血亏 $600', 'Ultra $200/月 × 3 = 血亏 $600']);
  assert.match(pubBan3.shares[0], /封号战损：血亏 \$600（Dario 连续天使投资人）/);
  const pubBan4 = receiptModel(plans, quadrants, 'Pro', 'lv0', [], 'cli', '', { banned: true, planKey: 'Pro', bannedCount: 4 });
  assert.deepEqual([pubBan4.bannedCount, pubBan4.usd, pubBan4.tierName], [4, 80, 'Dario 领投股东']);
  assert.match(pubBan4.shares[0], /封号战损：血亏 \$80（Dario 领投股东）/);
  const pubOhBan3 = receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', appleTax: true, extraUsd: 30, bannedCount: 3, quoteIndex: 2 });
  assert.deepEqual(
    [pubOhBan3.bannedCount, pubOhBan3.usd, pubOhBan3.baseUsd, pubOhBan3.overheadUsd, pubOhBan3.costChip, pubOhBan3.extraChip, pubOhBan3.heroValue, pubOhBan3.tierName],
    [3, 840, 600, 240, '封 3 号 · 实掏 $840', '官价 $600 · 损耗 $240', '血亏 $840', 'Dario 连续天使投资人'],
  );
  assert.equal(pubOhBan3.ticket, 'Ultra 苹果税 $250 + 配套 $30 = 实付 $280/月 × 3 = 血亏 $840');
  assert.equal(pubOhBan3.quote, formatQuote(rq.banned_overhead[2], 840, { baseUsd: 600, overheadUsd: 240 }));
  assert.match(pubOhBan3.note, /Claude 只收官价 \$600；多出的 \$240/);
  assert.match(pubOhBan3.shares[0], /封号总战损：血亏 \$840（官价 \$600 \+ 苹果税\/配套损耗 \$240，Dario 连续天使投资人）/);
  const pubFreeBan3 = receiptModel(plans, quadrants, 'prospect', 'lv0', [], 'cli', '', { banned: true, planKey: 'prospect', bannedCount: 3 });
  assert.deepEqual([pubFreeBan3.bannedCount, pubFreeBan3.usd, pubFreeBan3.tierName, pubFreeBan3.costChip, pubFreeBan3.heroValue, pubFreeBan3.ticket], [3, null, '零元体验风控', '已封 3 个 · 免费号 $0', '已封 3 个 · $0', '已封 3 个免费号 $0']);
  assert.match(pubFreeBan3.shares[0], /封号记录：免费号 \$0 秒封（零元体验风控）/);
  for (const [raw, expected] of [[0, 1], [-2, 1], ['', 1], ['abc', 1], [3.9, 3], [120, 99]]) {
    assert.equal(receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: true, planKey: 'Ultra', bannedCount: raw }).bannedCount, expected, `clamp ${String(raw)}`);
  }
  assert.equal(receiptModel(plans, quadrants, 'Ultra', 'lv0', [], 'cli', '', { banned: false, planKey: 'Ultra', bannedCount: 5 }).bannedCount, 1);
  assert.equal(receiptModel(plans, quadrants, 'banned', 'lv0', [], 'cli', '', { bannedCount: 5 }).bannedCount, 1);
  // Old misleading attributions are removed from receipt_quotes.
  const rqText = JSON.stringify(rq);
  for (const stale of ['Dario 收钱挺快', '交了 {usd} 还要配网络', '给 Anthropic 交房租', '连订个 {usd} 月卡']) {
    assert.equal(rqText.includes(stale), false, `stale quote remains: ${stale}`);
  }
});

test('full state-space formal invariant check (I1-I8) across landing and offline receipts', () => {
  const { drawReceipt, wrapTokens, MINIMAL_FALLBACK_QUOTE } = require(path.join(ROOT, 'docs/receipt.js'));
  const anthro = rules.vendors.anthropic;
  const rq = anthro.receipt_quotes;
  const { model_pricing: { plans }, buffet_quadrants: quadrants } = anthro;
  const prevDoc = globalThis.document;
  const runDraw = (spec) => {
    const texts = [], rects = [], dashes = [];
    const ctx = {
      font: '', fillStyle: '', strokeStyle: '', lineWidth: 1, textAlign: 'left', textBaseline: 'alphabetic',
      measureText: (s) => ({ width: Array.from(String(s)).length * 14 }),
      fillRect: (x, y, w, h) => rects.push(['fill', x, y, w, h, ctx.fillStyle]),
      strokeRect: (x, y, w, h) => rects.push(['stroke', x, y, w, h, ctx.strokeStyle, ctx.lineWidth]),
      fillText: (t, x, y, maxW) => texts.push([String(t), x, y, ctx.fillStyle, maxW, ctx.font]),
      setLineDash: (arr) => dashes.push(arr.slice()),
      beginPath() {}, moveTo() {}, lineTo() {}, stroke() {}, drawImage() {},
    };
    globalThis.document = { createElement: () => ({ width: 0, height: 0, getContext: () => ctx, toDataURL: () => 'data:image/png;base64,x' }) };
    try { drawReceipt(spec, { complete: true, naturalWidth: 420 }); } finally { globalThis.document = prevDoc; }
    return { texts, rects, dashes };
  };
  const checkInvariants = (label, { spec, caption, memeKey, riskGrid, showQuadrants, stampedKey, candidateKeys, banned, manual, overheadUsd, baseUsd, apiUsd, totalUsd, free, isPureRisk, note = '' }) => {
    // I1: no raw placeholders or forbidden internal strings in primary copy.
    const surfaceText = [spec.heroValue, spec.quote, spec.subLine, caption].join('\n');
    assert.doesNotMatch(surfaceText, /尚无可计价样本|部分统计|\bnull\b|\bundefined\b|\bNaN\b|\[object Object\]/, `${label} I1`);
    // I2: 6-item risk grid completely drawn, zero privacy leaks.
    assert.equal(riskGrid.length, 6, `${label} I2 count`);
    const drawn = runDraw(spec);
    const drawnText = drawn.texts.map(([t]) => t).join('\n');
    for (const cell of riskGrid) {
      assert.ok(drawn.texts.some(([t]) => t === cell.label), `${label} I2 missing label ${cell.label}`);
      assert.ok(drawn.texts.some(([t]) => t === cell.status), `${label} I2 missing status ${cell.status}`);
    }
    assertNoCanary(drawnText + '\n' + caption, `${label} I2`);
    assert.equal(drawnText.includes('clash'), false, `${label} I2 hides process category`);
    // I3: no all-white 4-cell dead state; banned always stamps check_under.
    if (showQuadrants) {
      const hasStamp = !!stampedKey;
      const hasCands = Array.isArray(candidateKeys) && candidateKeys.length === 2;
      assert.ok(hasStamp || hasCands, `${label} I3 dead quadrant state`);
      if (hasStamp) {
        assert.ok(drawn.texts.some(([t]) => t === '✓ ' + quadrants[stampedKey]), `${label} I3 missing stamp ✓`);
        assert.equal(drawn.texts.some(([t]) => t.startsWith('？')), false, `${label} I3 unexpected ？ with stamp`);
      } else {
        for (const ck of candidateKeys) {
          assert.ok(drawn.texts.some(([t]) => t === '？' + quadrants[ck]), `${label} I3 missing candidate ？${ck}`);
        }
        assert.ok(drawn.dashes.some((d) => d.length === 2 && d[0] === 8 && d[1] === 5), `${label} I3 missing dashed candidate box`);
        assert.deepEqual(drawn.dashes[drawn.dashes.length - 1], [], `${label} I3 lineDash not reset`);
      }
    } else {
      assert.equal(stampedKey, null, `${label} I3 hidden quadrants must not carry stamp`);
      assert.ok(!candidateKeys || candidateKeys.length === 0, `${label} I3 hidden quadrants must not carry candidates`);
    }
    if (banned) assert.equal(stampedKey, 'check_under', `${label} I3 banned must stamp check_under`);
    // I4: valid meme key and empty memeNote.
    assert.ok(QUADRANT_ORDER.includes(memeKey), `${label} I4 invalid memeKey ${memeKey}`);
    assert.equal(spec.memeNote, '', `${label} I4 non-empty memeNote`);
    // I5: overhead breakdown and stale-quote guard.
    if (overheadUsd > 0 && !free && !isPureRisk) {
      const ohAll = [spec.costChip, spec.extraChip, spec.subLine, caption].join('\n');
      assert.match(ohAll, /官价/, `${label} I5 missing 官价`);
      assert.match(ohAll, /损耗/, `${label} I5 missing 损耗`);
      for (const stale of ['给 Anthropic 交房租', 'Dario 收钱挺快', '订个 $']) {
        assert.equal(spec.quote.includes(stale), false, `${label} I5 stale quote: ${stale}`);
      }
      if (apiUsd != null && apiUsd >= baseUsd && apiUsd < totalUsd) {
        const expected = rq.overhead_trap.map((t) => t.replace(/\{base\}/g, '$' + baseUsd).replace(/\{overhead\}/g, '$' + overheadUsd).replace(/\{usd\}/g, '$' + totalUsd));
        assert.ok(expected.includes(spec.quote), `${label} I5 expected overhead_trap quote, got: ${spec.quote}`);
      }
    }
    if (overheadUsd === 0) {
      assert.equal([spec.costChip, spec.extraChip, spec.subLine, caption, note].join('\n').includes('损耗 $0'), false, `${label} I5 leaks 损耗 $0`);
    }
    // I6: manual receipt stamp contract.
    if (manual) {
      assert.equal(spec.stampTop, 'LOCAL + SELF-REPORT', `${label} I6 stampTop`);
      assert.equal(spec.stampBottom, '风控实测 · 战绩自填', `${label} I6 stampBottom`);
    }
    // I7: all upper-body elements stay <= y=1150 (above y=1174 dashed rule), right-card lines enforce maxW <= 456, cardFoot stays concise, and wrapped lines avoid leading close punct.
    const upperRects = drawn.rects.filter(([k, , y, , h]) => k === 'fill' && y > 0 && y < 1174 && h < 1000);
    assert.ok(upperRects.every(([, , y, , h]) => y + h <= 1150), `${label} I7 rect exceeds y=1150`);
    const rightCardTexts = drawn.texts.filter(([, x]) => x === 508);
    assert.ok(rightCardTexts.length > 0 && rightCardTexts.every(([, , , , maxW]) => typeof maxW === 'number' && maxW <= 456), `${label} I7 right-card line missing maxW <= 456`);
    const footCompactLen = String(spec.cardFoot || '').replace(/\s+/g, '').length;
    assert.ok(footCompactLen <= 30, `${label} I7 cardFoot too long (${footCompactLen}): ${spec.cardFoot}`);
    const rightCardRects = drawn.rects.filter(([, x, y]) => x >= 476 && x < 990 && y >= 276 && y < 636);
    assert.ok(rightCardRects.length > 0 && rightCardRects.every(([, x, , w]) => x + w <= 990), `${label} I7 right-card rect overflows x=990`);
    const pillRects = drawn.rects.filter(([, , y]) => y === 298);
    assert.ok(pillRects.length > 0 && pillRects.every(([, x, , w]) => x + w <= 974), `${label} I7 pill overflows x=974`);
    const qLines = wrapTokens({ measureText: (s) => ({ width: Array.from(String(s)).length * 36 }) }, '“' + spec.quote + '”', 836);
    for (const line of qLines.slice(1)) {
      assert.doesNotMatch(line, /^[，。！？；：、]/, `${label} I7 leading punctuation: ${line}`);
    }
  };

  let stateCount = 0;
  const landingEnvs = [
    ['steady', [], { envAnswered: true }],
    ['check', ['local_tools', 'virtual_host'], { envAnswered: true }],
    ['pending', [], { envAnswered: false }],
    ['unsure', ['unsure'], { envAnswered: true }],
  ];
  const landingCosts = [
    ['official', false, 0],
    ['apple_tax', true, 0],
    ['extra_only', false, 30],
    ['apple_and_extra', true, 30],
  ];
  const landingUsages = [
    ['prospect', 'prospect', 'lv0', false, 1],
    ['under', 'Ultra', 'lv1', false, 1],
    ['over', 'Ultra', 'lv3', false, 1],
    ['banned_free', 'prospect', 'lv0', true, 1],
    ['banned_1', 'Ultra', 'lv0', true, 1],
    ['banned_3', 'Ultra', 'lv0', true, 3],
  ];
  for (const [envId, envSel, envOpt] of landingEnvs) {
    for (const [uId, planKey, usage, isBanned, bannedCount] of landingUsages) {
      for (const [cId, appleTax, extraUsd] of landingCosts) {
        const m = receiptModel(plans, quadrants, planKey, usage, envSel, 'cli', '', {
          ...envOpt, banned: isBanned, bannedCount, planKey, appleTax, extraUsd, region: 'SG', quoteIndex: stateCount,
        });
        const tone = m.banned || m.key.startsWith('check_') ? 'check' : m.key.startsWith('steady_') ? 'steady' : 'unknown';
        const isFree = m.freeAccount;
        const spec = {
          title: 'CLAUDE 风控体检小票', pillText: m.regionGreeting || '', pillHot: !!m.regionHot,
          stampTop: 'SELF CHECK', stampBottom: '公网自测小票', tone,
          envChip: m.envChip, costChip: m.costChip, extraChip: m.extraChip || (m.appleTax ? '含苹果税' : ''),
          heroEyebrow: m.banned ? '封号战损（通常不退月费）' : m.freeAccount ? '还没买 · 先看避坑' : '月费回本倍率 · 自估',
          heroValue: m.heroValue, rankLabel: m.banned && m.freeAccount ? '零元体验风控' : m.tierName,
          subLine: m.banned
            ? (m.freeAccount ? '先查清环境再重开'
              : m.overheadUsd > 0 ? `官价 $${m.baseUsd} + 苹果税/配套损耗 $${m.overheadUsd}（血本无归）`
              : m.bannedCount > 1 ? `${m.bannedCount} 个 ${m.banPlanLabel || '账号'} · 累计血亏 $${m.usd}`
              : `${m.costChip} · 血本无归`)
            : m.freeAccount ? '钱还在兜里 · 先看清楚' : m.overheadUsd > 0 ? `官价 $${m.baseUsd} + 损耗 $${m.overheadUsd} · 自估 ${m.heroValue}` : `${m.costChip} · ${m.title}`,
          cardFoot: m.environment, quote: m.quote, quadrants, stampedKey: m.stampedKey,
          candidateKeys: m.candidateKeys, axisLine: m.axisLine, showQuadrants: m.showQuadrants,
          riskGrid: m.riskGrid, gridHeading: '10 秒快测 6 类风控因素预览（实测见真值）', memeNote: '', siteLabel: 'cloudmirror.dev',
        };
        if (uId === 'prospect' && envId === 'steady') assert.equal(m.heroValue, '环境清爽');
        if (uId === 'prospect' && envId === 'check') assert.equal(m.heroValue, '环境显眼');
        if (uId === 'prospect' && (envId === 'pending' || envId === 'unsure')) assert.equal(m.heroValue, '$0 观望');
        checkInvariants(`landing/${envId}/${uId}/${cId}`, {
          spec, caption: m.shares[0], memeKey: m.memeKey, riskGrid: m.riskGrid,
          showQuadrants: m.showQuadrants, stampedKey: m.stampedKey, candidateKeys: m.candidateKeys,
          banned: m.banned, manual: false, overheadUsd: isFree ? 0 : m.overheadUsd,
          baseUsd: m.baseUsd, apiUsd: null, totalUsd: m.usd || 0, free: isFree, isPureRisk: false, note: m.note,
        });
        stateCount += 1;
      }
    }
  }

  // Offline surface across 3 envs × 9 usages × 5 cost profiles.
  const baseNet = examples.scan.network_quality;
  const offlineEnvs = [
    ['steady', { ...examples.scan, observations: [], collector_diagnostics: [{ collector_id: 'process_patterns', state: 'ok' }],
      network_quality: { ...baseNet, egress_country: 'SG', region_support: 'supported', domain_route_consistent: 'consistent', dual_stack_consistency: 'consistent', proxy_route_consistency: 'direct_only', timezone_alignment: 'aligned', network_type_hint: 'isp_or_residential_unverified', ipv4_country: 'SG', ipv6_country: 'SG', direct_country: 'SG' } }],
    ['check', withCanaries(examples.scan)],
    ['unknown', { ...examples.scan, observations: [], collector_diagnostics: [{ collector_id: 'process_patterns', state: 'ok' }], network_quality: null }],
  ];
  const offlineCosts = [
    ['official', false, 0, 200, 200, 0],
    ['apple_tax', true, 0, 200, 250, 50],
    ['extra_only', false, 30, 200, 230, 30],
    ['apple_and_extra', true, 30, 200, 280, 80],
    ['overhead_trap', true, 30, 200, 280, 80],
  ];
  const offlineUsages = [
    ['unpriced', 'risk', false],
    ['partial_low', 'risk', false],
    ['under', 'bill', true],
    ['over', 'bill', true],
    ['roi_under', 'manual-roi', false],
    ['roi_over', 'manual-roi', false],
    ['banned_free', 'manual-banned', false],
    ['banned_1', 'manual-banned', false],
    ['banned_3', 'manual-banned', false],
  ];
  for (const [envId, reportBase] of offlineEnvs) {
    for (const [uId, mode, fullBill] of offlineUsages) {
      for (const [cId, appleTax, extraUsd, baseUsd, totalUsd, ohUsd] of offlineCosts) {
        const isFree = uId === 'banned_free';
        const isTrap = cId === 'overhead_trap';
        const report = JSON.parse(JSON.stringify(reportBase));
        if (uId === 'unpriced') report.token_bill = { ...report.token_bill, estimated_api_usd: 0, total_tokens_m: 0, deduped_responses: 0, unpriced_responses: 0 };
        else if (uId === 'partial_low') report.token_bill = { ...report.token_bill, estimated_api_usd: 100, truncated_files: 2 };
        else if (uId === 'under') report.token_bill = { ...report.token_bill, plan_usd: totalUsd, estimated_api_usd: isTrap ? 230 : 120, unpriced_responses: 0, read_errors: 0, truncated_files: 0 };
        else if (uId === 'over') report.token_bill = { ...report.token_bill, plan_usd: totalUsd, estimated_api_usd: isTrap ? 230 : 600, unpriced_responses: 0, read_errors: 0, truncated_files: 0 };
        const clean = sanitizeReportForShare(report, 'scan', rules);
        const effPlan = isFree ? 0 : totalUsd;
        const bCount = uId === 'banned_3' ? 3 : 1;
        // I8: verify non-complete bills never enter bill mode.
        if (uId === 'unpriced' || uId === 'partial_low') {
          const checkBill = clean.tokenBill;
          const hasFull = !!(checkBill && checkBill.responses > checkBill.unpriced && checkBill.tokens > 0 && !((checkBill.errors || checkBill.unpriced || checkBill.truncated) && checkBill.usd < totalUsd));
          assert.equal(hasFull, false, `offline/${envId}/${uId}/${cId} I8 must not expose bill mode`);
        }
        const costInfo = {
          mode, showBill: fullBill, isFree, banned: mode === 'manual-banned', bannedCount: bCount,
          manualRatio: uId === 'roi_under' ? 0.5 : 15, plan: effPlan,
          baseUsd: isFree ? 0 : baseUsd, overheadUsd: isFree ? 0 : ohUsd,
          appleTax: isFree ? false : appleTax, planLabel: 'Ultra', quoteIndex: stateCount,
          receiptQuotes: rq,
        };
        const m = buildShareCardModel({ type: 'report', kind: 'scan', report, costInfo }, rules);
        const b = m.bill, fullB = !!(b && b.hasUsage && !b.lowP), ban = m.banned, roi = m.manualRoi;
        const pure = !ban && !b && !roi, bc = m.bannedCount || 1, loss = String(m.bannedUsd || 0), oh = m.overheadUsd || 0;
        const hasOh = oh > 0 && !m.isFree && !pure;
        const spec = {
          title: 'CLAUDE 风控体检小票', pillText: m.displayHolder || '', pillHot: !!m.regionHot,
          stampTop: m.manual ? 'LOCAL + SELF-REPORT' : m.verified ? 'LOCAL VERIFIED' : 'UNVERIFIED',
          stampBottom: m.manual ? '风控实测 · 战绩自填' : m.verified ? '本机实测钢印' : '离线载入 · 未核验',
          memeNote: '', tone: m.envRow === 'check' ? 'check' : m.envRow === 'steady' ? 'steady' : 'unknown',
          envChip: m.envStatus,
          costChip: ban ? (m.isFree ? '免费号 $0' : hasOh ? (bc > 1 ? `封 ${bc} 号 · 实掏 $${loss}` : `总投入 $${loss}`) : (bc > 1 ? `已封 ${bc} 个号 · 单号 $${m.singleUsd}` : `实付 $${m.singleUsd}`))
            : roi ? (hasOh ? `总投入 $${m.manualPlanUsd}` : m.manualDetail)
            : b ? (hasOh ? `总投入 $${b.plan}` : b.detail) : (m.profileLabel || '本机实测'),
          extraChip: hasOh ? `官价 $${m.baseUsd} · 损耗 $${oh}` : (!m.isFree && !pure && m.appleTax ? '含苹果税' : ''),
          heroEyebrow: ban ? '封号战损（通常不退月费）' : roi ? '自填体感回本倍率' : b ? '近 30 天月费回本倍率' : '本机风控体检结论',
          heroValue: ban ? (m.isFree ? '免费号 $0 秒封' : m.bannedUsd > 0 ? `血亏 $${loss}` : '已封号') : roi ? `${m.manualRatio}×` : fullB ? b.ratio : (m.envStatus === '资料不足' ? '待补核查' : m.envStatus),
          rankLabel: ban ? m.banRank : roi ? m.manualTierName : b && b.tierName ? b.tierName : m.riskRankLabel,
          subLine: ban ? (m.isFree ? '先查清环境再重开' : hasOh ? `官价 $${m.baseUsd} + 苹果税/配套损耗 $${oh}（血本无归）` : `月付 $${loss} · 血本无归`)
            : roi ? (hasOh ? `官价 $${m.baseUsd} + 损耗 $${oh} · 自估 ${m.manualRatio}×` : `实付 $${m.manualPlanUsd}`)
            : fullB ? (hasOh ? `官价 $${m.baseUsd} + 损耗 $${oh}` : `实付 $${b.plan}`) + ` · 估用 $${b.usd.toFixed(2)}`
            : m.riskSubLine,
          cardFoot: pure ? '只读本机信号，不代表官方封禁判定'
            : roi ? '风控信号来自本机实测 · 倍率为自填估算'
            : (m.profileLabel ? m.profileLabel + ' · ' : '') + (ban ? (m.isFree ? '查清本机线索再重开' : '苹果内购找 Apple 退款；官网直购查申诉邮件') : b && m.quadrant ? m.quadrants[m.quadrant] : '风控实测'),
          quote: m.heroQuote || MINIMAL_FALLBACK_QUOTE, quadrants: m.quadrants, stampedKey: m.quadrant,
          candidateKeys: m.candidateKeys, axisLine: m.axisLine, showQuadrants: !!m.showQuadrants,
          riskGrid: m.riskGrid, siteLabel: 'cloudmirror.dev',
        };
        const apiUsd = fullBill ? report.token_bill.estimated_api_usd : null;
        checkInvariants(`offline/${envId}/${uId}/${cId}`, {
          spec, caption: receiptCaption(m), memeKey: selectMemeKey(m), riskGrid: m.riskGrid,
          showQuadrants: m.showQuadrants, stampedKey: m.quadrant, candidateKeys: m.candidateKeys,
          banned: ban, manual: m.manual, overheadUsd: isFree || pure ? 0 : oh,
          baseUsd: m.baseUsd, apiUsd, totalUsd: effPlan, free: isFree, isPureRisk: pure,
        });
        stateCount += 1;
      }
    }
  }
  assert.equal(stateCount, 231, `expected 231 exhaustive states (96 landing + 135 offline), checked ${stateCount}`);
});
