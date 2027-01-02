/* Shared 1080x1440 receipt poster renderer (public + offline, file:// safe). */
(function (global) {
  'use strict';

  var QUADRANT_ORDER = ['steady_under', 'steady_over', 'check_under', 'check_over'];
  var AXIS_LINE = '上：环境清爽  下：环境显眼  ｜  ← 纯纯送钱   机房干冒烟 →';
  var FONT = '"Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif';
  var INK = '#25221c', RED = '#a52e1c', GREEN = '#1f6f43', MUTED = '#5c5244', NEU = '#7b6f5e', PAPER = '#f9f0dc', CARD = '#fff9ed';
  var ENV_CLEAN_CLAIM = /干净|一尘不染|拖过地|刚拆封|像圣人/;
  var FALLBACK_QUOTE = '钱还在自己兜里，先看清楚再决定。';
  var TIER_THRESHOLDS = [0.3, 1, 3, 6, 12, 25, 50];
  var TIER_DEFS = [
    [0.3, 0, 'Lv.0 慈善家'], [1, 1, 'Lv.1 续费股东'], [3, 2, 'Lv.2 回本新手'], [6, 3, 'Lv.3 羊毛老手'],
    [12, 4, 'Lv.4 烧卡大户'], [25, 5, 'Lv.5 显卡杀手'], [50, 6, 'Lv.6 羊毛王者'], [Infinity, 7, 'Lv.7 机房终结者'],
  ];

  function sanitizeHolder(raw) {
    return Array.from(String(raw == null ? '' : raw).replace(/[\u0000-\u001f\u007f]/g, '').replace(/\s+/gu, ' ').trim()).slice(0, 24).join('');
  }
  function formatMoney(n) {
    var v = Math.round(Number(n) * 100) / 100;
    return Number.isInteger(v) ? String(v) : v.toFixed(2);
  }
  function cleanExtraUsd(v) {
    var n = typeof v === 'number' ? v : Number(String(v == null ? '' : v).trim());
    return !isFinite(n) || n < 0 || n > 5000 ? 0 : Math.floor(n);
  }
  function computeMonthlyCost(planKey, baseUsd, appleTax, extraUsd) {
    var personal = /^(Pro|Max|Ultra)$/.test(planKey);
    var base = Number(baseUsd), safeBase = isFinite(base) && base > 0 ? base : 0;
    var taxed = !!(appleTax && personal), sub = taxed ? Math.round(safeBase * 1.25) : safeBase;
    var extra = cleanExtraUsd(extraUsd), appleTaxUsd = sub - safeBase;
    return { planKey: planKey, baseUsd: safeBase, appleTax: taxed, appleTaxUsd: appleTaxUsd, extraUsd: extra, overheadUsd: appleTaxUsd + extra, subscriptionUsd: sub, totalUsd: sub + extra };
  }
  function overheadNote(baseUsd, overheadUsd) {
    return 'Claude 只收官价 $' + formatMoney(baseUsd) + '；多出的 $' + formatMoney(overheadUsd) + '（苹果税/家宽配套）归 Apple 或配套方，不进 Anthropic 口袋，但全算你的真实成本与回本门槛。';
  }
  function getReceiptQuotes(explicit) {
    if (explicit && typeof explicit === 'object') return explicit;
    var r = typeof globalThis !== 'undefined' ? globalThis : global;
    return r.CLOUDMIRROR_RULES && r.CLOUDMIRROR_RULES.vendors && r.CLOUDMIRROR_RULES.vendors.anthropic && r.CLOUDMIRROR_RULES.vendors.anthropic.receipt_quotes || null;
  }
  function filterNeutralQuotes(pool) {
    var neutral = pool.filter(function (line) { return !ENV_CLEAN_CLAIM.test(line); });
    return neutral.length ? neutral : pool;
  }
  function formatQuote(tpl, usd, costMeta) {
    var s = String(tpl || FALLBACK_QUOTE);
    if (usd != null) s = s.replace(/\{usd\}/g, '$' + formatMoney(usd));
    if (costMeta && typeof costMeta === 'object') {
      if (costMeta.baseUsd != null) s = s.replace(/\{base\}/g, '$' + formatMoney(costMeta.baseUsd));
      if (costMeta.overheadUsd != null) s = s.replace(/\{overhead\}/g, '$' + formatMoney(costMeta.overheadUsd));
    }
    return s;
  }
  function pickQuote(pool, i) {
    var list = Array.isArray(pool) && pool.length ? pool : [FALLBACK_QUOTE];
    return list[Math.abs(Math.floor(Number(i) || 0)) % list.length];
  }
  function computePowerTier(ratio, explicitQuotes) {
    var n = Number(ratio), r = isFinite(n) && n > 0 ? n : 0;
    var hit = TIER_DEFS.find(function (row) { return r < row[0]; });
    var lv = hit[1], q = getReceiptQuotes(explicitQuotes);
    var get = function (k) { return q && q[k] || [FALLBACK_QUOTE]; };
    return { level: lv, name: hit[2], ratio: r, calm: get(lv <= 1 ? 'lv' + lv : 'lv' + lv + '_steady'), loud: get(lv <= 1 ? 'lv' + lv : 'lv' + lv + '_check') };
  }
  function dataUrlToBlob(url) {
    var bin = global.atob(url.split(',')[1]), bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return new global.Blob([bytes], { type: 'image/png' });
  }
  async function copyText(doc, nav, text, area, status, okMsg, hideOnOk) {
    var ok = false;
    if (nav.clipboard && nav.clipboard.writeText) {
      try { await nav.clipboard.writeText(text); ok = true; } catch (e) { /* rejected */ }
    }
    if (!area.isConnected || (!hideOnOk && area.value !== text && !okMsg)) return ok;
    if (!ok) {
      area.hidden = false; area.value = text; area.focus(); area.select();
      try { ok = doc.execCommand('copy') === true; } catch (e) { /* unavailable */ }
    }
    if (hideOnOk && ok) area.hidden = true;
    status.textContent = ok ? (okMsg || '已复制') : '复制受限，请长按/Ctrl+C 手动复制';
    return ok;
  }

  function beijingTime(ms) {
    var d = new Date((Number.isFinite(ms) ? ms : Date.now()) + 288e5);
    var p = function (n) { return String(n).padStart(2, '0'); };
    var ymd = d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate());
    var hm = p(d.getUTCHours()) + ':' + p(d.getUTCMinutes());
    return { label: ymd + ' ' + hm + ' 北京时间', fileStamp: ymd.replace(/-/g, '') + '-' + hm.replace(':', '') };
  }

  function drawQr(ctx, spec, x, y, size) {
    var n = spec.size, total = n + 8, m = Math.max(1, Math.floor(size / total));
    var span = total * m, ox = Math.floor(x + (size - span) / 2), oy = Math.floor(y + (size - span) / 2);
    ctx.fillStyle = '#fff'; ctx.fillRect(Math.floor(x), Math.floor(y), Math.ceil(size), Math.ceil(size));
    ctx.fillStyle = INK;
    for (var r = 0; r < n; r += 1) {
      for (var c = 0; c < n; c += 1) {
        if (spec.rows[r][c] === '1') ctx.fillRect(ox + (c + 4) * m, oy + (r + 4) * m, m, m);
      }
    }
  }

  var CLOSE_PUNCT = /[，。！？；：、」”’）》】,.!?;:]/;
  function wrapTokens(ctx, value, max) {
    var tokens = String(value).match(/\s|(?:\$[\d.,]+(?:\/月)?|[A-Za-z0-9._%+-]+|\S)[，。！？；：、」”’）》】,.!?;:]*/g) || [''];
    var lines = [], cur = '';
    for (var i = 0; i < tokens.length; i += 1) {
      var t = tokens[i];
      if (t === '\n') { lines.push(cur); cur = ''; continue; }
      if (!cur && t === ' ') continue;
      if (cur && ctx.measureText(cur + t).width > max) { lines.push(cur.trimEnd()); cur = t === ' ' ? '' : t; }
      else cur += t;
      if (ctx.measureText(cur).width > max) {
        var chunk = '';
        for (var j = 0; j < cur.length; j += 1) {
          var ch = cur[j];
          if (chunk && ctx.measureText(chunk + ch).width > max && !CLOSE_PUNCT.test(ch)) { lines.push(chunk); chunk = ch; }
          else chunk += ch;
        }
        cur = chunk;
      }
    }
    if (cur || !lines.length) lines.push(cur);
    return lines;
  }

  function drawReceipt(spec, meme) {
    var cv = global.document.createElement('canvas');
    cv.width = 1080; cv.height = 1440;
    var ctx = cv.getContext('2d');
    var chipText = String(spec.envChip || '');
    var isPending = /待确认|未知/.test(chipText);
    var isBanned = /封号/.test(chipText);
    var ac = isBanned ? RED : isPending ? NEU : spec.tone === 'check' ? RED : spec.tone === 'steady' ? GREEN : NEU;
    var setF = function (sz, w) { ctx.font = (w || 700) + ' ' + sz + 'px ' + FONT; };
    var fit = function (v, sz, max, w) {
      setF(sz, w);
      while (sz > 13 && ctx.measureText(v).width > max) setF(sz -= 1, w);
      return sz;
    };
    var put = function (v, sz, x, y, c, max, w) {
      var mw = max || 900;
      fit(v, sz, mw, w || 700);
      ctx.fillStyle = c || INK; ctx.textBaseline = 'alphabetic'; ctx.fillText(v, x, y, mw);
    };
    var box = function (x, y, w, h, f, st, lw) {
      if (f) { ctx.fillStyle = f; ctx.fillRect(x, y, w, h); }
      if (st) { ctx.strokeStyle = st; ctx.lineWidth = lw || 1.5; ctx.strokeRect(x, y, w, h); }
    };
    var pill = function (lbl, x, y, bg, bd, fg, sz, maxRight) {
      setF(sz || 20, 700);
      var rawW = Math.ceil(ctx.measureText(lbl).width) + 26;
      var w = maxRight ? Math.max(40, Math.min(rawW, maxRight - x)) : rawW;
      box(x, y, w, 40, bg, bd, 2);
      ctx.fillStyle = fg; ctx.textBaseline = 'middle'; ctx.fillText(lbl, x + 13, y + 21, Math.max(14, w - 26));
      ctx.textBaseline = 'alphabetic';
      return x + w + 10;
    };

    box(0, 0, 1080, 1440, PAPER);
    box(48, 48, 984, 1344, null, INK, 3);
    put('CLOUDMIRROR 云镜', 24, 90, 98, RED, 360, 800);
    ctx.textAlign = 'right';
    put(spec.timestampLabel || beijingTime(spec.generatedAtMs).label, 21, 990, 98, MUTED, 500, 700);
    ctx.textAlign = 'left';
    ctx.strokeStyle = '#d5c6ae'; ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.moveTo(90, 114); ctx.lineTo(990, 114); ctx.stroke();

    put(spec.title, 48, 90, 178, INK, 596, 800);
    if (spec.pillText) {
      pill(spec.pillText, 90, 204, spec.pillHot ? RED : 'rgba(165,46,28,.08)', RED, spec.pillHot ? CARD : RED, fit(spec.pillText, 21, 566, 700));
    }
    var sHot = !!spec.stampHot, sc = sHot ? RED : MUTED;
    box(712, 132, 278, 118, spec.stampBg || (sHot ? 'rgba(165,46,28,.08)' : 'rgba(92,82,68,.06)'), sHot ? RED : '#9b8d78', spec.stampDouble ? 3 : 2.5);
    if (spec.stampDouble) box(722, 142, 258, 98, null, sHot ? RED : '#9b8d78', 1.5);
    ctx.textAlign = 'center';
    put(spec.stampTop, 22, 851, 176, sc, 246, 800);
    put(spec.stampBottom, spec.stampBottomLarge ? 32 : 22, 851, 222, sc, 246, 700);
    ctx.textAlign = 'left';

    if (meme && meme.complete && meme.naturalWidth > 0) {
      ctx.drawImage(meme, 90, 276, 360, 360);
      if (spec.memeNote) {
        box(90, 592, 360, 44, 'rgba(37,34,28,.82)');
        ctx.textAlign = 'center'; put(spec.memeNote, 19, 270, 621, PAPER, 330, 700); ctx.textAlign = 'left';
      }
    } else put('配图未加载', 28, 196, 466, MUTED, 200, 500);
    box(90, 276, 360, 360, null, INK, 2.5);
    box(476, 276, 514, 360, CARD, '#b5a48b');
    box(476, 276, 10, 360, ac);
    var chipFg = isBanned ? RED : isPending ? NEU : ac;
    var cbg = chipFg === RED ? 'rgba(165,46,28,.10)' : chipFg === GREEN ? 'rgba(31,111,67,.10)' : 'rgba(123,111,94,.12)';
    var px = pill(chipText, 508, 298, cbg, chipFg, chipFg, fit(chipText, 20, 260, 700), 974);
    px = pill(spec.costChip, px, 298, PAPER, '#b5a48b', INK, fit(spec.costChip, 19, spec.extraChip ? 190 : 250, 700), 974);
    if (spec.extraChip && px < 860) pill(spec.extraChip, px, 298, PAPER, RED, RED, fit(spec.extraChip, 17, Math.max(60, 974 - px - 26), 700), 974);
    put(spec.heroEyebrow, 21, 508, 368, MUTED, 456, 700);
    put(spec.heroValue, 78, 508, 456, ac, 456, 900);
    put(spec.rankLabel, 36, 508, 516, isPending && !isBanned ? NEU : RED, 456, 800);
    put(spec.subLine, 24, 508, 568, INK, 456, 700);
    put(spec.cardFoot, 19, 508, 608, MUTED, 456, 500);

    var hasGrid = Array.isArray(spec.riskGrid) && spec.riskGrid.length === 6;
    var combo = hasGrid && (spec.showQuadrants === true || !!spec.stampedKey);
    var toneMap = {
      alert: ['rgba(165,46,28,.10)', RED, RED],
      ok: ['rgba(31,111,67,.09)', GREEN, GREEN],
      neutral: [CARD, '#b5a48b', '#9b8d78', MUTED],
    };

    var qTop = combo ? 654 : 660, qH = combo ? 150 : 232;
    box(90, qTop, 900, qH, CARD, '#d5c6ae');
    box(90, qTop, 10, qH, RED);
    var qt = '“' + spec.quote + '”', qs = combo ? 38 : 42, ql = [];
    var orphanTail = function (lines) {
      if (lines.length < 2) return false;
      var last = lines[lines.length - 1].trim();
      return last.length <= 2 || /^[」”’。！？，；：）》】]+$/.test(last);
    };
    var sizes = combo ? [38, 36, 34, 32] : [42, 40, 38, 36, 34, 32], best = null;
    for (var s = 0; s < sizes.length; s += 1) {
      setF(sizes[s], 800);
      var wrapped = wrapTokens(ctx, qt, 836);
      if (wrapped.length <= 2 && !orphanTail(wrapped)) { qs = sizes[s]; ql = wrapped; best = wrapped; break; }
      if (!best || (orphanTail(best) && !orphanTail(wrapped)) || wrapped.length < best.length) {
        qs = sizes[s]; ql = wrapped; best = wrapped;
      }
    }
    setF(qs, 800);
    ql = ql.slice(0, 3);
    var lh = qs * 1.38, qy = (qTop + qH / 2) - (ql.length - 1) * lh / 2 + qs * 0.32;
    ctx.fillStyle = RED;
    for (var i = 0; i < ql.length; i += 1) { ctx.fillText(ql[i], 126, qy); qy += lh; }

    var gridHead = spec.gridHeading || '本机 6 类风控因素红绿灯（0 隐私明细）';
    var candList = !spec.stampedKey && Array.isArray(spec.candidateKeys) ? spec.candidateKeys : null;
    var axisText = candList && candList.length === 2
      ? (spec.axisLine || (candList[0].endsWith('_over') ? '已定右列（回本） · 补全环境线索定上下' : '已定左列（未回本） · 补全环境线索定上下'))
      : AXIS_LINE;
    var drawQuadCell = function (k, x, y, h, sz, ty) {
      var hit = k === spec.stampedKey, cand = !hit && !!(candList && candList.indexOf(k) !== -1);
      if (cand) {
        box(x, y, 450, h, 'rgba(165,46,28,.12)');
        ctx.setLineDash([8, 5]); box(x, y, 450, h, null, RED, 2.5); ctx.setLineDash([]);
      } else box(x, y, 450, h, hit ? RED : CARD, '#9b8d78');
      put((hit ? '✓ ' : cand ? '？' : '') + spec.quadrants[k], sz, x + 22, ty, hit ? PAPER : cand ? RED : INK, 406, 700);
    };
    if (combo) {
      put(gridHead, 18, 90, 830, MUTED, 900, 600);
      spec.riskGrid.forEach(function (item, i) {
        var x = 90 + (i % 3) * 304, y = 842 + Math.floor(i / 3) * 58;
        var t = toneMap[item && item.state] || toneMap.neutral;
        var lbl = String(item && item.label || ''), st = String(item && item.status || '');
        box(x, y, 292, 50, t[0], t[1], 1.5);
        box(x, y, 6, 50, t[2]);
        ctx.textBaseline = 'middle';
        put(lbl, 17, x + 16, y + 26, MUTED, 140, 600);
        var lw = ctx.measureText(lbl).width;
        ctx.textAlign = 'right';
        var stSz = 19, stMax = Math.max(80, 256 - lw);
        setF(stSz, 800);
        while (stSz > 13 && ctx.measureText(st).width > stMax) setF(stSz -= 1, 800);
        ctx.fillStyle = t[3] || t[1]; ctx.fillText(st, x + 280, y + 26);
        ctx.textAlign = 'left'; ctx.textBaseline = 'alphabetic';
      });
      put(axisText, 19, 90, 980, MUTED, 900, 600);
      QUADRANT_ORDER.forEach(function (k, i) {
        var x = 90 + (i % 2) * 450, y = 994 + Math.floor(i / 2) * 76;
        drawQuadCell(k, x, y, 76, 26, y + 47);
      });
    } else if (hasGrid) {
      put(gridHead, 20, 90, 942, MUTED, 900, 600);
      spec.riskGrid.forEach(function (item, i) {
        var x = 90 + (i % 3) * 304, y = 960 + Math.floor(i / 3) * 100;
        var t = toneMap[item && item.state] || toneMap.neutral;
        box(x, y, 292, 90, t[0], t[1], 1.5);
        box(x, y, 8, 90, t[2]);
        put(String(item && item.label || ''), 19, x + 22, y + 34, MUTED, 252, 600);
        put(String(item && item.status || ''), 24, x + 22, y + 72, t[3] || t[1], 252, 800);
      });
    } else {
      put(axisText, 20, 90, 942, MUTED, 900, 600);
      QUADRANT_ORDER.forEach(function (k, i) {
        var x = 90 + (i % 2) * 450, y = 960 + Math.floor(i / 2) * 92;
        drawQuadCell(k, x, y, 92, 27, y + 56);
      });
    }
    ctx.strokeStyle = '#9b8d78'; ctx.lineWidth = 2; ctx.setLineDash([10, 7]);
    ctx.beginPath(); ctx.moveTo(90, 1174); ctx.lineTo(990, 1174); ctx.stroke(); ctx.setLineDash([]);
    put(spec.ctaLabel || '长按或扫码测测你在哪一格', 25, 90, 1230, INK, 700, 800);
    put(spec.siteLabel || '', 38, 90, 1284, RED, 700, 900);
    put('Dario = Claude 母公司 Anthropic CEO', 20, 90, 1326, MUTED, 700, 600);
    put(spec.disclaimer || '', 18, 90, 1362, MUTED, 700, 500);
    if (spec.qr) drawQr(ctx, spec.qr, 822, 1200, 168);
    return cv.toDataURL('image/png');
  }

  function moneyCommas(n) {
    return formatMoney(n).replace(/\d+/, function (d) { return d.replace(/\B(?=(\d{3})+(?!\d))/g, ','); });
  }
  function buildCaption(spec) {
    var s = spec || {}, host = s.host || '', isPub = s.source === 'public';
    var holder = sanitizeHolder(s.holder);
    var attach = function (t) { return holder ? (t ? t + ' · 持票人：' + holder : '持票人：' + holder) : t; };
    var hasOh = Number(s.overheadUsd) > 0;
    var ohParts = function (sep) { return '官价 $' + moneyCommas(s.baseUsd || 0) + ' + ' + sep + ' $' + moneyCommas(s.overheadUsd); };
    var line2, line3, line4;
    if (s.kind === 'prospect') {
      line2 = '当前状态：观望中 · 先看付款前避坑清单';
      line3 = attach('你买了以后真觉得值吗？');
      line4 = '10 秒风控快测：' + host;
    } else if (s.kind === 'banned') {
      var rank = s.rank || 'Dario 天使投资人';
      line2 = s.free ? '封号记录：免费号 $0 秒封（' + rank + '）'
        : hasOh && Number(s.plan) > 0
          ? '封号总战损：血亏 $' + moneyCommas(s.plan) + '（' + ohParts('苹果税/配套损耗') + '，' + rank + '）'
          : '封号战损：' + (Number(s.plan) > 0 ? '血亏 $' + moneyCommas(s.plan) : '血本无归') + '（' + rank + '）';
      line3 = attach(s.region || (isPub ? '刚跑完 10 秒风控快测' : '已跑完本机环境排雷'));
      line4 = '刚被封或准备买？10 秒查雷点：' + host;
    } else if (s.kind === 'bill') {
      var noUse = s.hasUsage === false;
      var meta = [s.tierName, !noUse && s.ratio ? (isPub ? '自估 ' : '') + s.ratio : ''].filter(Boolean).join(' · ');
      line2 = (isPub ? '自测结果：' : '实测战绩：') + (s.title || s.envStatus || '') + (meta ? '（' + meta + '）' : '');
      var costHead = hasOh ? '总投入 $' + moneyCommas(s.plan) + '（' + ohParts('损耗') + '）' : '月付 $' + moneyCommas(s.plan);
      var cost = costHead + (isPub ? '' : noUse ? ' · 尚无可计价样本'
        : (s.partial && Number(s.usd) >= Number(s.plan) ? ' 至少已吃回 $' : ' 吃回 $') + moneyCommas(s.usd) + (s.partial ? '（仅已计价部分）' : ''));
      var tail = attach(s.region || s.envStatus || '');
      line3 = tail ? cost + '｜' + tail : cost;
      line4 = '你在哪一格？10 秒自测：' + host;
    } else {
      var scanMeta = [s.riskSummary, s.profile].filter(Boolean).join(' · ');
      line2 = '本机风控体检：' + (s.envStatus || '资料不足') + (scanMeta ? '（' + scanMeta + '）' : '');
      var extra = attach(s.region || '');
      line3 = '本机只读自查，0 上传' + (extra ? '｜' + extra : '');
      line4 = '刚被封或准备买？10 秒查雷点：' + host;
    }
    return ['「' + String(s.quote || FALLBACK_QUOTE) + '」', '', line2, line3, line4].join('\n');
  }

  var api = {
    QUADRANT_ORDER, AXIS_LINE, TIER_THRESHOLDS, MINIMAL_FALLBACK_QUOTE: FALLBACK_QUOTE, ENV_CLEAN_CLAIM,
    beijingTime, drawQr, wrapTokens, drawReceipt, sanitizeHolder, formatMoney, cleanExtraUsd,
    computeMonthlyCost, overheadNote, getReceiptQuotes, filterNeutralQuotes, formatQuote, pickQuote, computePowerTier,
    dataUrlToBlob, copyText, buildCaption,
  };
  global.CLOUDMIRROR_RECEIPT = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
