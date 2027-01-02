/* Shared 1080x1440 receipt poster renderer (public + offline, file:// safe).
 * Zero external URLs, zero hardcoded domains, pure canvas rendering.
 */
(function (global) {
  'use strict';

  var QUADRANT_ORDER = ['steady_under', 'steady_over', 'check_under', 'check_over'];
  var AXIS_LINE = '上：环境清爽  下：环境显眼  ｜  ← 纯纯送钱   机房干冒烟 →';
  var FONT = '"Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif';
  var INK = '#25221c', RED = '#a52e1c', GREEN = '#1f6f43', MUTED = '#5c5244', PAPER = '#f9f0dc', CARD = '#fff9ed';

  function beijingTime(ms) {
    var d = new Date((Number.isFinite(ms) ? ms : Date.now()) + 288e5);
    var p = function (n) { return String(n).padStart(2, '0'); };
    var ymd = d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate());
    var hm = p(d.getUTCHours()) + ':' + p(d.getUTCMinutes());
    return { label: ymd + ' ' + hm + ' 北京时间', fileStamp: ymd.replace(/-/g, '') + '-' + hm.replace(':', '') };
  }

  function drawQr(ctx, spec, x, y, size) {
    var n = spec.size, m = size / (n + 4);
    ctx.fillStyle = '#fff'; ctx.fillRect(x, y, size, size);
    ctx.fillStyle = INK;
    for (var r = 0; r < n; r += 1) {
      for (var c = 0; c < n; c += 1) {
        if (spec.rows[r][c] === '1') ctx.fillRect(x + (c + 2) * m, y + (r + 2) * m, Math.ceil(m), Math.ceil(m));
      }
    }
  }

  function wrapTokens(ctx, value, max) {
    var tokens = String(value).match(/\$[\d.,]+(?:\/月)?|[A-Za-z0-9._%+-]+|\s|\S/g) || [''];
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
          if (chunk && ctx.measureText(chunk + ch).width > max) { lines.push(chunk); chunk = ch; }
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
    var ac = spec.tone === 'check' ? RED : spec.tone === 'steady' ? GREEN : '#7b6f5e';
    var setF = function (sz, w) { ctx.font = (w || 700) + ' ' + sz + 'px ' + FONT; };
    var fit = function (v, sz, max, w) {
      setF(sz, w);
      while (sz > 16 && ctx.measureText(v).width > max) setF(sz -= 2, w);
      return sz;
    };
    var put = function (v, sz, x, y, c, max, w) {
      fit(v, sz, max || 900, w || 700);
      ctx.fillStyle = c || INK; ctx.textBaseline = 'alphabetic'; ctx.fillText(v, x, y);
    };
    var box = function (x, y, w, h, f, st, lw) {
      if (f) { ctx.fillStyle = f; ctx.fillRect(x, y, w, h); }
      if (st) { ctx.strokeStyle = st; ctx.lineWidth = lw || 1.5; ctx.strokeRect(x, y, w, h); }
    };
    var pill = function (lbl, x, y, bg, bd, fg, sz) {
      setF(sz || 20, 700);
      var w = Math.ceil(ctx.measureText(lbl).width) + 26;
      box(x, y, w, 40, bg, bd, 2);
      ctx.fillStyle = fg; ctx.textBaseline = 'middle'; ctx.fillText(lbl, x + 13, y + 21);
      ctx.textBaseline = 'alphabetic';
      return x + w + 10;
    };

    box(0, 0, 1080, 1440, PAPER);
    box(48, 48, 984, 1344, null, INK, 3);
    // 0. Independent eyebrow bar (zero collision with stamp)
    put('CLOUDMIRROR 云镜', 24, 90, 98, RED, 360, 800);
    ctx.textAlign = 'right';
    put(spec.timestampLabel || beijingTime(spec.generatedAtMs).label, 21, 990, 98, MUTED, 500, 700);
    ctx.textAlign = 'left';
    ctx.strokeStyle = '#d5c6ae'; ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.moveTo(90, 114); ctx.lineTo(990, 114); ctx.stroke();

    // 1. Header: title + pill left, stamp right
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

    // 2. Upper: meme + main metric card
    if (meme && meme.complete && meme.naturalWidth > 0) {
      ctx.drawImage(meme, 90, 276, 360, 360);
      if (spec.memeNote) {
        box(90, 592, 360, 44, 'rgba(37,34,28,.82)');
        ctx.textAlign = 'center'; put(spec.memeNote, 19, 270, 621, PAPER, 330, 700); ctx.textAlign = 'left';
      }
    } else put('梗图加载中', 28, 196, 466, MUTED, 200, 500);
    box(90, 276, 360, 360, null, INK, 2.5);
    box(476, 276, 514, 360, CARD, '#b5a48b');
    box(476, 276, 10, 360, ac);
    var cbg = ac === RED ? 'rgba(165,46,28,.10)' : ac === GREEN ? 'rgba(31,111,67,.10)' : 'rgba(123,111,94,.12)';
    var px = pill(spec.envChip, 508, 298, cbg, ac, ac, 20);
    px = pill(spec.costChip, px, 298, PAPER, '#b5a48b', INK, fit(spec.costChip, 19, 250, 700));
    if (spec.extraChip && px < 870) pill(spec.extraChip, px, 298, PAPER, RED, RED, 17);
    put(spec.heroEyebrow, 21, 508, 368, MUTED, 456, 700);
    put(spec.heroValue, 78, 508, 456, ac, 456, 900);
    put(spec.rankLabel, 36, 508, 516, RED, 456, 800);
    put(spec.subLine, 24, 508, 568, INK, 456, 700);
    put(spec.cardFoot, 19, 508, 608, MUTED, 456, 500);

    // 3. Center bold quote (zero refund clutter)
    box(90, 660, 900, 232, CARD, '#d5c6ae');
    box(90, 660, 10, 232, RED);
    var qt = '“' + spec.quote + '”', qs = 42, ql = [];
    [42, 40, 38, 36, 34].some(function (t) { qs = t; setF(t, 800); ql = wrapTokens(ctx, qt, 836); return ql.length <= 2; });
    ql = ql.slice(0, 3);
    var lh = qs * 1.38, qy = 776 - (ql.length - 1) * lh / 2 + qs * 0.32;
    ctx.fillStyle = RED;
    for (var i = 0; i < ql.length; i += 1) { ctx.fillText(ql[i], 126, qy); qy += lh; }

    // 4. Bottom 2x2 grid + QR
    put(AXIS_LINE, 20, 90, 942, MUTED, 900, 600);
    QUADRANT_ORDER.forEach(function (k, i) {
      var x = 90 + (i % 2) * 450, y = 960 + Math.floor(i / 2) * 92, hit = k === spec.stampedKey;
      box(x, y, 450, 92, hit ? RED : CARD, '#9b8d78');
      put((hit ? '✓ ' : '') + spec.quadrants[k], 27, x + 22, y + 56, hit ? PAPER : INK, 406, 700);
    });
    ctx.strokeStyle = '#9b8d78'; ctx.lineWidth = 2; ctx.setLineDash([10, 7]);
    ctx.beginPath(); ctx.moveTo(90, 1174); ctx.lineTo(990, 1174); ctx.stroke(); ctx.setLineDash([]);
    put(spec.ctaLabel || '扫码测测你在哪一格 →', 25, 90, 1230, INK, 700, 800);
    put(spec.siteLabel || '', 38, 90, 1284, RED, 700, 900);
    put('Dario = Claude 母公司 Anthropic CEO', 20, 90, 1326, MUTED, 700, 600);
    put(spec.disclaimer || '', 18, 90, 1362, MUTED, 700, 500);
    if (spec.qr) drawQr(ctx, spec.qr, 822, 1200, 168);
    return cv.toDataURL('image/png');
  }

  var api = { QUADRANT_ORDER: QUADRANT_ORDER, AXIS_LINE: AXIS_LINE, beijingTime: beijingTime, drawQr: drawQr, wrapTokens: wrapTokens, drawReceipt: drawReceipt };
  global.CLOUDMIRROR_RECEIPT = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
