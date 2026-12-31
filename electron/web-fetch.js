'use strict';
// 内置联网检索 / 网页抓取（纯模块，主进程 require；不依赖任何外部 MCP 端点）。
//
// 背景：browser_search / browser_open 原来只认 config.mcp.browser 指向的 SSE 端点，
// 而这个端点从来没配过（默认 ""）→ `new URL('')` 抛异常，两个工具对模型等于不存在：
// 实测模型连撞 7 次「需在设置中配置可用的 mcp.browser 端点」后放弃联网。
// DeepSeek Harness 这类客户端能自己上网，是因为它内置了搜索/抓取后端；这里补上同等的
// 本机实现，只要本机能出网就能用，不需要任何 API Key / 外部服务：
//   · 搜索：百度 HTML（主引擎，国内网络实测唯一稳定对题的一档）→ 必应 HTML → 必应 RSS →
//     cn.bing RSS → DuckDuckGo HTML。每个引擎的结果都要过相关性校验：有结果 ≠ 检索成功。
//   · 抓页：Node 原生 fetch 取 HTML → 去 script/style → 转纯文本（含 GBK 等编码识别）。
//
// 只做主进程侧的纯逻辑（出网/解析），提示词文案与格式化留在 main.js。

const DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

// 常见 XML/HTML 实体解码（顺序要紧：&amp; 必须最后，否则 &amp;lt; 会被还原成 <）
const NAMED_ENTITIES = {
  nbsp: ' ', ensp: ' ', emsp: ' ', thinsp: ' ', shy: '',
  quot: '"', apos: "'", lt: '<', gt: '>', amp: '&',
  mdash: '—', ndash: '–', hellip: '…', middot: '·', bull: '•',
  lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»',
  copy: '©', reg: '®', trade: '™', times: '×', divide: '÷', deg: '°', plusmn: '±'
};
function decodeEntities(s) {
  return String(s == null ? '' : s)
    .replace(/&#x([0-9a-fA-F]+);/g, (m, h) => { try { return String.fromCodePoint(parseInt(h, 16)); } catch (e) { return m; } })
    .replace(/&#(\d+);/g, (m, d) => { try { return String.fromCodePoint(parseInt(d, 10)); } catch (e) { return m; } })
    .replace(/&([a-z]+);/gi, (m, name) => {
      const v = NAMED_ENTITIES[String(name).toLowerCase()];
      return v === undefined ? m : v;
    });
}

// 去标签 + 压空白（用于 RSS 的 title/description 这类短文本）
function stripTags(html) {
  return decodeEntities(String(html || '').replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
}

// 从响应头或 <meta charset> 猜编码（国内站点 GBK/GB2312 很常见，按 utf-8 硬解会乱码）
function detectCharset(buf, contentType) {
  const ct = String(contentType || '');
  let m = /charset=["']?([\w-]+)/i.exec(ct);
  if (m) return m[1].toLowerCase();
  const head = Buffer.from(buf.slice(0, 2048)).toString('latin1');
  m = /<meta[^>]+charset=["']?([\w-]+)/i.exec(head);
  if (m) return m[1].toLowerCase();
  return 'utf-8';
}

function decodeBody(buf, contentType) {
  const cs = detectCharset(buf, contentType);
  try { return new TextDecoder(cs).decode(buf); } catch (e) { return new TextDecoder('utf-8').decode(buf); }
}

function abortMessage(err, timeoutMs) {
  const name = err && err.name;
  if (name === 'AbortError' || name === 'TimeoutError') return `请求超时（${timeoutMs}ms）`;
  return (err && err.message) || String(err);
}

// 出网一次（自带超时与体积上限）；返回 { status, url, contentType, text }
async function fetchRaw(url, opts = {}) {
  const timeoutMs = opts.timeoutMs || 15000;
  const maxBytes = opts.maxBytes || 3 * 1024 * 1024;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: ctl.signal,
      redirect: 'follow',
      headers: {
        'user-agent': opts.userAgent || DEFAULT_UA,
        'accept': opts.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8'
      }
    });
    const ab = await res.arrayBuffer();
    const buf = Buffer.from(ab.slice(0, maxBytes));
    const contentType = res.headers.get('content-type') || '';
    return { status: res.status, url: res.url || url, contentType, text: decodeBody(buf, contentType) };
  } catch (err) {
    const e = new Error(abortMessage(err, timeoutMs));
    e.code = err && err.code;
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

// ---------- 搜索：必应 RSS ----------
function parseBingRss(xml, limit) {
  const out = [];
  const blocks = String(xml || '').split(/<item>/i).slice(1);
  for (const raw of blocks) {
    const block = raw.split(/<\/item>/i)[0];
    const grab = (tag) => {
      const m = new RegExp('<' + tag + '>([\\s\\S]*?)<\\/' + tag + '>', 'i').exec(block);
      return m ? m[1].replace(/^\s*<!\[CDATA\[/, '').replace(/\]\]>\s*$/, '') : '';
    };
    const title = stripTags(grab('title'));
    const url = decodeEntities(grab('link')).trim();
    const snippet = stripTags(grab('description'));
    if (!url) continue;
    out.push({ title, url, snippet });
    if (out.length >= limit) break;
  }
  return out;
}

// 必应有时把结果链接包成 https://www.bing.com/ck/a?...&u=a1<base64url>：直接交出去的话
// browser_open 只能抓到必应的跳转壳，而且 URL 对模型毫无信息量。这里把 u=a1 的 base64 解回真实地址。
// 解出来不是 http(s)（或是站内 /images/search 之类的链接）就原样返回，不做猜测。
function unwrapBingUrl(href) {
  let h = String(href == null ? '' : href).trim();
  if (!/bing\.com\/ck\/a/i.test(h)) return h;
  const m = /[?&]u=a1([^&]+)/i.exec(h);
  if (!m) return h;
  try {
    let b64 = decodeURIComponent(m[1]).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const dec = Buffer.from(b64, 'base64').toString('utf8');
    if (/^https?:\/\//i.test(dec)) return dec;
  } catch (e) { /* 解码失败就用原链接 */ }
  return h;
}

// ---------- 搜索：必应 HTML（结果比 RSS 更贴合查询词，排在最前） ----------
// 现在的版式：<li class="b_algo..."> 里 <h2><a href="URL">标题</a></h2> + <p class="b_lineclamp*">摘要</p>。
// 版式一改就会解析出 0 条 —— 那就自动落到 RSS 引擎，不会把"解析失效"变成"搜索不可用"。
function parseBingHtml(html, limit) {
  const out = [];
  const blocks = String(html || '').split(/<li class="b_algo/).slice(1);
  for (const b of blocks) {
    if (out.length >= limit) break;
    const m = /<h2[^>]*>[\s\S]*?<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i.exec(b);
    if (!m) continue;
    const url = unwrapBingUrl(decodeEntities(m[1]).trim());
    if (!/^https?:\/\//i.test(url)) continue;
    const title = stripTags(m[2]);
    if (out.some((x) => x.url === url)) continue;
    let sm = /<p[^>]*class="[^"]*b_lineclamp[^"]*"[^>]*>([\s\S]*?)<\/p>/i.exec(b);
    if (!sm) {
      const tail = b.slice(b.indexOf('</h2>') + 5);
      sm = /<p[^>]*>([\s\S]*?)<\/p>/i.exec(tail);
    }
    out.push({ title, url, snippet: sm ? stripTags(sm[1]) : '' });
  }
  return out;
}

// ---------- 搜索：DuckDuckGo HTML（备用） ----------
function parseDdgHtml(html, limit) {
  const out = [];
  const s = String(html || '');
  const re = /<a[^>]+class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(s)) && out.length < limit) {
    let url = decodeEntities(m[1]);
    // DDG 的结果链接是跳转：//duckduckgo.com/l/?uddg=<encoded>
    const um = /[?&]uddg=([^&]+)/.exec(url);
    if (um) { try { url = decodeURIComponent(um[1]); } catch (e) { /* 保留原串 */ } }
    if (url.startsWith('//')) url = 'https:' + url;
    const title = stripTags(m[2]);
    const tail = s.slice(m.index, m.index + 2500);
    const sm = /class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/(?:a|div)>/i.exec(tail);
    const snippet = sm ? stripTags(sm[1]) : '';
    if (url) out.push({ title, url, snippet });
  }
  return out;
}

// ---------- 搜索：百度 HTML（主引擎） ----------
// 为什么换成百度：本机网络实测（5 条 CTF/逆向查询）——百度/头条/夸克/360 都给出对题结果，
// 必应对中文长尾查询会整体跑题（"obfus.h 控制流混淆" 首条是 zlibrary 广告），所以主引擎用百度。
// 版式：结果块 `<div ... class="result ... c-container">`；真实地址在块的 mu="..." 属性上
// （块内 <a href> 是 www.baidu.com/link?url=... 跳转壳，直接交出去 browser_open 只能抓到壳）；
// 标题在 <h3> 里（带 <em> 高亮）；摘要紧跟 </h3>，尾部还拖一段渲染用 JSON（"...}],"clamp":3..."）要切掉。
// 和必应一样：改版导致解析失效 → 返回 0 条 → 自动落到下一个引擎，不会把"改版"变成"搜索不可用"。
function parseBaiduHtml(html, limit) {
  const out = [];
  const blocks = String(html || '').split(/<div[^>]+class="[^"]*\bresult\b[^"]*c-container/).slice(1);
  for (const b of blocks) {
    if (out.length >= limit) break;
    const tm = /<h3[^>]*>([\s\S]*?)<\/h3>/i.exec(b);
    if (!tm) continue;                       // 没有 <h3> 的多是推荐位 / 百科卡片，跳过
    const title = stripTags(tm[1]);
    if (!title) continue;
    const mu = /\smu="([^"]+)"/i.exec(b);
    let url = mu ? decodeEntities(mu[1]).trim() : '';
    if (!/^https?:\/\//i.test(url)) {
      const am = /<a[^>]+href="([^"]+)"/i.exec(tm[0]);
      url = am ? decodeEntities(am[1]).trim() : '';
    }
    if (!/^https?:\/\//i.test(url)) continue;
    // 站内卡片（百度翻译框 nourl.ubs.baidu.com、搜索结果页跳转壳）对解题没有价值，过滤掉，别白占编号
    if (/^https?:\/\/nourl\./i.test(url) || /^https?:\/\/(www\.)?baidu\.com\/(s\?|link\?)/i.test(url)) continue;
    if (out.some((x) => x.url === url)) continue;
    const close = /<\/h3\s*>/i.exec(b);
    let snippet = close ? stripTags(b.slice(close.index + close[0].length)) : '';
    const jm = /"\}\]|\}\],/.exec(snippet);  // 渲染 JSON 的起点，切掉
    if (jm && jm.index > 20) snippet = snippet.slice(0, jm.index);
    out.push({ title, url, snippet: snippet.slice(0, 400) });
  }
  return out;
}

// ---------- 相关性校验 ----------
// "有结果" ≠ "检索成功"：旧逻辑 `if (results.length) return`，于是一个整体跑题的引擎（必应首条 zlibrary 广告）
// 也能"成功"结束回退链 —— 模型拿到的全是垃圾，最后得出的结论是"联网没用"。
// 做法：查询拆成关键词（英文/数字 token ≥3 字符 + 中文二元组），结果里命中率低于阈值就当作这个引擎没有结果。
function queryTerms(query) {
  const s = String(query || '').toLowerCase();
  const set = new Set();
  for (const raw of s.split(/[^0-9a-z_.]+/)) {
    const w = raw.replace(/^[._]+|[._]+$/g, '');
    if (w.length >= 3) set.add(w);
  }
  for (const run of s.match(/[\u4e00-\u9fff]{2,}/g) || []) {
    for (let i = 0; i + 1 < run.length; i++) set.add(run.slice(i, i + 2));
  }
  return Array.from(set);
}

// 命中率 = 命中关键词数 / 关键词总数；查询里没有可比对的词（纯符号等）时不判负（返回 1）
function relevanceRatio(query, results) {
  const terms = queryTerms(query);
  if (!terms.length) return 1;
  if (!results || !results.length) return 0;
  const hay = results.map((r) => [r.title, r.snippet, r.url].join(' ')).join(' ').toLowerCase();
  let hit = 0;
  for (const t of terms) if (hay.indexOf(t) >= 0) hit++;
  return hit / terms.length;
}
const MIN_RELEVANCE = 0.2;

// 多个引擎按顺序试：任一给出结果（且过相关性校验）即返回；全失败则带回每个引擎的失败原因
async function webSearch(query, opts = {}) {
  const q = String(query == null ? '' : query).trim();
  if (!q) return { ok: false, query: q, results: [], error: 'query 为空' };
  const limit = Math.max(1, Math.min(20, Number(opts.limit) || 8));
  const timeoutMs = opts.timeoutMs || 12000;
  const rssAccept = 'application/rss+xml,application/xml,text/xml;q=0.9,*/*;q=0.8';
  const engines = [
    {
      // 主引擎：百度。解析 0 条时区分"改版"与"被安全验证拦截"（错误信息要能指向真因）
      name: 'baidu',
      run: async () => {
        const url = 'https://www.baidu.com/s?wd=' + encodeURIComponent(q) + '&rn=' + Math.min(30, Math.max(10, limit));
        const r = await fetchRaw(url, { timeoutMs, maxBytes: 2 * 1024 * 1024 });
        if (r.status !== 200) throw new Error('HTTP ' + r.status);
        const items = parseBaiduHtml(r.text, limit);
        if (!items.length && /wappass|安全验证|antispider/i.test(r.text)) throw new Error('被百度安全验证拦截');
        return items;
      }
    },
    {
      name: 'bing-html',
      run: async () => {
        const url = 'https://www.bing.com/search?q=' + encodeURIComponent(q) + '&setlang=zh-CN&count=' + Math.min(30, Math.max(10, limit));
        const r = await fetchRaw(url, { timeoutMs, maxBytes: 2 * 1024 * 1024 });
        if (r.status !== 200) throw new Error('HTTP ' + r.status);
        return parseBingHtml(r.text, limit);
      }
    },
    {
      name: 'bing',
      run: async () => {
        const url = 'https://www.bing.com/search?format=rss&count=' + Math.min(20, Math.max(10, limit)) + '&q=' + encodeURIComponent(q);
        const r = await fetchRaw(url, { timeoutMs, accept: rssAccept });
        if (r.status !== 200) throw new Error('HTTP ' + r.status);
        return parseBingRss(r.text, limit);
      }
    },
    {
      name: 'cn.bing',
      run: async () => {
        const url = 'https://cn.bing.com/search?format=rss&count=' + Math.min(20, Math.max(10, limit)) + '&q=' + encodeURIComponent(q);
        const r = await fetchRaw(url, { timeoutMs, accept: rssAccept });
        if (r.status !== 200) throw new Error('HTTP ' + r.status);
        return parseBingRss(r.text, limit);
      }
    },
    {
      name: 'duckduckgo',
      run: async () => {
        const url = 'https://html.duckduckgo.com/html/?q=' + encodeURIComponent(q);
        const r = await fetchRaw(url, { timeoutMs: Math.min(timeoutMs, 8000) });
        if (r.status !== 200) throw new Error('HTTP ' + r.status);
        return parseDdgHtml(r.text, limit);
      }
    }
  ];
  const errors = [];
  for (const e of engines) {
    try {
      const results = await e.run();
      if (!results.length) { errors.push(e.name + ': 无结果'); continue; }
      const ratio = relevanceRatio(q, results);
      if (ratio < MIN_RELEVANCE) {
        // 跑题：当作这个引擎没给出结果，继续走下一个引擎（旧逻辑在这里就 return 了，于是回退链形同虚设）
        errors.push(`${e.name}: ${results.length} 条但与查询无关（相关性 ${Math.round(ratio * 100)}%）`);
        continue;
      }
      return { ok: true, engine: e.name, query: q, results, relevance: ratio };
    } catch (err) {
      errors.push(e.name + ': ' + ((err && err.message) || String(err)));
    }
  }
  return { ok: false, query: q, results: [], error: errors.join('；') };
}

// ---------- 抓页：HTML → 文本 ----------
function extractTitle(html) {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(String(html || ''));
  return m ? stripTags(m[1]) : '';
}

function htmlToText(html) {
  let s = String(html || '');
  s = s.replace(/<!--[\s\S]*?-->/g, ' ');
  s = s.replace(/<(script|style|noscript|template|svg|canvas)\b[\s\S]*?<\/\1>/gi, ' ');
  s = s.replace(/<br\s*\/?>/gi, '\n');
  s = s.replace(/<\/(p|div|section|article|header|footer|li|tr|h[1-6]|pre|blockquote|table|ul|ol|dl|dt|dd|form|main|aside|nav)>/gi, '\n');
  s = s.replace(/<\/(td|th)>/gi, '\t');
  s = s.replace(/<[^>]*>/g, ' ');
  s = decodeEntities(s);
  s = s.replace(/[ \t\f\v\u00a0]+/g, ' ');
  s = s.replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n');
  return s.trim();
}

function normalizeUrl(url) {
  let u = String(url == null ? '' : url).trim();
  if (!u) throw new Error('url 为空');
  if (u.startsWith('//')) u = 'https:' + u;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(u)) u = 'https://' + u;
  const scheme = (/^([a-z][a-z0-9+.-]*):/i.exec(u) || [])[1];
  if (!scheme || !/^https?$/i.test(scheme)) throw new Error('只支持 http/https 链接：' + scheme);
  return u;
}

// 打开网页并取正文。网络层失败才抛异常；HTTP 4xx/5xx 照样把状态与正文带回去（模型要能看到"404"这类事实）
async function webFetchPage(url, opts = {}) {
  const target = normalizeUrl(url);
  const maxChars = Math.max(500, Number(opts.maxChars) || 6000);
  const r = await fetchRaw(target, { timeoutMs: opts.timeoutMs || 20000, maxBytes: opts.maxBytes || 2 * 1024 * 1024 });
  const ct = String(r.contentType).toLowerCase();
  const plain = /^(text\/plain|text\/markdown|application\/(json|xml|xhtml\+xml)|text\/(xml|csv))/.test(ct)
    || /\.(txt|md|json|xml|csv)(\?|#|$)/i.test(r.url);
  const title = (/html/.test(ct) || /<title/i.test(r.text)) ? extractTitle(r.text) : '';
  const body = plain ? r.text : htmlToText(r.text);
  return {
    ok: true,
    status: r.status,
    url: r.url,
    contentType: ct,
    title,
    text: body.slice(0, maxChars),
    totalChars: body.length,
    truncated: body.length > maxChars
  };
}

// 轻量探活：只为了点亮状态点 / 让系统提示词里的连接状态说真话（不做完整搜索）
async function probe(opts = {}) {
  const timeoutMs = opts.timeoutMs || 6000;
  const rssAccept = 'application/rss+xml,application/xml,text/xml;q=0.9,*/*;q=0.8';
  const errors = [];
  // 主引擎是百度：先探百度（要能解析出条目才算通），再探必应 RSS（备用引擎）
  try {
    const r = await fetchRaw('https://www.baidu.com/s?wd=ctf&rn=10', { timeoutMs });
    if (r.status === 200 && parseBaiduHtml(r.text, 1).length) return { ok: true, engine: 'baidu', status: r.status };
    errors.push('baidu: HTTP ' + r.status);
  } catch (err) {
    errors.push('baidu: ' + ((err && err.message) || String(err)));
  }
  for (const base of ['https://www.bing.com', 'https://cn.bing.com']) {
    try {
      const r = await fetchRaw(base + '/search?format=rss&q=ctf', { timeoutMs, accept: rssAccept });
      if (r.status === 200 && /<item>/i.test(r.text)) return { ok: true, engine: base, status: r.status };
      errors.push(base + ': HTTP ' + r.status);
    } catch (err) {
      errors.push(base + ': ' + ((err && err.message) || String(err)));
    }
  }
  return { ok: false, error: errors.join('；') };
}

module.exports = {
  webSearch, webFetchPage, probe,
  parseBaiduHtml, parseBingHtml, parseBingRss, parseDdgHtml,
  queryTerms, relevanceRatio, MIN_RELEVANCE,
  htmlToText, stripTags, decodeEntities, normalizeUrl,
  unwrapBingUrl
};
