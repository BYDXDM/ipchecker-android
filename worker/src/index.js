/**
 * ipdetector-purity — IP 信誉聚合 Worker
 *
 * GET /lookup?ip=8.8.8.8  → 归一化的信誉数据（托管/VPN/代理/TOR/滥用/风控分）
 * GET /health             → 当前启用了哪些数据源
 *
 * 数据源（按可用性自动降级，key 全部走 Worker 环境变量，不进 APK）：
 *   1. ipapi.is        —— 需 IPAPIIS_KEY 才返回 is_datacenter/is_vpn/... 全字段；匿名只有归属地
 *   2. ip-api.com      —— 匿名可用，给 hosting / proxy / mobile，无需注册
 *   3. tor-exit-list   —— Tor 官方批量出口列表，匿名可用，精确判定 TOR
 *   4. proxycheck.io   —— 从数据中心 IP 匿名请求会被 denied，只在配了 PROXYCHECK_KEY 时才调用
 *
 * 环境变量：IPAPIIS_KEY、PROXYCHECK_KEY、CACHE_TTL（秒，默认 3600）
 */

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};

const FETCH_TIMEOUT_MS = 6000;
const UA = 'ipdetector-purity/1.0 (+https://github.com/BYDXDM/ipchecker-android)';
// 归一化逻辑变更时加一：缓存键跟着变，旧条目自然失效
const CACHE_VERSION = 'v3';

export default {
  async fetch(request, env, ctx) {
    env = env || {};
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }
    if (request.method !== 'GET') {
      return json({ success: false, error: 'method_not_allowed' }, 405);
    }
    if (url.pathname === '/health') {
      return json({ ok: true, sources: enabledSources(env), cacheTtl: ttl(env) });
    }
    if (url.pathname !== '/lookup') {
      return json({ success: false, error: 'not_found' }, 404);
    }

    const ip = (url.searchParams.get('ip') || '').trim();
    if (!isIp(ip)) {
      return json({ success: false, error: 'bad_ip' }, 400);
    }

    // 缓存键只由 IP 决定：前端为了绕开 WebView 缓存会追加 _=时间戳，这里必须忽略它
    const cache = (typeof caches !== 'undefined' && caches.default) || null;
    const cacheKey = new Request('https://purity.internal/' + CACHE_VERSION + '/lookup?ip=' + ip, { method: 'GET' });
    if (cache) {
      const hit = await cache.match(cacheKey);
      if (hit) {
        const res = new Response(hit.body, hit);
        res.headers.set('X-Cache', 'HIT');
        return res;
      }
    }

    const jobs = [lookupIpapi(ip, env), lookupIpApiCom(ip), lookupTor(ip)];
    if (env.PROXYCHECK_KEY) jobs.push(lookupProxycheck(ip, env));
    const settled = await Promise.allSettled(jobs);
    const parts = [];
    const failures = [];
    for (const s of settled) {
      const v = s.status === 'fulfilled' ? s.value : null;
      if (v && v.part) parts.push(v.part);
      else if (v && v.failure) failures.push(v.failure);
      else failures.push({ source: 'unknown', status: 0, err: String((s.reason && s.reason.message) || s.reason || 'rejected') });
    }

    if (!parts.length) {
      return json({ success: false, error: 'upstream_unavailable', ip, failures }, 502);
    }

    const data = mergeParts(parts);
    const body = {
      success: true,
      ip,
      sources: parts.map((p) => p.source),
      data,
      ts: Date.now(),
    };
    if (failures.length) body.failures = failures;

    const res = json(body, 200, { 'Cache-Control': 'public, max-age=' + ttl(env) });
    if (cache) {
      // waitUntil 不可用时退化为同步 put（Workers 里两者都能用）
      const put = cache.put(cacheKey, res.clone());
      if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(put);
      else await put;
    }
    return res;
  },
};

/* ---------------- 数据源 ---------------- */

async function lookupIpapi(ip, env) {
  const u = new URL('https://api.ipapi.is/');
  u.searchParams.set('q', ip);
  const headers = { accept: 'application/json' };
  if (env.IPAPIIS_KEY) headers.authorization = 'Bearer ' + env.IPAPIIS_KEY;

  const r = await getJson(u.toString(), headers);
  const d = r.data;
  if (!d || !d.ip) return { failure: { source: 'ipapi.is', status: r.status, err: r.err || 'no_ip_field' } };

  // 匿名响应里 company / asn 是字符串（"Google LLC" / "AS15169 Google LLC"），
  // 带 key 的完整响应里才是对象（含 type 字段），两种都要吃得下
  // 带 key 的完整响应把归属地放在 location 里（country/city/latitude/...），
  // 匿名响应是平铺的（country/city/lat/lon，且没有 country_code），两种都要吃得下
  const loc = d.location && typeof d.location === 'object' ? d.location : null;
  const pick = (nested, flat) => (loc && loc[nested] !== undefined ? loc[nested] : d[flat]);
  const company = typeof d.company === 'object' && d.company ? d.company : {};
  const asn = typeof d.asn === 'object' && d.asn ? d.asn : {};
  const companyName = typeof d.company === 'string' ? d.company : company.name || '';
  const asnText = typeof d.asn === 'string' ? d.asn : '';
  const abuser = d.abuser || null;

  return { part: {
    source: 'ipapi.is',
    // 匿名请求只有 11 个字段，flags 全为 false 时由调用方按"无信号"处理
    keyed: !!env.IPAPIIS_KEY,
    geo: {
      country: pick('country', 'country') || '',
      country_code: pick('country_code', 'country_code') || d.country_code2 || '',
      region: pick('state', 'state') || d.region || '',
      city: pick('city', 'city') || '',
      lat: num(pick('latitude', 'latitude') !== undefined ? pick('latitude', 'latitude') : d.lat),
      lon: num(pick('longitude', 'longitude') !== undefined ? pick('longitude', 'longitude') : d.lon),
      timezone: pick('timezone', 'timezone') || '',
      asn: asn.asn || (asnText.split(' ')[0] || ''),
      org: companyName || asn.org || '',
      isp: companyName || '',
      hostname: d.hostname || '',
    },
    flags: {
      datacenter: d.is_datacenter === true,
      vpn: d.is_vpn === true,
      proxy: d.is_proxy === true,
      tor: d.is_tor === true,
      abuser: d.is_abuser === true,
      crawler: d.is_crawler === true,
      mobile: d.is_mobile === true,
      bogon: d.is_bogon === true,
    },
    type: company.type || asn.type || null,
    risk: null,
    abuse: abuser ? (typeof abuser.count === 'number' ? abuser.count : 1) : 0,
  } };
}

// ip-api.com：免费匿名，唯一代价是只支持 http（Worker 侧发起，不走浏览器，无混合内容问题）
async function lookupIpApiCom(ip) {
  const u = 'http://ip-api.com/json/' + encodeURIComponent(ip) +
    '?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,hosting,proxy,mobile,query';
  const r = await getJson(u, { accept: 'application/json', 'user-agent': UA });
  const d = r.data;
  if (!d || d.status !== 'success') {
    return { failure: { source: 'ip-api.com', status: r.status, err: r.err || (d && d.message) || 'not_success' } };
  }
  const asnText = String(d.as || '');
  return { part: {
    source: 'ip-api.com',
    keyed: false,
    geo: {
      country: d.country || '',
      country_code: d.countryCode || '',
      region: d.regionName || '',
      city: d.city || '',
      lat: num(d.lat),
      lon: num(d.lon),
      timezone: d.timezone || '',
      asn: asnText.split(' ')[0] || '',
      org: d.org || d.isp || '',
      isp: d.isp || '',
      hostname: '',
    },
    flags: {
      datacenter: d.hosting === true,
      vpn: false,
      proxy: d.proxy === true,
      tor: false,
      abuser: false,
      crawler: false,
      mobile: d.mobile === true,
      bogon: false,
    },
    type: d.hosting ? 'hosting' : (d.proxy ? 'proxy' : null),
    risk: null,
    abuse: 0,
  } };
}

// Tor 官方出口列表：一份约 20KB 的纯文本，按小时缓存，只在本地做集合判定
async function lookupTor(ip) {
  const cache = (typeof caches !== 'undefined' && caches.default) || null;
  const cacheKey = new Request('https://purity.internal/tor-exit-list', { method: 'GET' });
  let text = null;
  if (cache) {
    const hit = await cache.match(cacheKey);
    if (hit) text = await hit.text();
  }
  if (text === null) {
    const r = await getText('https://check.torproject.org/torbulkexitlist');
    if (r.err) return { failure: { source: 'tor-exit-list', status: r.status, err: r.err } };
    text = r.text;
    if (cache) await cache.put(cacheKey, new Response(text, { headers: { 'Cache-Control': 'public, max-age=3600' } }));
  }
  const isExit = text.split('\n').some((line) => line.trim() === ip);
  return { part: {
    source: 'tor-exit-list',
    keyed: false,
    geo: null,
    flags: { datacenter: false, vpn: false, proxy: false, tor: isExit, abuser: false, crawler: false, mobile: false, bogon: false },
    type: isExit ? 'tor' : null,
    risk: null,
    abuse: 0,
  } };
}

async function lookupProxycheck(ip, env) {
  let url = 'https://proxycheck.io/v2/' + encodeURIComponent(ip) + '?vpn=1&asn=1&risk=1';
  if (env.PROXYCHECK_KEY) url += '&key=' + encodeURIComponent(env.PROXYCHECK_KEY);

  const r = await getJson(url, { accept: 'application/json', 'user-agent': UA });
  const d = r.data;
  const rec = d && d[ip];
  if (!rec) {
    const why = r.err || (d && d.status ? 'status=' + d.status : 'no_record');
    return { failure: { source: 'proxycheck.io', status: r.status, err: why } };
  }

  const type = String(rec.type || '');
  return { part: {
    source: 'proxycheck.io',
    keyed: !!env.PROXYCHECK_KEY,
    geo: {
      country: rec.country || '',
      country_code: rec.isocode || '',
      region: rec.region || '',
      city: rec.city || '',
      lat: num(rec.latitude),
      lon: num(rec.longitude),
      timezone: rec.timezone || '',
      asn: rec.asn || '',
      org: rec.organisation || rec.provider || '',
      isp: rec.provider || '',
      hostname: rec.hostname || '',
    },
    flags: {
      datacenter: /hosting/i.test(type),
      vpn: /vpn/i.test(type),
      proxy: rec.proxy === 'yes' && !/vpn|tor/i.test(type),
      tor: /tor/i.test(type),
      abuser: false,
      crawler: false,
      mobile: false,
      bogon: false,
    },
    type: type || null,
    risk: num(rec.risk),
    abuse: 0,
  } };
}

/* ---------------- 合并 ---------------- */

function mergeParts(parts) {
  // 带 key 的 ipapi.is 是权威源：ip-api.com 免费版会误报（实测把 8.8.8.8 标成 proxy=true），
  // 权威源在场时它只留作 geo 兜底，信誉标记和 type 不参与合并
  const authority = parts.find((p) => p.source === 'ipapi.is' && p.keyed && p.geo);
  // 主源优先取 geo（ipapi.is 字段更全），信誉信号取并集，风险分取最大值
  const primary = authority || parts.find((p) => p.source === 'ipapi.is' && p.geo) || parts.find((p) => p.geo) || parts[0];
  const flags = { datacenter: false, vpn: false, proxy: false, tor: false, abuser: false, crawler: false, mobile: false, bogon: false };
  let risk = null;
  let abuse = 0;
  let type = null;

  for (const p of parts) {
    if (authority && p.source === 'ip-api.com') continue;
    for (const k of Object.keys(flags)) {
      if (p.flags && p.flags[k]) flags[k] = true;
    }
    if (typeof p.risk === 'number') risk = risk === null ? p.risk : Math.max(risk, p.risk);
    if (p.abuse > abuse) abuse = p.abuse;
    if (p.type && (!type || typeRank(p.type) > typeRank(type))) type = String(p.type).toLowerCase();
  }

  return { geo: primary.geo || emptyGeo(), flags, risk, abuse, type, keyed: parts.some((p) => p.keyed) };
}

function emptyGeo() {
  return { country: '', country_code: '', region: '', city: '', lat: null, lon: null, timezone: '', asn: '', org: '', isp: '', hostname: '' };
}

function typeRank(t) {
  const s = String(t).toLowerCase();
  if (s.includes('tor')) return 5;
  if (s.includes('vpn')) return 4;
  if (s.includes('hosting') || s.includes('cloud') || s.includes('datacenter')) return 3;
  if (s.includes('proxy')) return 2;
  return 1;
}

/* ---------------- 工具 ---------------- */

// 返回 { status, data?, err? }：上游失败时把原因带给调用方，避免静默降级
async function getJson(url, headers) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { headers, signal: ac.signal, redirect: 'follow' });
    const text = await res.text();
    if (!res.ok) return { status: res.status, err: 'http_' + res.status + ' ' + text.slice(0, 100) };
    try {
      return { status: res.status, data: JSON.parse(text) };
    } catch (e) {
      return { status: res.status, err: 'bad_json ' + text.slice(0, 80) };
    }
  } catch (e) {
    return { status: 0, err: String((e && e.message) || e) };
  } finally {
    clearTimeout(timer);
  }
}

async function getText(url) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { headers: { 'user-agent': UA }, signal: ac.signal, redirect: 'follow' });
    if (!res.ok) return { status: res.status, err: 'http_' + res.status };
    return { status: res.status, text: await res.text() };
  } catch (e) {
    return { status: 0, err: String((e && e.message) || e) };
  } finally {
    clearTimeout(timer);
  }
}

function json(obj, status, extra) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, CORS, extra || {}),
  });
}

function ttl(env) {
  const n = parseInt(env.CACHE_TTL, 10);
  return Number.isFinite(n) && n > 0 ? n : 3600;
}

function enabledSources(env) {
  return [
    'ipapi.is:' + (env.IPAPIIS_KEY ? 'keyed' : 'anon'),
    'ip-api.com:anon',
    'tor-exit-list',
    'proxycheck.io:' + (env.PROXYCHECK_KEY ? 'keyed' : 'off'),
  ];
}

function num(v) {
  const n = typeof v === 'number' ? v : parseFloat(v);
  return Number.isFinite(n) ? n : null;
}

function isIp(s) {
  if (!s || s.length > 45) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split('.').every((o) => Number(o) <= 255);
  if (s.indexOf(':') < 0) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
  if (s.split('::').length > 2) return false;
  const groups = s.split(':').filter((g) => g !== '');
  if (groups.length > 8) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}
