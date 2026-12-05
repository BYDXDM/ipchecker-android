/**
 * ipdetector-purity — IP 信誉聚合 Worker
 *
 * GET /lookup?ip=8.8.8.8  → 归一化的信誉数据（托管/VPN/代理/TOR/滥用/风控分）
 * GET /health             → 当前启用了哪些数据源
 *
 * 数据源（按可用性自动降级，key 全部走 Worker 环境变量，不进 APK）：
 *   1. ipapi.is      —— 需 IPAPIIS_KEY 才返回 is_datacenter/is_vpn/... 全字段
 *   2. proxycheck.io —— 无 key 也能返回 proxy/type/risk，PROXYCHECK_KEY 只用于提额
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
    const cacheKey = new Request('https://purity.internal/lookup?ip=' + ip, { method: 'GET' });
    if (cache) {
      const hit = await cache.match(cacheKey);
      if (hit) {
        const res = new Response(hit.body, hit);
        res.headers.set('X-Cache', 'HIT');
        return res;
      }
    }

    const settled = await Promise.allSettled([
      lookupIpapi(ip, env),
      lookupProxycheck(ip, env),
    ]);
    const parts = settled
      .filter((r) => r.status === 'fulfilled' && r.value)
      .map((r) => r.value);

    if (!parts.length) {
      return json({ success: false, error: 'upstream_unavailable', ip }, 502);
    }

    const data = mergeParts(parts);
    const body = {
      success: true,
      ip,
      sources: parts.map((p) => p.source),
      data,
      ts: Date.now(),
    };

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

  const d = await getJson(u.toString(), headers);
  if (!d || !d.ip) return null;

  // 匿名响应里 company / asn 是字符串（"Google LLC" / "AS15169 Google LLC"），
  // 带 key 的完整响应里才是对象（含 type 字段），两种都要吃得下
  const company = typeof d.company === 'object' && d.company ? d.company : {};
  const asn = typeof d.asn === 'object' && d.asn ? d.asn : {};
  const companyName = typeof d.company === 'string' ? d.company : company.name || '';
  const asnText = typeof d.asn === 'string' ? d.asn : '';
  const abuser = d.abuser || null;

  return {
    source: 'ipapi.is',
    // 匿名请求只有 11 个字段，flags 全为 false 时由调用方按"无信号"处理
    keyed: !!env.IPAPIIS_KEY,
    geo: {
      country: d.country || '',
      country_code: d.country_code || d.country_code2 || '',
      region: d.state || d.region || '',
      city: d.city || '',
      lat: num(d.latitude !== undefined ? d.latitude : d.lat),
      lon: num(d.longitude !== undefined ? d.longitude : d.lon),
      timezone: d.timezone || '',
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
  };
}

async function lookupProxycheck(ip, env) {
  let url = 'https://proxycheck.io/v2/' + encodeURIComponent(ip) + '?vpn=1&asn=1&risk=1';
  if (env.PROXYCHECK_KEY) url += '&key=' + encodeURIComponent(env.PROXYCHECK_KEY);

  const d = await getJson(url, { accept: 'application/json' });
  const rec = d && d[ip];
  if (!rec) return null;

  const type = String(rec.type || '');
  return {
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
  };
}

/* ---------------- 合并 ---------------- */

function mergeParts(parts) {
  // 主源优先取 geo（ipapi.is 字段更全），信誉信号取并集，风险分取最大值
  const primary = parts.find((p) => p.source === 'ipapi.is') || parts[0];
  const flags = { datacenter: false, vpn: false, proxy: false, tor: false, abuser: false, crawler: false, mobile: false, bogon: false };
  let risk = null;
  let abuse = 0;
  let type = null;

  for (const p of parts) {
    for (const k of Object.keys(flags)) {
      if (p.flags && p.flags[k]) flags[k] = true;
    }
    if (typeof p.risk === 'number') risk = risk === null ? p.risk : Math.max(risk, p.risk);
    if (p.abuse > abuse) abuse = p.abuse;
    if (p.type && (!type || typeRank(p.type) > typeRank(type))) type = p.type;
  }

  return { geo: primary.geo, flags, risk, abuse, type, keyed: parts.some((p) => p.keyed) };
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

async function getJson(url, headers) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { headers, signal: ac.signal, redirect: 'follow' });
    if (!res.ok) return null;
    return await res.json();
  } catch (e) {
    return null;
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
  const list = ['ipapi.is', 'proxycheck.io'];
  return list.map((s) => s + (s === 'ipapi.is' ? (env.IPAPIIS_KEY ? ':keyed' : ':anon') : (env.PROXYCHECK_KEY ? ':keyed' : ':anon')));
}

function num(v) {
  const n = typeof v === 'number' ? v : parseFloat(v);
  return Number.isFinite(n) ? n : null;
}

export function isIp(s) {
  if (!s || s.length > 45) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split('.').every((o) => Number(o) <= 255);
  if (s.indexOf(':') < 0) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
  if (s.split('::').length > 2) return false;
  const groups = s.split(':').filter((g) => g !== '');
  if (groups.length > 8) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}
