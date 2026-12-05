import assert from 'node:assert/strict';
import handler from './src/index.js';

/* 用假的 fetch 回放固定响应，验证归一化、降级与缓存；真实网络由 test-local.mjs 覆盖 */

const jsonFixtures = {
  'api.ipapi.is/?q=185.220.101.1': {
    ip: '185.220.101.1', hostname: 'berlin01.tor-exit.artikel10.org', is_bogon: false,
    is_mobile: false, is_crawler: false,
    is_datacenter: true, is_tor: true, is_proxy: false, is_vpn: false, is_abuser: true,
    company: { name: 'Artikel10 e.V', type: 'hosting', domain: 'artikel10.org' },
    asn: { asn: 60729, org: 'Stiftung Erneuerbare Freiheit', type: 'hosting' },
    abuser: { count: 7 },
    country: 'Germany', country_code: 'DE', state: 'Berlin', city: 'Berlin',
    latitude: 52.52, longitude: 13.405, timezone: 'Europe/Berlin',
  },
  'api.ipapi.is/?q=8.8.8.8': {
    ip: '8.8.8.8', hostname: 'dns.google', is_bogon: false, company: 'Google LLC',
    asn: 'AS15169 Google LLC', city: 'Mountain View', state: 'California',
    country: 'United States', latitude: 37.38605, longitude: -122.08385, timezone: 'America/Los_Angeles',
  },
  // 带 key 的完整响应：归属地在 location 里，company/asn 是对象
  'api.ipapi.is/?q=104.28.0.1': {
    ip: '104.28.0.1', hostname: '', is_bogon: false, is_mobile: false, is_satellite: false,
    is_anycast: false, is_crawler: false, is_datacenter: true, is_tor: false, is_proxy: false,
    is_vpn: false, is_abuser: false,
    datacenter: { datacenter: 'Cloudflare', network: '104.28.0.0/16' },
    company: { name: 'Cloudflare, Inc.', type: 'hosting', abuser_score: '0 (Very Low)' },
    asn: { asn: 13335, org: 'Cloudflare, Inc.', type: 'hosting' },
    abuse: { name: 'Cloudflare, Inc.', email: 'abuse@cloudflare.com' },
    location: { continent: 'NA', country: 'United States', country_code: 'US', state: 'California',
      city: 'San Jose', latitude: 37.3394, longitude: -121.895, timezone: 'America/Los_Angeles' },
  },
  // 免费源对同一个 IP 的误报（proxy=true）
  'ip-api.com/json/104.28.0.1': {
    status: 'success', query: '104.28.0.1', country: 'United States', countryCode: 'US',
    regionName: 'California', city: 'San Jose', lat: 37.3394, lon: -121.895,
    timezone: 'America/Los_Angeles', isp: 'Cloudflare, Inc.', org: 'Cloudflare, Inc.',
    as: 'AS13335 Cloudflare, Inc.', hosting: true, proxy: true, mobile: false,
  },
  'ip-api.com/json/185.220.101.1': {
    status: 'success', query: '185.220.101.1', country: 'Germany', countryCode: 'DE',
    regionName: 'Berlin', city: 'Berlin', lat: 52.52, lon: 13.405, timezone: 'Europe/Berlin',
    isp: 'Stiftung Erneuerbare Freiheit', org: 'Artikel10 e.V',
    as: 'AS60729 Stiftung Erneuerbare Freiheit', hosting: true, proxy: true, mobile: false,
  },
  'ip-api.com/json/8.8.8.8': {
    status: 'success', query: '8.8.8.8', country: 'United States', countryCode: 'US',
    regionName: 'California', city: 'Mountain View', lat: 37.386, lon: -122.084, timezone: 'America/Los_Angeles',
    isp: 'Google LLC', org: 'Google LLC', as: 'AS15169 GOOGLE', hosting: true, proxy: false, mobile: false,
  },
  'proxycheck.io/v2/185.220.101.1': {
    status: 'ok', '185.220.101.1': { asn: 'AS60729', provider: 'Stiftung Erneuerbare Freiheit', organisation: 'Artikel10 e.V',
      country: 'Germany', isocode: 'DE', region: 'State of Berlin', city: 'Berlin', latitude: 52.52, longitude: 13.405,
      timezone: 'Europe/Berlin', proxy: 'yes', type: 'TOR', risk: 100 },
  },
};

// Tor 出口列表是纯文本，单独放
const textFixtures = {
  'check.torproject.org/torbulkexitlist': '185.220.101.1\n51.15.43.205\n',
};

function respond(url) {
  const tKey = Object.keys(textFixtures).find((k) => String(url).includes(k));
  if (tKey) return new Response(textFixtures[tKey], { status: 200 });
  const jKey = Object.keys(jsonFixtures).find((k) => String(url).includes(k));
  if (jKey) return new Response(JSON.stringify(jsonFixtures[jKey]), { status: 200 });
  return new Response('nope', { status: 500 });
}

const calls = [];
globalThis.fetch = async (url) => { calls.push(String(url)); return respond(url); };

const ctx = { waitUntil() {} };
const lookup = (ip, env) => handler.fetch(new Request('https://purity.internal/lookup?ip=' + ip), env || {}, ctx);

// 1) Tor 出口：四个源合并，flags 取并集，type 取最具体的 TOR，risk 取最大值，abuse 计数保留
let res = await lookup('185.220.101.1', { PROXYCHECK_KEY: 'test-key' });
let body = await res.json();
assert.equal(res.status, 200);
assert.deepEqual(body.sources.sort(), ['ip-api.com', 'ipapi.is', 'proxycheck.io', 'tor-exit-list']);
assert.equal(body.data.flags.tor, true);
assert.equal(body.data.flags.datacenter, true);
assert.equal(body.data.flags.abuser, true);
assert.equal(body.data.flags.proxy, true);
assert.equal(body.data.type, 'tor');
assert.equal(body.data.risk, 100);
assert.equal(body.data.abuse, 7);
assert.equal(body.data.geo.city, 'Berlin');
assert.equal(body.data.keyed, true);
assert.equal(body.failures, undefined);

// 2) 无 PROXYCHECK_KEY 时不调用 proxycheck（数据中心 IP 匿名必被 denied），ip-api.com 补上托管标记
calls.length = 0;
res = await lookup('8.8.8.8', {});
body = await res.json();
assert.deepEqual(body.sources.sort(), ['ip-api.com', 'ipapi.is', 'tor-exit-list']);
assert.equal(body.data.geo.org, 'Google LLC');
assert.equal(body.data.geo.asn, 'AS15169');
assert.equal(body.data.flags.datacenter, true);
assert.equal(body.data.flags.vpn, false);
assert.equal(body.data.flags.tor, false);
assert.equal(body.data.risk, null);
assert.equal(body.data.keyed, false);
assert.equal(calls.some((u) => u.includes('proxycheck.io')), false);

// 2b) 带 IPAPIIS_KEY：归属地取 location 嵌套字段，ip-api.com 的误报 proxy 被忽略
res = await lookup('104.28.0.1', { IPAPIIS_KEY: 'k' });
body = await res.json();
assert.equal(body.data.keyed, true);
assert.equal(body.data.geo.city, 'San Jose');
assert.equal(body.data.geo.country_code, 'US');
assert.equal(body.data.geo.lat, 37.3394);
assert.equal(body.data.geo.isp, 'Cloudflare, Inc.');
assert.equal(body.data.flags.datacenter, true);
assert.equal(body.data.flags.proxy, false);
assert.equal(body.data.type, 'hosting');

// 3) 上游全挂 -> 502，而不是假装成功
globalThis.fetch = async () => { throw new Error('network down'); };
res = await lookup('1.1.1.1', {});
assert.equal(res.status, 502);
assert.equal((await res.json()).error, 'upstream_unavailable');

// 4) 非法 IP 与 OPTIONS
res = await lookup('999.1.1.1', {});
assert.equal(res.status, 400);
res = await handler.fetch(new Request('https://purity.internal/lookup', { method: 'OPTIONS' }), {}, ctx);
assert.equal(res.status, 204);
assert.equal(res.headers.get('access-control-allow-origin'), '*');

// 5) 边缘缓存：第二次命中不再打上游
const store = new Map();
globalThis.caches = { default: {
  async match(req) { return store.get(req.url) || undefined; },
  async put(req, resp) { store.set(req.url, resp); },
} };
globalThis.fetch = async (url) => { calls.push(String(url)); return respond(url); };
const first = await lookup('185.220.101.1', {});
await first.text();
const second = await lookup('185.220.101.1', {});
assert.equal(second.headers.get('X-Cache'), 'HIT');

console.log('all normalize/cache assertions passed');
