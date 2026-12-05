import assert from 'node:assert/strict';
import handler from './src/index.js';

/* 用假的 fetch 回放固定响应，验证归一化与降级；真实网络由 test-local.mjs 覆盖 */
const fixtures = {
  'api.ipapi.is/?q=185.220.101.1': {
    ip: '185.220.101.1', hostname: 'berlin01.tor-exit.artikel10.org', is_bogon: false,
    is_mobile: false, is_satellite: false, is_anycast: false, is_crawler: false,
    is_datacenter: true, is_tor: true, is_proxy: false, is_vpn: false, is_abuser: true,
    company: { name: 'Artikel10 e.V', type: 'hosting', domain: 'artikel10.org' },
    asn: { asn: 60729, org: 'Stiftung Erneuerbare Freiheit', type: 'hosting' },
    abuser: { count: 7 },
    country: 'Germany', country_code: 'DE', state: 'Berlin', city: 'Berlin',
    latitude: 52.52, longitude: 13.405, timezone: 'Europe/Berlin',
  },
  'api.ipapi.is/?q=8.8.8.8': {
    ip: '8.8.8.8', hostname: 'dns.google', is_bogon: false, company: 'Google LLC',
    asn: 'AS15169 Google LLC', city: 'Mountain View', region: 'California',
    country: 'United States', lat: 37.38605, lon: -122.08385, timezone: 'America/Los_Angeles',
  },
  'proxycheck.io/v2/185.220.101.1': {
    status: 'ok', '185.220.101.1': { asn: 'AS60729', provider: 'Stiftung Erneuerbare Freiheit', organisation: 'Artikel10 e.V',
      country: 'Germany', isocode: 'DE', region: 'State of Berlin', city: 'Berlin', latitude: 52.52, longitude: 13.405,
      timezone: 'Europe/Berlin', proxy: 'yes', type: 'TOR', risk: 100 },
  },
  'proxycheck.io/v2/8.8.8.8': {
    status: 'ok', '8.8.8.8': { asn: 'AS15169', provider: 'Google LLC', organisation: 'Level 3', country: 'United States',
      isocode: 'US', region: 'California', city: 'Mountain View', latitude: 37.422, longitude: -122.085,
      timezone: 'America/Los_Angeles', proxy: 'no', type: 'Business', risk: 0 },
  },
};

const calls = [];
globalThis.fetch = async (url) => {
  const key = Object.keys(fixtures).find((k) => String(url).includes(k));
  calls.push(String(url));
  if (!key) return new Response('nope', { status: 500 });
  return new Response(JSON.stringify(fixtures[key]), { status: 200, headers: { 'content-type': 'application/json' } });
};

const ctx = { waitUntil() {} };
const lookup = (ip) => handler.fetch(new Request('https://purity.internal/lookup?ip=' + ip), {}, ctx);

// 1) Tor 出口：两源合并，flags 取并集，type 取更具体的 TOR，risk 取最大值，abuse 计数保留
let res = await lookup('185.220.101.1');
let body = await res.json();
assert.equal(res.status, 200);
assert.deepEqual(body.sources.sort(), ['ipapi.is', 'proxycheck.io']);
assert.equal(body.data.flags.tor, true);
assert.equal(body.data.flags.datacenter, true);
assert.equal(body.data.flags.abuser, true);
assert.equal(body.data.type, 'TOR');
assert.equal(body.data.risk, 100);
assert.equal(body.data.abuse, 7);
assert.equal(body.data.geo.city, 'Berlin');
assert.equal(body.data.keyed, false);

// 2) 匿名 ipapi.is 的字符串 company/asn 也要能解析出 org
res = await lookup('8.8.8.8');
body = await res.json();
assert.equal(body.data.geo.org, 'Google LLC');
assert.equal(body.data.geo.asn, 'AS15169');
assert.equal(body.data.flags.vpn, false);
assert.equal(body.data.risk, 0);

// 3) 上游全挂 -> 502，而不是假装成功
globalThis.fetch = async () => { throw new Error('network down'); };
res = await lookup('1.1.1.1');
assert.equal(res.status, 502);
assert.equal((await res.json()).error, 'upstream_unavailable');

// 4) 非法 IP 与 OPTIONS
res = await lookup('999.1.1.1');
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
globalThis.fetch = async (url) => {
  const key = Object.keys(fixtures).find((k) => String(url).includes(k));
  return new Response(JSON.stringify(fixtures[key] || {}), { status: fixtures[key] ? 200 : 500 });
};
const first = await lookup('185.220.101.1');
await first.text();
const second = await lookup('185.220.101.1');
assert.equal(second.headers.get('X-Cache'), 'HIT');

console.log('all normalize/cache assertions passed');
