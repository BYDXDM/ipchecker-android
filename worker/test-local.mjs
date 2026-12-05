import handler from './src/index.js';

const env = { CACHE_TTL: '3600' };
const ctx = { waitUntil() {} };
const ips = process.argv.slice(2);
if (!ips.length) ips.push('8.8.8.8', '185.220.101.1', '104.28.0.1', '223.5.5.5');

for (const ip of ips) {
  const t0 = Date.now();
  const res = await handler.fetch(new Request('https://purity.internal/lookup?ip=' + ip), env, ctx);
  const body = await res.json();
  const ms = Date.now() - t0;
  const d = body.data || {};
  const f = d.flags || {};
  const hit = Object.entries(f).filter(([, v]) => v).map(([k]) => k).join(',') || '-';
  console.log(`${ip}  HTTP ${res.status}  ${ms}ms  src=${(body.sources || []).join('+') || '-'}  type=${d.type || '-'}  risk=${d.risk ?? '-'}  abuse=${d.abuse ?? 0}`);
  console.log(`   geo: ${(d.geo && [d.geo.country_code, d.geo.city, d.geo.org].filter(Boolean).join(' / ')) || '-'}`);
  console.log(`   flags: ${hit}`);
}

const bad = await handler.fetch(new Request('https://purity.internal/lookup?ip=not-an-ip'), env, ctx);
console.log('bad_ip =>', bad.status, await bad.text());
const health = await handler.fetch(new Request('https://purity.internal/health'), env, ctx);
console.log('health =>', health.status, await health.text());
