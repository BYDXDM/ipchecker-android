import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import handler from './src/index.js';

/* 契约测试：把 app.js 里的评分函数原样抽出来，喂 Worker 的真实输出，
   确认字段形状对得上——形状错了不会抛异常，只会静默退回本地启发式。 */
const src = readFileSync(new URL('../app/src/main/assets/web/app.js', import.meta.url), 'utf8');

function sliceBlock(startMarker) {
  const i = src.indexOf(startMarker);
  assert.ok(i >= 0, 'missing marker: ' + startMarker);
  let depth = 0, j = src.indexOf('{', i);
  for (let k = j; k < src.length; k++) {
    if (src[k] === '{') depth++;
    else if (src[k] === '}') { depth--; if (depth === 0) return src.slice(i, k + 1); }
  }
  throw new Error('unbalanced block: ' + startMarker);
}
function sliceConst(name) {
  const i = src.indexOf('const ' + name);
  const end = src.indexOf(';', i);
  return src.slice(i, end + 1);
}

const code = [
  sliceConst('PURITY_WEIGHTS'),
  sliceBlock('function scoreFromMetrics'),
  sliceBlock('function levelFor'),
  sliceBlock('function mapProxyResult'),
].join('\n');
const { mapProxyResult } = new Function(code + '\nreturn { mapProxyResult };')();

const torBody = { success: true, ip: '185.220.101.1', sources: ['ipapi.is', 'proxycheck.io'],
  data: { geo: { city: 'Berlin', country_code: 'DE', lat: 52.52, lon: 13.405, org: 'Artikel10 e.V', asn: 'AS60729' },
    flags: { datacenter: true, vpn: false, proxy: false, tor: true, abuser: true, crawler: false, mobile: false, bogon: false },
    risk: 100, abuse: 7, type: 'TOR', keyed: false }, ts: 1 };
const cleanBody = { success: true, ip: '8.8.8.8', sources: ['ipapi.is', 'proxycheck.io'],
  data: { geo: { city: 'Mountain View', country_code: 'US', lat: 37.386, lon: -122.084, org: 'Google LLC', asn: 'AS15169' },
    flags: { datacenter: true, vpn: false, proxy: false, tor: false, abuser: false, crawler: false, mobile: false, bogon: false },
    risk: 0, abuse: 0, type: 'hosting', keyed: false }, ts: 2 };

const tor = mapProxyResult(torBody);
assert.ok(tor.score <= 40, 'Tor 出口应判低分，实得 ' + tor.score);
assert.equal(tor.level.includes('高风险') || tor.level.includes('一般'), true);
assert.equal(tor.source, 'ipapi.is + proxycheck.io');
assert.equal(tor.flags.tor, true);
assert.equal(tor.metrics.length, 5);

const clean = mapProxyResult(cleanBody);
assert.ok(clean.score >= 70, '8.8.8.8 应判高分，实得 ' + clean.score);
assert.ok(clean.score > tor.score);

// 线上真实情况：ip-api.com 把 8.8.8.8 也标成 proxy，已属数据中心时不能重复满额扣分
const dcProxy = mapProxyResult({ success: true, sources: ['ipapi.is', 'ip-api.com', 'tor-exit-list'],
  data: { geo: { city: 'Mountain View', lat: 37.386, lon: -122.084 },
    flags: { datacenter: true, vpn: false, proxy: true, tor: false, abuser: false },
    risk: null, abuse: 0, type: 'hosting', keyed: false } });
assert.ok(dcProxy.score >= 60, '数据中心 + 代理标记不应判成高风险，实得 ' + dcProxy.score);
assert.ok(dcProxy.score < clean.score, '代理标记应扣分，但不能重复满额扣分');

// 住宅代理（非数据中心 + 代理标记）：不应被压到 70 以下，但仍低于真正干净的 IP 的最高档
const resiProxy = mapProxyResult({ success: true, sources: ['ipapi.is'],
  data: { geo: { city: 'Los Angeles', country_code: 'US', lat: 34.05, lon: -118.24, org: 'Residential ISP' },
    flags: { datacenter: false, vpn: false, proxy: true, tor: false, abuser: false },
    risk: null, abuse: 0, type: 'business', keyed: true } });
assert.ok(resiProxy.score >= 75, '住宅代理不应被满额扣分，实得 ' + resiProxy.score);
assert.ok(resiProxy.score < 90, '代理标记仍要扣分，实得 ' + resiProxy.score);

// 字段缺失也不能崩，且要能降级成"无信号"
const empty = mapProxyResult({ success: true, data: {} });
assert.ok(empty.score > 0 && empty.score <= 98);
assert.deepEqual(empty.flags, {});

console.log('frontend map contract passed: tor=' + tor.score + ' clean=' + clean.score
  + ' dcProxy=' + dcProxy.score + ' resiProxy=' + resiProxy.score + ' empty=' + empty.score);
