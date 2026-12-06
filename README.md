# IP 侦探 (IP Checker) — Android WebView App

一个把本地 IP 全维度检测网页封装成 Android APK 的壳子应用。网页本体在 `app/src/main/assets/web/`。

## 功能
- IP 归属地（IPv4/IPv6）
- IP 纯净度 / 风控评分（HTTPS Worker 服务端判定，Worker 不可用时本地关键词启发兜底）
- 查任意 IP：输入任意 IPv4/IPv6 查询其归属地与纯净度
- 人机流量对比（按纯净度档位估算的模拟数据）
- WebRTC 真实 IP 泄露检测
- DNS 检测（浏览器沙箱无法读取系统 DNS 配置，实际为 DoH 可用性与公网出口对比的辅助判断）
- 归属地地图（本地 Leaflet 渲染，五个瓦片源可切换：高德（默认，GCJ-02 自动纠偏）/ 谷歌（查代理 IP、VPN 在线时可用）/ Esri 卫星 / Esri 街道 / CARTO；非高德源加载失败 6 秒自动回退高德，杜绝白屏）
- 时区时钟
- 模块自由排序：按住每张卡片右上角的 ⠿ 手柄拖动即可调整顺序，自动记忆（页脚可一键重置）

## 构建
Push 到 `main` 分支会自动触发 GitHub Actions 编译 APK；推 `v*` tag 额外自动创建 GitHub Release 并挂上 APK（Release 名从 build.gradle 读 versionName/versionCode）。

签名固定为仓库内 `keystore/ipdetector.keystore`（个人工具，密码随仓库公开），所有版本互相可覆盖安装。
日常构建可在 Actions 页面的 `ip-detector-apk` artifact 里下载 APK；正式发版见 Releases 页。

## 本地构建（需要 Android Studio / Android SDK）
```bash
# release 构建必须在项目根目录放一个 keystore.properties（debug 构建不需要）：
# storeFile=keystore/ipdetector.keystore
# storePassword / keyAlias / keyPassword

gradle assembleRelease
# 输出: app/build/outputs/apk/release/app-release.apk
```

## 修改网页
直接编辑 `app/src/main/assets/web/` 下的 `index.html` / `style.css` / `app.js`，重新构建即可。
改了 `app.js` / `style.css` 记得把 `index.html` 里对应的 `?v=NN` 一起加一，否则 WebView 缓存会继续用旧脚本。
改了 `map.html`（地图页在 iframe 里单独加载）还要把 `app.js` 顶部的 `MAP_VER` 加一，它拼进 iframe 的 URL 破缓存——
只改 `app.js?v=` 不会让 iframe 重新加载，会出现「前端已更新、地图还是旧逻辑」的假象。

## 纯净度后端（`worker/`）

纯净度不是本地算出来的：`app.js` 把被查询的 IP 发到 `PURITY_PROXY`（Cloudflare Pages 的
advanced mode `_worker.js`），由它聚合多个 IP 信誉源，再把归一化后的结果返回前端打分。
API Key 只存在 Pages 的环境变量里，不会随 APK 下发。

### 数据源
| 源 | 用途 | 免费额度 | 是否需要 Key |
|---|---|---|---|
| [ipapi.is](https://ipapi.is/) | 归属地 + 数据中心/VPN/代理/TOR/滥用/爬虫标记 | 1000 次/天 | 可选；匿名只回 11 个字段，flag 全是 `false` |
| [ip-api.com](http://ip-api.com/docs/api:json) | 归属地 + 托管/代理/移动标记 | 匿名免费（45 次/分钟，仅 http） | 否 |
| [Tor 出口列表](https://check.torproject.org/torbulkexitlist) | 精确判定 TOR 出口 | 无限制（纯文本约 20 KB，缓存 1 小时） | 否 |
| [proxycheck.io](https://proxycheck.io/) | 代理/VPN/TOR 判定 + 风险分 | 1000 次/天 | **实际必须**：匿名从数据中心出口请求返回 `{"status":"denied"}` |

所有源并行请求，任一成功即可返回：归属地优先取 ipapi.is（其次 ip-api.com），标记取并集，
风险分取较大值，类型按 TOR > VPN > 托管 > 代理 取最具体的一个。全部失败才回 502，
此时 App 退回本地关键词启发（界面标注「依据 本地启发（未取到信誉数据）」）；个别源失败会在
响应里带 `failures` 数组，不再静默降级。

配了 `IPAPIIS_KEY` 后 ipapi.is 才会返回 `is_vpn` / `is_abuser` 等精确标记 —— 没有 Key 时
VPN 只能靠 ip-api.com 的 `hosting` / `proxy` 推断，这是当前误判的主要来源。

⚠ 带 Key 时 ipapi.is 的归属地放在 `location` 嵌套对象里（`location.country_code` / `location.city` /
`location.latitude`…），匿名响应才是平铺的 `country` / `city` / `lat`。`lookupIpapi` 两种形态都兼容，
只读平铺字段的话配上 Key 后 geo 会全空、静默退回 ip-api.com。

⚠ ip-api.com 免费版会误报信誉标记（实测把 8.8.8.8、104.28.0.1 都标成 `proxy: true`），所以一旦有
keyed 的 ipapi.is，它只留作 geo 兜底，标记与类型不参与合并（见 `mergeParts` 里的 `authority`）。

### 接口
- `GET /lookup?ip=<IPv4|IPv6>` → `{ success, ip, sources, data: { geo, flags, risk, abuse, type, keyed }, ts }`（有源失败时多一个 `failures`）
- `GET /health` → 探测哪些源带 Key 生效、当前缓存 TTL
- `OPTIONS` → 204，CORS 全开

Worker 内部用 Cache API 按 IP 缓存 1 小时（`CACHE_TTL`，键里带 `CACHE_VERSION`，改归一化逻辑
就把版本号加一让旧条目自然过期），所以同一个 IP 反复查不会重复消耗上游额度。

### 部署（Cloudflare Pages）
```bash
cd worker
npm install                                   # 只为拿 wrangler
# 首次：npx wrangler pages project create ipdetector-purity --production-branch main
npm run deploy:pages                          # 打包 + 上传 → https://ipdetector-purity.pages.dev
```
需要 `CLOUDFLARE_API_TOKEN` 环境变量（或先 `wrangler login`）。环境变量/密钥在 Pages 项目
→ Settings → Variables and Secrets 里配（`IPAPIIS_KEY`、`PROXYCHECK_KEY`、可选 `CACHE_TTL`），
改完重新 deploy 一次生效。部署后域名要和 `app.js` 里的 `PURITY_PROXY` 一致。

> 为什么不是 Workers：这两个 Cloudflare 账户下**任何** workers.dev 脚本（包括 5 行 hello world、
> legacy service-worker 格式、版本预览地址）都返回 `500 error code: 1101`，第三方视角（r.jina.ai）
> 复现同样结果，`wrangler tail` 连得上却收不到任何事件 —— 故障发生在脚本启动之前，与代码无关。
> 同一份代码用 Pages advanced mode 部署立刻正常，所以生产走 Pages。

### 本地自测
```bash
cd worker
npm test                  # 夹具断言：多源合并、匿名降级、502、CORS、缓存命中 + 前端打分契约
node test-local.mjs       # 真实网络冒烟，需要能直连上述 API
```

### 隐私
查询任意 IP 时，只有被查询的那个 IP 字符串会发往 Cloudflare Pages 与上述信誉源；
不做任何客户端标识、不记录访问日志、响应只缓存 IP → 信誉结果。
