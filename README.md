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
改了 `app.js` 记得把 `index.html` 里的 `app.js?v=NN` 一起加一，否则 WebView 缓存会继续用旧脚本。

## 纯净度后端（`worker/`）

纯净度不是本地算出来的：`app.js` 把被查询的 IP 发到 `PURITY_PROXY`（Cloudflare Worker），
由它聚合两家 IP 信誉库，再把归一化后的结果返回前端打分。API Key 只存在 Worker 的环境变量里，
不会随 APK 下发。

### 数据源
| 源 | 用途 | 免费额度 | 是否需要 Key |
|---|---|---|---|
| [ipapi.is](https://ipapi.is/) | 归属地 + 数据中心/VPN/代理/TOR/滥用/爬虫标记 | 1000 次/天 | 可选；不带 Key 只返回 11 个字段（没有 flag） |
| [proxycheck.io](https://proxycheck.io/) | 代理/VPN/TOR 判定 + 风险分 + 归属地 | 1000 次/天 | 可选；匿名可用 |

两家并行请求，任一成功即可返回：归属地优先取 ipapi.is，标记取并集，风险分取较大值，
类型按 TOR > VPN > 托管 > 代理 的优先级取。两家全挂才回 502，此时 App 退回本地关键词启发
（界面会标注「依据 本地启发（未取到信誉数据）」）。

### 接口
- `GET /lookup?ip=<IPv4|IPv6>` → `{ success, ip, sources, data: { geo, flags, risk, abuse, type, keyed }, ts }`
- `GET /health` → 探测哪些源带 Key 生效、当前缓存 TTL
- `OPTIONS` → 204，CORS 全开

边缘缓存按 IP 计 1 小时（`CACHE_TTL`），所以同一个 IP 反复查不会重复消耗上游额度。

### 部署
```bash
cd worker
npx wrangler deploy                      # 需要先 wrangler login 或设 CLOUDFLARE_API_TOKEN
npx wrangler secret put IPAPIIS_KEY      # 可选，提升 ipapi.is 的字段完整度
npx wrangler secret put PROXYCHECK_KEY   # 可选，提升 proxycheck.io 额度
```
部署后域名要和 `app.js` 里的 `PURITY_PROXY` 一致。没有 wrangler 时也可以在 Cloudflare 控制台
Workers → 创建服务 → 粘贴 `worker/src/index.js` → 设置变量，效果相同。

### 本地自测
```bash
cd worker
node test-normalize.mjs   # 夹具断言：双源合并、匿名响应兼容、502 降级、边缘缓存命中
node test-local.mjs       # 真实网络冒烟，需要能直连两家 API
```

### 隐私
查询任意 IP 时，只有被查询的那个 IP 字符串会发往 Cloudflare Worker 与上述两家信誉库；
不做任何客户端标识、不记录访问日志（Worker 未启用日志）、响应仅缓存 IP → 信誉结果。
