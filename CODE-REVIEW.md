# CODE REVIEW — IP 侦探(ipchecker-android)

审查范围:`MainActivity.java`、`AndroidManifest.xml`、`app/build.gradle`、根 Gradle 配置、`.github/workflows/build.yml`、`assets/web/*`(index.html / app.js / map.html / style.css / Leaflet 1.9.4 本地库)、res 资源、README。按约定只审**当前工作区状态**(app.js、index.html、map.html、MainActivity.java 有未提交修改,以磁盘内容为准;`__release/` 为二进制产物,仅作仓库卫生记录)。审查日期:2026-11-07。只读审查,未修改任何代码。

---

## 一、执行摘要

**健康度:8 / 10**

WebView 壳 + 本地网页的单页应用。壳层安全配置与前端工程质量都明显优于常见的"WebView 套壳",未提交的 4 个文件整体是在做正确方向的演进(https 虚拟域、Leaflet 本地化、缓存权衡)。

**优点**

- **WebView 配置教科书级**(MainActivity.java:28-57):`WebViewAssetLoader` 用 `https://appassets.androidplatform.net` 虚拟域替代 `file://`(消灭了 file 域万能访问这类历史放大器);无 `addJavascriptInterface`;`shouldOverrideUrlLoading` 白名单只放行 https;远程调试仅 debug 构建开启;targetSdk 34 下 cleartext 默认禁用、`allowFileAccess` 默认 false,与代码意图一致。
- **前端无实际 XSS 面**:所有来自 ipwho.is / ip.sb / Worker 的动态数据一律 `textContent` 渲染(app.js:243-271, 586-592);`innerHTML` 仅用于静态模板与数字插值(`external.length`);`fetchT` 统一带超时 + AbortController(app.js:21-27),弱网/IPv6 黑洞不会永久挂起。
- **工程细节用心**:拖拽排序收敛到 rAF、带滞回带与边缘自动滚动(app.js:744-818);瓦片源 6 秒失败自动回退高德(map.html:67-80);GCJ-02 纠偏只作用于境内坐标(map.html:31-54);`?v=13` 缓存击穿、模块顺序带版本号的 localStorage key。
- **CI 发布步骤 pin 到 commit SHA 并注释了动机**(build.yml:58),优于姊妹项目。
- 签名固定(仓库内 keystore),各版本可覆盖安装——与"个人工具"定位自洽。

**缺点**

- **CI 用系统 `gradle` 而非项目自带 wrapper**,构建可复现性依赖 runner 预装版本,存在未来构建中断风险。
- **iframe 定位存在一个异步时序 bug**:`mapPending` 标志从未置 true,地图页未加载完时 `postMessage` 会静默丢失。
- `LOAD_CACHE_ELSE_NETWORK` 全局缓存优先,与"实时检测"语义冲突。
- keystore 与密码入库是**知情决定**,仍需写明风险边界与缓解措施。

---

## 二、分级发现

> 格式:文件:行 | 问题 | 影响 | 修复建议

### P0 / P1(无)

- keystore+密码入库(build.yml:30-35 硬编码 `ip123detector`;`keystore/ipdetector.keystore` 被跟踪):这是 README 明示的知情决定("个人工具,密码随仓库公开"),**不计为 P1**,风险与缓解见 P2-4。核心判断依据:该应用无敏感数据、无 JS 桥、签名密钥仅用于这一个应用;真正损失是"任何人可签出同签名 APK,用户无法靠签名辨别真伪"。

### P2(4 项)

1. **app.js:311, 320-343, 347-351 | `mapPending` 死标志:iframe 未加载完时定位消息静默丢失**
   - 问题:app.js:347 启动即预载 `map.html`(无坐标参数);若 `renderMap()` 在 iframe `load` 之前执行,`postIpToMap()` 把消息发给还没挂监听器的窗口(try/catch 吞掉),而 `mapPending` 只在 load 回调里被**读取**,全文件没有任何置 `true` 的语句,load 后不会补发。
   - 影响:冷启动/低端设备上,首次检测完成后地图停在默认北京视图、无标记,直到用户切瓦片源或重新检测。典型异步时序 bug。
   - 建议(一行修复):`postIpToMap()` 开头加 `if (!mapReady) { mapPending = true; return; }`;或干脆在 load 回调里无条件用 `lastWgs` 重放(去掉 mapPending)。

2. **MainActivity.java:34 | `LOAD_CACHE_ELSE_NETWORK` 使检测类请求可能读到陈旧缓存**
   - 问题:该模式对**所有** HTTP 资源"有缓存就用,过期也用",包括 ipwho.is/ip.sb 归属地、`PURITY_PROXY` 纯净度、DoH 探测的响应;它同样作用于 fetch/XHR 层。代码里 `app.js?v=13` 这种手工缓存击穿,正是该模式副作用的症状。
   - 影响:切换 IP 查询/重新检测时可能显示上一次的结果,与"实时检测"的产品语义冲突,且难复现难排查。
   - 建议:改回 `LOAD_DEFAULT`,只对地图瓦片受益于缓存的需求由服务端缓存头决定;API 请求 URL 追加 `&_=${Date.now()}` 主动击穿。当前"断网也能显示上次地图"的收益,用 `LOAD_DEFAULT` + 瓦片本身的缓存头大多也能保留。

3. **.github/workflows/build.yml:38 | CI 用系统 `gradle` 而非项目 wrapper**
   - 问题:项目内已有 wrapper(gradle-8.7,与 AGP 8.5.2 匹配),CI 却执行裸 `gradle assembleRelease`,依赖 ubuntu runner 预装的 Gradle 版本(随镜像漂移;Gradle 9.x 与 AGP 8.5 不兼容)。
   - 影响:某天 runner 镜像升级后 CI 会突然挂掉;本地(CI 外)与 CI 的构建不可复现,签名 APK 与本地产物可能存在构建差异。
   - 建议:改 `./gradlew assembleRelease --no-daemon --stacktrace`(edgetunnel-updater 项目已是正确示范)。

4. **build.yml:30-35 + keystore/ipdetector.keystore(tracked)| 签名密钥与密码公开入库(知情接受,需边界管理)**
   - 问题/影响:任何人都能用同一签名身份构建"官方同签名"的 APK,并覆盖安装到用户设备;用户侧无法通过签名校验区分官方与第三方版本。决定本身合理(换来各版本覆盖安装 + CI 无需 Secrets),但要清楚边界。
   - 建议缓解:README 已声明"签名固定",建议再加一句"**官方只通过本仓库 Releases 分发**";该 keystore 永不复用于其他应用;若未来应用加入敏感能力(JS 桥、账号数据),先轮换密钥并迁移到 GitHub Secrets。

### P3(9 项)

5. **MainActivity.java:60-67 | WebView 生命周期与过时 API**
   - 未在 `onDestroy` 调用 `webView.destroy()`(Activity 销毁时 WebView 与其关联资源不及时释放);`onBackPressed()` 自 targetSdk 33 起标记过时。影响:单 Activity 应用中泄漏影响有限,属规范性问题。建议:`onDestroy` 中 `webView.destroy()`;迁移到 `OnBackPressedDispatcher`(`androidx.activity` 已随 appcompat 1.6.1 可用),为将来启用 predictive back 铺路。

6. **map.html:108-122 + app.js:325-328, 358 | postMessage 双方都不校验 origin**
   - map.html 的 `message` 监听不检查 `ev.origin`,宿主用 `targetOrigin: '*'` 发送。当前 iframe 只加载本站虚拟域内容,风险极低;但这层契约一旦放松(如地图页改由远端加载)就变成注入入口。建议:`ev.origin === 'https://appassets.androidplatform.net'` 校验 + 宿主用具体 origin,并校验消息 `type` 白名单(已做)与数值范围(lat/lon 已 isFinite,建议再加 ±90/±180)。

7. **map.html:87, 117, 130 | `bindPopup(lastLabel)` 以 HTML 渲染字符串(潜在注入面)**
   - Leaflet popup 传字符串会按 HTML 插入。当前 `label` 全部由宿主用数字拼出(URL 参数也经 `encodeURIComponent`),安全;但这是把"输入必须可信"隐式埋在了协议里。建议改为传 DOM 节点(`const el = document.createElement('div'); el.textContent = lastLabel; bindPopup(el)`)或对字符串做转义,一劳永逸。

8. **app.js:29-41 + style.css:105-121 | 死代码:纯净度独立卡片并入 Hero 后的遗留**
   - `initGradient()` 查找的 `.score-ring` 在 index.html 中已不存在,函数永远空转;`.score-row/.score-ring/.ring-*/.metrics` 等一组样式(约 18 行)同样无消费方。建议删除,减小下一个维护者的阅读噪音。

9. **app/build.gradle:18 | `new File("keystore.properties")` 相对路径依赖工作目录**
   - 从非项目根目录执行 `gradle -p ...` 或 IDE 变体构建时该文件找不到,release 构建报出难懂的 "Keystore file not set for signing config release"。CI 恰好从 workspace 根执行所以没踩到。建议改 `rootProject.file("keystore.properties")`(文件内 `storeFile` 已是 `rootProject.file(...)`,不一致更显得像疏漏)。

10. **app.js:394-464 | `detect()` 与 `doLookup()` 并发竞态,无请求令牌**
    - 两次查询并行时,先发出但后返回的 `loadForIp` 会覆盖新查询的结果(共享 `state` 与加载遮罩)。触发条件是"快速连续操作+慢网",概率低。建议加自增 `requestId`,渲染前比对是否仍是最新请求。

11. **app.js:128 | 第三方纯净度 Worker 的隐私说明可以更靠前**
    - 所有查询(含"查任意 IP"输入的目标 IP)都会发往硬编码的 `ipdetector-purity.1161467182.workers.dev`。README 有提及服务端判定,但用户在 App 内不可见。建议在"查任意 IP"卡片 hint 中加一句"查询目标会发送至纯净度服务",并给 Worker 地址一个可配置项(至少是常量集中管理,便于未来更换)。

12. **build.yml:16, 20 | action pin 不一致**
    - 发布步骤 pin 了 SHA,`actions/checkout@v4`、`actions/setup-java@v4`、`gradle/actions/setup-gradle@v4` 未 pin。建议统一 pin(与本项目自己在 build.yml:58 注明的威胁模型一致)。

13. **仓库卫生 | `__release/app-release.apk` 未跟踪二进制放在仓库根**
    - 容易被 `git add -A` 误提交。建议 `.gitignore` 增加 `__release/`,产物统一走 CI artifact/Releases。另:app/build.gradle:33 `proguardFiles` 在 `minifyEnabled false` 下是死配置,删除或开启 minify 时再留(当前全是反射安全的代码,开启 minify 收益很小)。

---

## 三、架构建议(3 条)

1. **构建可复现优先:** wrapper 化 CI + 全量 action pin SHA。这个项目已经有签名固定这一半,补上"构建工具固定"另一半,发布链路就完全确定化了。
2. **前端模块化拆分:** app.js 已 830 行,IP 获取/纯净度/WebRTC/DNS/拖拽排序五块职责清晰但耦合在一个文件、共享全局 `state`。现代 WebView 完整支持 `<script type="module">`,无构建工具即可按 feature 拆成 5 个 ES module,`state` 显式传递,为后续加功能(如历史记录)减负。
3. **宿主↔iframe 通信协议文档化:** 把 `set-ip`/`set-src` 消息结构、origin 校验、label 的"纯文本承诺"写成 map.html 顶部的一段注释契约(或常量文件)。目前这些约定只存在于两个文件的实现细节里,是未来最容易被无意破坏的边界。

---

## 四、快速见效清单

1. `postIpToMap` 加一行 `if (!mapReady) { mapPending = true; return; }`——修掉地图不定位的时序 bug(P2-1)。
2. build.yml:38 改 `./gradlew assembleRelease --no-daemon --stacktrace`(P2-3)。
3. `LOAD_CACHE_ELSE_NETWORK` → `LOAD_DEFAULT`,API URL 加时间戳参数(P2-2)。
4. map.html 的 message 监听加 origin 校验;`bindPopup` 改传 textContent 的 DOM 节点(P3-6/7)。
5. `onDestroy` 中 `webView.destroy()`(P3-5)。
6. 删除 `initGradient` 与 `.score-*` 死代码(P3-8);`.gitignore` 加 `__release/`(P3-13)。
7. app/build.gradle:18 改 `rootProject.file("keystore.properties")`(P3-9)。
