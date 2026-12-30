# AppsCli 多应用统一 AI 网关 — 设计与安全规划文档

本文档供 AppsCli 旗下全部设计/工程类应用（**SVG / CDR / VSDX / 电路图 / CAD 2D / CAD 3D**）共享参考。

---

## 1. 业务与平台定位

- **Apple 平台（iOS / iPadOS / macOS）**：
  - 全部本地查看、编辑、导入、导出、保存、本地 MCP 能力保持**永久免费、无广告**。
  - **禁止出现任何第三方 API Key 输入框**（严格符合 Apple App Store Review **Guideline 3.1.1**）。
  - 内置 AI 绘图/建模功能仅通过 **Apple StoreKit 2 自动续订订阅**解锁：
    - 月会员：**US\$2.99 / 月**
    - 年会员：**US\$24.99 / 年**
    - 额度：**50 次 / 自然日（UTC），同一 Apple ID 下 iPhone + iPad + macOS 共享**。
- **非 Apple 平台（Android / Windows / Linux / Web）**：
  - 当前继续保留 BYOK（用户自填 API Key）方案不变；未来如需接入本网关，可扩展 Google Play Purchase Token 验证端点。

---

## 2. 零自建会员数据库的可信鉴权流

本系统**不维护任何用户账号表、手机号/邮箱或订单库**；苹果即权威会员中心，D1 仅保存匿名哈希配额计数、硬件公钥与退款状态短期缓存。

### 2.1 首次设备硬件注册（Apple App Attest）

1. 客户端（iOS 14+ / macOS 14+）调用 `DCAppAttestService.generateKey()` 在 Secure Enclave 生成不可导出 P-256 密钥，得到 `keyId`。
2. `GET /v1/auth/challenge?purpose=attest` 获取一次性 `challenge`（存 D1 `auth_challenges`，5 分钟过期，用后即删）。
3. 客户端调用 `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))` 得到 CBOR `attestationObject`。
4. `POST /v1/auth/attest` 提交 `{ app_id, key_id, challenge, attestation_object }`。
5. Worker 验证：
   - 消费一次性 `challenge`；
   - 解析 CBOR `attestationObject`（`fmt == "apple-appattest"`）；
   - 通过 Web Crypto (`SubtleCrypto`) 逐级验证 `attStmt.x5c` 直到编译期内置的 **Apple App Attestation Root CA**（P-384）；
   - 验证叶子证书扩展 OID `1.2.840.113635.100.8.2` 等于 `SHA256(authData || SHA256(challenge))`；
   - 验证 `authData.rpIdHash == SHA256("2R74CQ6MD7." + bundleId)`、`signCount == 0`、`keyId == credentialId == SHA256(pubKey)`；
   - 将 `(key_id, bundle_id, public_key_uncomp, sign_count=0)` 写入 D1 `app_attest_keys`。

### 2.2 会员凭证换票（StoreKit 2 JWS + App Store Server API + App Attest Assertion）

1. 客户端通过 StoreKit 2 `Transaction.currentEntitlements` 读取当前有效 AI 会员的原始 `jwsRepresentation` 字符串。
2. 客户端向 `GET /v1/auth/challenge?purpose=exchange` 申请一次性 `challenge`。
3. （若支持 App Attest）客户端对 `SHA256("<challenge>:<app_id>:<sub_hash>")` 生成硬件断言 `assertion`。
4. 客户端调用 `POST /v1/auth/exchange` 提交 `{ app_id, jws, key_id?, challenge?, assertion? }`。
5. Worker 执行四重验证：
   - **StoreKit 2 JWS 离线验签**：验证 `x5c` 链末端精确匹配编译期内置的 **Apple Root CA - G3**（P-384），验证每级证书有效期与签名（Web Crypto `< 0.2ms`），验证 ES256 签名；
   - **业务字段强校验**：`bundleId` 与 `app_id` 精确匹配、`productId` 属于该 App 的 AI 会员、`revocationDate == null`、`expiresDate > now`、`signedDate` 未超 7 天；
   - **App Store Server API 退款复核**：查询 D1 `sub_status_cache`（有效缓存 6 小时 / 失效缓存 24 小时），未命中时用 `.p8` 私钥签发 ES256 JWT 调用苹果 `GET /inApps/v1/subscriptions/{originalTransactionId}`，若状态为 `REVOKED(5)` / `EXPIRED(2)` / `BILLING_RETRY(3)` 则返回 `403 subscription_revoked`；
   - **App Attest 断言验证**：验证 `rpIdHash`、`signCount > stored_sign_count`（严格递增防重放）及 Secure Enclave P-256 签名，并更新 D1 `sign_count`。
6. 验证全部通过后，Worker 签发 **15 分钟短效 HMAC-SHA256 Session Token** 并返回当前共享剩余额度。

### 2.3 iOS + macOS 共享 50 次/天额度机制（防双倍白嫖）

```
sub_hash = SHA256(app_id + ":" + originalTransactionId)
```

- 在 App Store Connect 启用 **Universal Purchase（通用购买）** 后，同一 Apple ID 在 iPhone、iPad、Mac 上共享同一个 `bundleId` 和同一个 `originalTransactionId`。
- D1 `daily_quota` 以 `(sub_hash, utc_day)` 为复合主键，扣减采用单条原子条件 SQL：
  ```sql
  INSERT INTO daily_quota (...) VALUES (...)
  ON CONFLICT(sub_hash, utc_day) DO UPDATE SET req_count = req_count + 1 ...
  WHERE daily_quota.req_count < :daily_limit
    AND (minute_bucket != :cur_minute OR minute_count < :rpm_limit)
  ```
- 即使 iPhone 和 Mac 同一毫秒并发点击，原子 `WHERE` 条件也会保证当天总次数严格 ≤ 50 次，绝不会变成 100 次。
- **Sandbox 审核保护**：苹果审核员使用 Sandbox 账号测正式包时，Worker 放行 `environment == "Sandbox"`，自动限制为 **200 次/天**、强制走 `chat` 模型（转发上游省略 `max_tokens`，由上游模型决定输出上限），既确保充分测试与过审又防止无限刷沙盒。
- **旧版 macOS (< 14) / 模拟器降级**：默认 `APP_ATTEST_MODE = "preferred"`，未携带 App Attest 断言的正式订阅自动限制为 `DAILY_QUOTA_UNATTESTED_PROD = 25` 次/天（待全量设备支持后可在 `wrangler.toml` 一键切为 `"strict"`）。

### 2.4 每台物理设备终身 3 次免费体验（Apple DeviceCheck 2-bit 硬件防薅）

为了让未订阅用户在绑卡之前就能体验内置 AI，同时彻底防止“卸载重装无限白嫖”和脚本刷量，Worker 实现了基于 **Apple DeviceCheck 2-bit 硬件位**的终身 3 次体验机制：

- **2-bit 状态编码**（存在苹果服务器，绑定物理设备，**卸载重装甚至恢复出厂设置都不会清零**）：
  - `(bit1=0, bit0=0)` → 已用 0 次，剩余 **3 次**
  - `(bit1=0, bit0=1)` → 已用 1 次，剩余 **2 次**
  - `(bit1=1, bit0=0)` → 已用 2 次，剩余 **1 次**
  - `(bit1=1, bit0=1)` → 已用 3 次，剩余 **0 次**（永久用完，返回 `402 trial_exhausted`，客户端弹出 AI 会员订阅页）
- **四重防刷叠加**：
  1. Apple DeviceCheck 2-bit 硬件位先扣减再转发上游（并发请求无法双花）；
  2. 叠加 App Attest 断言校验，阻断非正版包/脱机脚本；
  3. 免费试用锁定低成本模型（`deepseek-chat` / `*_TRIAL_MODEL`），单轮 Prompt ≤ 100 万字、上下文 ≤ 4MB（超限自动按 UTF-8 字符边界截断），转发上游省略 `max_tokens`；
  4. D1 叠加 `GLOBAL_DAILY_TRIAL_CAP = 300`（全站单日总成本硬封顶 < \$0.8/天）与 `TRIAL_IP_DAILY_CAP = 10`（防局域网机房群控）。

---

## 3. 防滥用与成本兜底核算

### 3.1 禁止通用代理（Prompt Firewall）
- 客户端**不能**指定 `system` prompt、`model` 名称或 `max_tokens`。
- Worker 按会话中的 `app_id` 强制注入服务端 System Prompt，自动剥离历史消息中的 `system`/`tool` 角色，限制 prompt ≤ 100 万字、context ≤ 4MB、历史最多保留 50 轮（每轮 ≤ 100 万字），转发上游时不额外限制 `max_tokens`。

### 3.2 成本核算（DeepSeek 定价基准）
- 订阅收入：
  - 月会员 \$2.99 × 85%（Apple 小微开发者 15% 抽成）= **\$2.54 / 月**
  - 年会员 \$24.99 × 85% / 12 = **\$1.77 / 月**
- 单次典型生成成本（`deepseek-chat`，约 2k 输入 + 3k 输出）：约 **\$0.0038 / 次**。
- 实际平均月消耗（普通用户月均 40~120 次）：**\$0.15 ~ \$0.45 / 月**（毛利率 > 75%）。
- 极端兜底：
  - D1 每订阅每天 50 次硬上限 + 每分钟 6 次突发限流；
  - Worker 全局 `GLOBAL_DAILY_TOKEN_CAP` 熔断开关（默认 10 亿 Token/天）；
  - DeepSeek 控制台设置月度消费硬上限。

### 3.3 Cloudflare 免费版资源预算
- **CPU 时间**：Web Crypto 原生验签 `< 0.2ms`，HMAC 鉴权 `< 0.02ms`，SSE 流式转发属于 I/O 等待不计 CPU，稳定远低于 **10 ms/请求** 免费上限。
- **脚本体积**：Rust Release + `opt-level = "z"` + LTO 约 300~500 KB（上限 3 MB）。
- **D1 写入**：每用户每天最多 ~52 次写入，免费版 100,000 次写/天可支撑约 **1,900 名日活重度会员**（总请求上限 100,000 次/天）。

---

## 4. 其他应用接入规范（CDR / VSDX / 电路图 / CAD 2D & 3D）

每个新应用只需 4 步即可复用本网关：
1. 在 `src/apps.rs` 确认或新增该应用的 `AppSpec`（`app_id`、`bundle_id`、`monthly_product_id`、`yearly_product_id`、`system_prompt`）。
2. 复制 iOS/macOS 原生 `AppleAiStoreBridge.swift`（约 220 行，直接支持 StoreKit 2 + `DCAppAttestService`，零第三方 Pod）。
3. 客户端按顺序调用：
   - 首次启动：`GET /v1/auth/challenge?purpose=attest` → `DCAppAttestService.attestKey` → `POST /v1/auth/attest`（本地持久化已注册的 `keyId`）。
   - 会话过期或启动时：`GET /v1/auth/challenge?purpose=exchange` → `POST /v1/auth/exchange`（携带 StoreKit 2 `jws` + App Attest `assertion`）获取短效 `token` 与 `quota`。
   - 发起生成：`POST /v1/ai/generate`（`Authorization: Bearer <token>`），读取返回 JSON 或 SSE 流，并从响应头 `X-AI-Quota-Remaining` 更新 UI 剩余次数。
4. 在 App Store Connect 按 [APP_STORE_CONNECT_SETUP.md](./APP_STORE_CONNECT_SETUP.md) 创建对应的 Universal Purchase 订阅商品即可上线。
