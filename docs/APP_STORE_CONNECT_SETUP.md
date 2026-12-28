# App Store Connect 后台商品与密钥配置指南

本文档记录如何在 App Store Connect、Apple Developer 后台与 Cloudflare 配置 **AI 会员**（适用 SVG / CDR / VSDX / 电路图 / CAD 2D / CAD 3D 全部应用）。

---

## 一、确保 iOS 与 macOS 启用 Universal Purchase（共享 50 次/天额度的前提）

1. 在 Xcode 中确认该应用的 **iOS** 和 **macOS** 两个 Target 使用**完全相同的 Bundle ID** 和 **Team ID (`2R74CQ6MD7`)**：
   - SVG Viewer Editor：`cloud.iothub.vectorviewereditor`
   - CDR Viewer Editor：`cloud.iothub.cdrviewereditor`
   - Visio VSDX Editor：`cloud.iothub.visioeditor`
   - PCB & Circuit EDA：`cloud.iothub.pcbeda`
   - CAD 2D / DWG Editor：`cloud.iothub.dwgviewereditor`
   - CAD 3D Parametric Editor：`cloud.iothub.cad3deditor`
2. 在 App Store Connect 中，iOS 和 macOS 版本必须挂载在**同一个 App 记录**下（左侧点击 `+ 添加平台` → 选择 `macOS`）。
3. 这样同一 Apple ID 在 iPhone、iPad 或 Mac 上购买订阅后，苹果会为所有平台返回**同一个 `originalTransactionId`**，Worker 自动共享每天 **50 次**总额度，不会出现 iOS 50 次 + macOS 50 次 = 100 次。

---

## 二、在 App Store Connect 创建 AI 会员订阅商品

进入对应 App → **变现（Monetization）→ 订阅（Subscriptions）**：

### 1. 创建订阅群组（Subscription Group）
- **参考名称**：`AI Membership`
- **本地化显示名称**：
  - 简体中文：`AI 会员`
  - English (U.S.)：`AI Membership`

### 2. 在该群组下创建两个自动续订订阅

#### 商品 A：按月 AI 会员（US\$2.99 / 月）
- **参考名称**：`AI Membership Monthly`
- **产品 ID（必须与 `src/apps.rs` 一致）**：
  - SVG：`cloud.iothub.vectorviewereditor.ai.monthly`
  - CDR：`cloud.iothub.cdrviewereditor.ai.monthly`
  - VSDX：`cloud.iothub.visioeditor.ai.monthly`
  - Circuit：`cloud.iothub.pcbeda.ai.monthly`
  - CAD 2D：`cloud.iothub.dwgviewereditor.ai.monthly`
  - CAD 3D：`cloud.iothub.cad3deditor.ai.monthly`
- **订阅期限**：`1 个月`
- **订阅价格**：选择基准国家/地区 **美国** → **US\$2.99**（其他地区使用苹果自动汇率）
- **App Store 本地化信息**：
  - 简体中文显示名称：`AI 会员（按月）`
  - 简体中文描述：`解锁内置 AI 智能矢量生成与编辑，每日 50 次高速额度（iOS 与 macOS 共享）。`
  - English Display Name：`AI Membership (Monthly)`
  - English Description：`Unlock built-in AI vector generation and editing with 50 daily requests shared across iOS and macOS.`

#### 商品 B：按年 AI 会员（US\$24.99 / 年）
- **参考名称**：`AI Membership Yearly`
- **产品 ID（必须与 `src/apps.rs` 一致）**：`<bundleId>.ai.yearly`
- **订阅期限**：`1 年`
- **订阅价格**：基准国家/地区 **美国** → **US\$24.99**
- **App Store 本地化信息**：
  - 简体中文显示名称：`AI 会员（按年）`
  - 简体中文描述：`年付更优惠，解锁内置 AI 智能矢量生成与编辑，每日 50 次高速额度（iOS 与 macOS 共享）。`
  - English Display Name：`AI Membership (Yearly)`
  - English Description：`Best value. Unlock built-in AI vector generation and editing with 50 daily requests shared across iOS and macOS.`

### 3. 排序与审核信息
- 在订阅群组内将 **按年（Yearly）** 排在第 1 级，**按月（Monthly）** 排在第 2 级（方便用户无缝升降级）。
- 每个商品上传一张应用内 AI 会员购买页截图作为 **审核信息（Review Information）**。
- 提交新版本审核时，务必在版本页底部 **App 内购买项目和订阅** 栏勾选这两个商品一起提交审核（首次订阅必须随 App 版本一起审核）。

---

## 三、生成 App Store Server API 密钥（用于退款/撤销自动复核）

> 该密钥是 **团队级通用密钥**，创建一次即可服务 AppsCli 下全部 6 个应用！

1. 登录 App Store Connect → **用户和访问（Users and Access）→ 整合（Integrations）→ App 内购买项目（In-App Purchase）**。
2. 点击 `+` 生成新密钥：
   - 名称：`AppsCli AI Gateway`
3. 生成后记录 3 项信息：
   - **Issuer ID**（页面顶部 UUID） → 填入 GitHub Secret `APPLE_IAP_ISSUER_ID`
   - **Key ID**（10 位字符） → 填入 GitHub Secret `APPLE_IAP_KEY_ID`
   - 点击 **下载 API 密钥** 获得 `SubscriptionKey_XXXXXXXXXX.p8`（仅可下载一次，请妥善备份！）→ 将文件全文填入 GitHub Secret `APPLE_IAP_PRIVATE_KEY_PEM`
4. 填完并在 GitHub Actions 部署成功后，将 `wrangler.toml` 中 `APPLE_SERVER_API_REQUIRED = "true"` 提交即可强制开启退款复核。

---

## 三（续）、生成 Apple DeviceCheck 密钥（用于每台物理设备终身 3 次免费体验）

> 注意：**DeviceCheck 密钥在 Apple Developer Portal 生成**（与上面的 App Store Connect IAP 密钥不同），同样是团队级通用密钥，创建一次即可服务全部 6 个应用！

1. 登录 [Apple Developer Portal](https://developer.apple.com/account/resources/authkeys/list) → **Certificates, Identifiers & Profiles → Keys**。
2. 点击 `+` 创建新密钥：
   - Key Name：`AppsCli DeviceCheck`
   - 勾选 **DeviceCheck** → Continue → Register。
3. 记录以下 2 项信息并填入 GitHub Secrets：
   - **Key ID**（10 位字符） → 填入 `APPLE_DEVICECHECK_KEY_ID`
   - 点击 **Download** 获得 `AuthKey_XXXXXXXXXX.p8` → 将文件完整内容填入 `APPLE_DEVICECHECK_PRIVATE_KEY_PEM`
   - （JWT 中的 `iss` 会自动读取 `wrangler.toml` 中的 `APPLE_TEAM_ID = "2R74CQ6MD7"`）

---

## 四、Xcode 权限检查（In-App Purchase & App Attest）

1. 在 Xcode 中打开 `ios/Runner.xcworkspace` 和 `macos/Runner.xcworkspace`：
   - **Signing & Capabilities** 确认已勾选 **In-App Purchase**（StoreKit 2 必需）。
   - iOS 无需额外勾选 App Attest Entitlement 即可使用 `DCAppAttestService`（Apple Developer 账号已默认支持，发布证书签名的 Production 包会自动签发 `appattest` 生产 AAGUID）。
2. 在 App Store Connect → **App 隐私（App Privacy）** 中声明：
   - **购买项目（Purchases）**：用于 App 功能（不关联身份、不用于追踪）。
   - **用户内容（User Content）**：仅在用户主动使用 AI 生成时发送提示词用于生成结果，不用于追踪。

---

## 五、Cloudflare 一次性初始化步骤

1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/)：
   - 左侧 **Storage & Databases → D1 SQL Database → Create**，名称填 `appscli-ai-gateway-db`，记下 **Database ID**。
   - 右上角 **My Profile → API Tokens → Create Token**，使用 `Edit Cloudflare Workers` 模板，并额外添加 `Account → D1 → Edit` 权限。
2. 在 GitHub 仓库 `https://github.com/AppsCli/ai-gateway-worker` → `Settings → Secrets and variables → Actions` 填入 README 中列出的全部 Secrets。
3. （推荐）在 Cloudflare 绑定的自定义域名下（如 `ai.iothub.cloud`）为 Worker 绑定 Custom Domain，并在 Cloudflare Security → WAF 中启用 1 条免费 IP 限流规则（例如单 IP 每 10 秒超过 20 次返回 429）。
4. 将客户端构建时的 `--dart-define=AI_GATEWAY_BASE_URL=https://ai.iothub.cloud`（或代码默认域名）指向你的 Worker 域名即可。

---

## 六、提审备注模板（App Review Notes）

> Built-in AI generation on iOS, iPadOS, and macOS is unlocked exclusively through Apple Auto-Renewable In-App Purchases (AI Membership Monthly / Yearly, shared across iOS and macOS with a 50 requests/day quota). No third-party API keys or external payment mechanisms are present on Apple platforms. Sandbox subscriptions are supported by our backend for App Review testing.
