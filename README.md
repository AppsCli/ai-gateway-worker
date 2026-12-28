# AppsCli AI Gateway (`ai-gateway-worker`)

基于 **Cloudflare Workers 免费版 + Rust (`worker-rs`, WASM) + Cloudflare D1 免费版** 的多应用统一 AI 网关。

无需自建会员数据库与账号体系，直接基于 **Apple StoreKit 2 签名 JWS + Apple App Attest 硬件证明 + Apple App Store Server API 退款复核** 实现防破解、防倒卖、防退款白嫖，并让 **同一订阅在 iPhone / iPad / macOS 间共享每日 50 次额度**。

## 支持的应用矩阵

| `app_id` | 应用名称 | Apple `bundleId` (Universal Purchase) | 按月商品 ID (\$2.99/月) | 按年商品 ID (\$24.99/年) | 每日共享额度 |
|---|---|---|---|---|---|
| `svg` | SVG Viewer Editor | `cloud.iothub.vectorviewereditor` | `cloud.iothub.vectorviewereditor.ai.monthly` | `cloud.iothub.vectorviewereditor.ai.yearly` | 50 次/天 |
| `cdr` | CDR Viewer Editor | `cloud.iothub.cdrviewereditor` | `cloud.iothub.cdrviewereditor.ai.monthly` | `cloud.iothub.cdrviewereditor.ai.yearly` | 50 次/天 |
| `vsdx` | Visio VSDX Editor | `cloud.iothub.visioeditor` | `cloud.iothub.visioeditor.ai.monthly` | `cloud.iothub.visioeditor.ai.yearly` | 50 次/天 |
| `circuit` | PCB & Circuit EDA | `cloud.iothub.pcbeda` | `cloud.iothub.pcbeda.ai.monthly` | `cloud.iothub.pcbeda.ai.yearly` | 50 次/天 |
| `cad2d` | CAD Viewer Editor (2D & 3D 共享) | `cloud.iothub.dwgviewereditor` | `cloud.iothub.dwgviewereditor.ai.monthly` | `cloud.iothub.dwgviewereditor.ai.yearly` | 50 次/天（2D+3D 共享） |
| `cad3d` | CAD 3D Parametric Editor | `cloud.iothub.cad3deditor` | `cloud.iothub.cad3deditor.ai.monthly` | `cloud.iothub.cad3deditor.ai.yearly` | 50 次/天 |

> **如何保证 iOS + macOS 共享 50 次而不是 100 次？**
> 每个应用在 App Store Connect 启用 **Universal Purchase（通用购买）** 并使用同一个 `bundleId`。同一 Apple ID 在 iPhone、iPad、Mac 上取到的 StoreKit 2 `originalTransactionId` 完全一致；Worker 以 `sha256(app_id + ":" + originalTransactionId)` 作为 D1 原子计数主键，因此所有苹果设备共用同一份 50 次/天额度。

---

## GitHub Actions 自动部署配置（必须填写的 Secrets）

在 GitHub 仓库 `Settings → Secrets and variables → Actions → Repository secrets` 中配置以下变量，推送到 `main` 分支即自动执行 `cargo test` → D1 建表迁移 → 编译部署 Worker → 同步 Secrets：

| GitHub Secret 名称 | 是否必填 | 说明与获取方式 |
|---|---|---|
| `CLOUDFLARE_API_TOKEN` | **必填** | Cloudflare Dashboard → My Profile → API Tokens → Create Token（使用 **Edit Cloudflare Workers** 模板，并补充 **Account → D1 → Edit** 权限） |
| `CLOUDFLARE_ACCOUNT_ID` | **必填** | Cloudflare Dashboard 右侧栏或任意域名概览页的 **Account ID** |
| `CLOUDFLARE_D1_DATABASE_ID` | **必填** | Cloudflare Dashboard → Storage & Databases → D1 → 创建名为 `appscli-ai-gateway-db` 的数据库后复制其 UUID |
| `DEEPSEEK_API_KEY` | **必填** | DeepSeek 开放平台 API Key（建议在 DeepSeek 控制台同时开启月度消费硬上限） |
| `SESSION_HMAC_SECRET` | **必填** | 至少 32 字节的随机字符串，用于签发 15 分钟短效会话 Token（可执行 `openssl rand -hex 32` 生成） |
| `APPLE_IAP_KEY_ID` | **推荐必填** | App Store Connect → 用户和访问 → 整合 → App 内购买项目 → 创建密钥后得到的 10 位 **Key ID**（用于防退款白嫖） |
| `APPLE_IAP_ISSUER_ID` | **推荐必填** | 同页面顶部显示的 **Issuer ID**（UUID 格式） |
| `APPLE_IAP_PRIVATE_KEY_PEM` | **推荐必填** | 下载的 `SubscriptionKey_XXXXXXXXXX.p8` 文件**完整内容**（包含 `-----BEGIN PRIVATE KEY-----` 与 `-----END PRIVATE KEY-----`） |
| `APPLE_DEVICECHECK_KEY_ID` | **免费试用必填** | Apple Developer Portal → Keys → 创建勾选 **DeviceCheck** 的密钥后得到的 10 位 **Key ID**（用于每台物理设备终身 3 次免费试用） |
| `APPLE_DEVICECHECK_PRIVATE_KEY_PEM` | **免费试用必填** | 上述 DeviceCheck 密钥下载的 `AuthKey_XXXXXXXXXX.p8` 文件**完整内容**（与 `APPLE_IAP_*` 不是同一个密钥） |
| `FALLBACK_API_KEY` | 可选 | 备用 OpenAI 兼容上游 API Key（配合 `wrangler.toml` 中的 `FALLBACK_BASE_URL` / `FALLBACK_MODEL`，主通道 5xx/429 时自动故障转移） |
| `CAD2D_API_KEY` / `CAD3D_API_KEY` | 可选 | 仅当未来希望 CAD 2D 或 CAD 3D 切换到与 DeepSeek 不同的上游服务商时配置（配合 `wrangler.toml` 中的 `CAD2D_*` / `CAD3D_*`；留空时 2D 与 3D 默认复用同一 `DEEPSEEK_*` 模型） |

> 填完 `APPLE_IAP_*` 三个密钥后，建议把 `wrangler.toml` 中的 `APPLE_SERVER_API_REQUIRED` 改为 `"true"`，确保每次退款复核强生效。

---

## API 协议速览

| 路径 | 方法 | 说明 |
|---|---|---|
| `/health` | `GET` | 健康检查，返回已注册的 `app_id` 列表 |
| `/v1/auth/challenge?purpose=attest\|exchange` | `GET` | 获取 5 分钟有效的一次性随机 Nonce（防重放） |
| `/v1/auth/attest` | `POST` | 注册 Apple App Attest 硬件公钥（校验 `Apple App Attestation Root CA` 证书链 + Nonce + `TeamID.BundleID`） |
| `/v1/auth/exchange` | `POST` | 提交 StoreKit 2 `jwsRepresentation`（+ App Attest 断言）→ 验签 `Apple Root CA - G3` + 复核 Apple Server API 退款状态 → 返回 15 分钟短效 Bearer Token 及今日剩余共享额度 |
| `/v1/ai/quota` | `GET` | 查询当前订阅今日剩余共享额度（不扣次数） |
| `/v1/ai/generate` | `POST` | 受限任务生成接口（`task`: `generate`/`edit`/`repair`，支持 SSE 流式返回），响应头携带 `X-AI-Quota-Limit` / `X-AI-Quota-Used` / `X-AI-Quota-Remaining` |
| `/v1/ai/cad/2d/generate` | `POST` | CAD Viewer Editor 专用 **2D** 会员生成接口（与 3D 共享同一会员与每日 50 次额度，后端可通过 `CAD2D_*` 独立指定模型） |
| `/v1/ai/cad/3d/generate` | `POST` | CAD Viewer Editor 专用 **3D** 会员生成接口（与 2D 共享同一会员与每日 50 次额度，后端可通过 `CAD3D_*` 独立升级更强 3D 模型，旧客户端无需发版） |
| `/v1/ai/trial/status` | `POST` | 查询当前 Apple 物理设备 DeviceCheck 2-bit 终身免费试用剩余次数（0~3，不扣次数） |
| `/v1/ai/trial` | `POST` | 执行 1 次终身免费试用（共 3 次，基于 Apple DeviceCheck 2-bit 硬件位防卸载重装 + App Attest + 每日全站/单 IP 熔断），响应头携带 `X-AI-Trial-Limit` / `X-AI-Trial-Used` / `X-AI-Trial-Remaining` |
| `/v1/ai/cad/2d/trial` | `POST` | CAD Viewer Editor 专用 **2D** 免费试用接口（与 3D 共享同一组 DeviceCheck 终身 3 次硬件计数，可由 `CAD2D_TRIAL_MODEL` 独立配置模型） |
| `/v1/ai/cad/3d/trial` | `POST` | CAD Viewer Editor 专用 **3D** 免费试用接口（与 2D 共享同一组 DeviceCheck 终身 3 次硬件计数，可由 `CAD3D_TRIAL_MODEL` 独立配置模型） |

---

## 详细参考文档

- 架构、安全模型、多应用接入协议与成本核算：[docs/DESIGN_AND_ARCHITECTURE.md](./docs/DESIGN_AND_ARCHITECTURE.md)
- App Store Connect 后台建商品、Universal Purchase、`.p8` 密钥与审核指南：[docs/APP_STORE_CONNECT_SETUP.md](./docs/APP_STORE_CONNECT_SETUP.md)

## 本地测试

```bash
# 运行 Rust 单元测试
cargo test

# 检查 Cloudflare Workers WASM 编译
cargo check --target wasm32-unknown-unknown
```
