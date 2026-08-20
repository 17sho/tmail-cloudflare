# TMail 邮箱取件与验证码查询系统 — Cloudflare Workers / D1 版

多邮箱源 IMAP 邮件取件与验证码查询系统。用户输入目标收件地址即可查看最近邮件和验证码；管理员可统一管理邮箱源、查询规则、黑名单、临时链接、记录、性能与健康状态。

> 本仓库是 **Cloudflare Workers / D1 版**。VPS / Flask 版请访问：[17sho/tmail-vps](https://github.com/17sho/tmail-vps)。

## 双版本

| 版本 | 仓库 | 适用环境 |
|---|---|---|
| Cloudflare Workers / D1 | [17sho/tmail-cloudflare](https://github.com/17sho/tmail-cloudflare) | Cloudflare Workers 与 D1 |
| VPS / Flask | [17sho/tmail-vps](https://github.com/17sho/tmail-vps) | Linux VPS、Windows 或其他可运行 Python 的主机 |

两个版本的主要用户功能和后台操作基本一致，部署方式与数据存储不同。

## 支持的邮箱

后台内置以下 IMAP Provider 预设，并支持自定义 IMAP：

- Gmail / Google Workspace
- QQ 邮箱
- Outlook / Hotmail / Microsoft 365
- iCloud Mail
- 163 邮箱
- 126 邮箱
- 新浪邮箱
- Yahoo Mail
- Zoho Mail
- 自定义 IMAP 服务器

> 邮箱服务商必须允许 IMAP 登录。开启两步验证后，通常需要使用服务商生成的授权码或 App Password，而不是网页登录密码。

## 架构

- **Cloudflare Worker**：公开页面、管理后台、API、IMAP 客户端和 MIME 解析
- **D1**：配额、邮箱源配置、设置、黑名单、查询记录、临时链接、性能与健康状态
- **Worker Secrets**：管理员密码及兼容旧部署所需的 IMAP 环境变量
- **Cache API**：短期缓存邮件查询结果
- **HMAC Poll Token**：约束自动轮询，避免重复计数

> D1 中的邮箱源可包含 IMAP 授权码。请勿导出或提交生产数据库，仓库只包含 Schema 和增量迁移。

## 功能

- 多邮箱源及常用 IMAP Provider 预设
- 邮箱源优先级、独立超时、连接测试
- 连续失败熔断、健康状态和性能统计
- 查询范围、返回数量及验证码提取规则
- 黑名单和查询记录管理
- 限时、限次临时查询链接
- 桌面固定侧栏和移动端抽屉式管理后台
- 主动查询计数；合法自动轮询不重复计数

## 本地验证

需要 Node.js 20+：

```bash
npm ci
npm test
npm run typecheck
npx wrangler deploy --dry-run
```

## Cloudflare 部署

1. 登录 Cloudflare：

```bash
npx wrangler login
```

2. 创建 D1 数据库，并把 `wrangler.jsonc` 中的 `database_name`、`database_id`、路由和域名改为自己的配置。

3. 首次安装完整 Schema：

```bash
npx wrangler d1 execute YOUR_DATABASE_NAME --remote --file=schema.sql
```

旧版本升级只执行尚未应用的增量迁移，例如：

```bash
npx wrangler d1 execute YOUR_DATABASE_NAME --remote --file=migrations/0002_phase2.sql
```

4. 设置 Secrets（交互输入，不要写入源码）：

```bash
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put IMAP_USER
npx wrangler secret put IMAP_PASSWORD
```

邮箱源也可在部署后的管理后台中添加。`IMAP_USER` 和 `IMAP_PASSWORD` 主要用于兼容旧部署。

5. 部署：

```bash
npm run deploy
```

## 安全说明

- 不要提交 `.dev.vars`、`.env`、邮箱授权码、管理员密码、Token、Wrangler 本地状态或 D1 数据库。
- 管理 API 使用 Bearer 凭据；生产环境务必设置强管理员密码。
- 仓库中的测试密码和测试 Token 只用于单元测试，不是生产凭据。
- `migrations/` 是增量迁移；已有生产库不要重复执行完整 `schema.sql`。
