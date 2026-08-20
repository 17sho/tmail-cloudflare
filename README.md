# tmail-cloudflare

`email.23cm.me` 的 Cloudflare Workers 邮件查询系统。Worker 通过 TCP Socket 连接 IMAPS，按目标收件地址查询最近邮件；管理后台支持多邮箱源、查询设置、验证码规则、黑名单、临时分享链接、查询记录、统计、性能和健康状态。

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
