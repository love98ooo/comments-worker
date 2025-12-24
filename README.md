# Comments Worker

静态博客评论系统后端，基于 Cloudflare Workers + D1 Database + Hono 框架。

## 特性

- **身份验证**：OTP 邮件验证码 / OAuth (GitHub)
- **审核机制**：新评论需管理员审核，管理员评论自动通过
- **邮件提醒**：新评论自动发送审核邮件给管理员
- **OpenAPI 文档**：自动生成 API 文档

## 快速开始

### 1. 安装依赖

```bash
pnpm install
```

### 2. 创建 D1 数据库

```bash
npx wrangler d1 create comments-db
```

复制输出的 `database_id` 到 `wrangler.jsonc`。

### 3. 初始化数据库

```bash
npx wrangler d1 execute comments-db --remote --file=./schema.sql
```

### 4. 配置环境变量

复制 `wrangler.example.jsonc` 为 `wrangler.jsonc`，填写配置：

| 变量 | 说明 |
| ---- | ---- |
| `DOMAIN` | Worker 域名 |
| `EMAIL_DOMAIN` | 邮箱域名 |
| `EMAIL_FROM` | 发件人 |
| `ADMIN_EMAIL` | 管理员邮箱 |
| `FRONTEND_URL` | 前端地址 |
| `GITHUB_CLIENT_ID` | GitHub OAuth Client ID |

添加 `secret` 环境变量：

| 变量 | 说明 |
| ---- | ---- |
| `TURNSTILE_SECRET_KEY` | Cloudflare Turnstile 密钥 |
| `RESEND_API_KEY` | Resend 邮件服务 API Key |
| `JWT_SECRET` | JWT 密钥 |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth Client Secret |

### 5. 本地开发

```bash
pnpm run dev
```

### 6. 部署

```bash
pnpm run deploy
```

## API 文档

启动服务后访问 `/openapi` 获取 OpenAPI 规范 JSON。

## License

MIT
