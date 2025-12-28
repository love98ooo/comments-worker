import { Hono } from 'hono'
import { cors } from 'hono/cors'
import * as jose from 'jose'
import { z } from 'zod'
import { describeRoute, openAPISpecs } from 'hono-openapi'
import { resolver, validator as zValidator } from 'hono-openapi/zod'

// ==================== 类型定义 ====================

interface Env {
  DB: D1Database
  RESEND_API_KEY: string
  DOMAIN: string
  EMAIL_DOMAIN: string
  EMAIL_FROM: string
  ADMIN_EMAIL: string
  FRONTEND_URL: string
  JWT_SECRET: string
  GITHUB_CLIENT_ID: string
  GITHUB_CLIENT_SECRET: string
  TURNSTILE_SECRET_KEY: string
}

interface User {
  id: number
  email: string
  display_name: string
  avatar_url: string | null
  auth_provider: string
  is_admin: number
  created_at: string
}

interface Comment {
  id: number
  post_slug: string
  user_id: number
  reply_to_user_id: number | null
  content: string
  status: string
  created_at: string
}

interface JWTPayload {
  userId: number
  email: string
  isAdmin: boolean
}

// ==================== Zod Schemas ====================

// 通用响应
const ErrorResponseSchema = z.object({
  error: z.string()
})

const SuccessMessageSchema = z.object({
  success: z.boolean(),
  message: z.string()
})

// 用户相关
const UserSchema = z.object({
  id: z.number(),
  email: z.string().email(),
  displayName: z.string(),
  avatarUrl: z.string().nullable(),
  isAdmin: z.boolean()
})

// OTP 相关
const OTPSendRequestSchema = z.object({
  email: z.string().email(),
  displayName: z.string().optional(),
  turnstileToken: z.string().min(1)
})

const OTPVerifyRequestSchema = z.object({
  email: z.string().email(),
  code: z.string().length(6),
  displayName: z.string().optional()
})

const OTPVerifyResponseSchema = z.object({
  success: z.boolean(),
  token: z.string(),
  user: UserSchema
})

// 评论相关
const CommentUserSchema = z.object({
  id: z.number(),
  displayName: z.string(),
  avatarUrl: z.string().nullable()
})

// 被回复用户信息
const ReplyToUserSchema = z.object({
  id: z.number(),
  displayName: z.string()
}).nullable()

const CommentSchema = z.object({
  id: z.number(),
  postSlug: z.string(),
  replyToUser: ReplyToUserSchema,
  content: z.string(),
  createdAt: z.string()
})

const CommentWithUserSchema = CommentSchema.extend({
  user: CommentUserSchema
})

const CommentsResponseSchema = z.object({
  success: z.boolean(),
  comments: z.array(CommentWithUserSchema)
})

const CreateCommentRequestSchema = z.object({
  postSlug: z.string().min(1),
  content: z.string().min(1),
  replyToUserId: z.number().optional(),
})

const CreateCommentResponseSchema = z.object({
  success: z.boolean(),
  comment: z.object({
    id: z.number(),
    postSlug: z.string(),
    replyToUser: ReplyToUserSchema,
    content: z.string(),
    status: z.string(),
    createdAt: z.string()
  })
})

// 管理相关
const AdminCommentSchema = CommentSchema.extend({
  status: z.string(),
  user: CommentUserSchema.extend({
    email: z.string().email()
  })
})

const PendingCommentsResponseSchema = z.object({
  success: z.boolean(),
  comments: z.array(AdminCommentSchema)
})

// 查询参数
const SlugQuerySchema = z.object({
  slug: z.string().optional()
})

// ==================== 工具函数 ====================

function generateOTP(): string {
  return Math.floor(100000 + Math.random() * 900000).toString()
}

async function createToken(payload: JWTPayload, secret: string): Promise<string> {
  const secretKey = new TextEncoder().encode(secret)
  return await new jose.SignJWT(payload as unknown as jose.JWTPayload)
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime('7d')
    .sign(secretKey)
}

// 为管理页面生成短期 token（24小时有效）
async function createAdminPageToken(commentId: number, secret: string): Promise<string> {
  const secretKey = new TextEncoder().encode(secret)
  return await new jose.SignJWT({ commentId, type: 'admin_page' } as unknown as jose.JWTPayload)
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime('24h')
    .sign(secretKey)
}

async function verifyAdminPageToken(token: string, secret: string): Promise<{ commentId: number } | null> {
  try {
    const secretKey = new TextEncoder().encode(secret)
    const { payload } = await jose.jwtVerify(token, secretKey)
    if ((payload as { type?: string }).type !== 'admin_page') return null
    return { commentId: (payload as { commentId: number }).commentId }
  } catch {
    return null
  }
}

async function verifyToken(token: string, secret: string): Promise<JWTPayload | null> {
  try {
    const secretKey = new TextEncoder().encode(secret)
    const { payload } = await jose.jwtVerify(token, secretKey)
    return payload as unknown as JWTPayload
  } catch {
    return null
  }
}

async function verifyTurnstile(token: string, secretKey: string): Promise<boolean> {
  const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      secret: secretKey,
      response: token
    })
  })
  const result = await response.json<{ success: boolean }>()
  return result.success
}

async function sendMail(
  env: Env,
  to: string,
  subject: string,
  body: string
): Promise<void> {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: `${env.EMAIL_FROM} <noreply@${env.EMAIL_DOMAIN}>`,
      to: [to],
      subject,
      html: body
    })
  })

  if (!response.ok) {
    const error = await response.text()
    throw new Error(`Resend API error: ${error}`)
  }
}

function escapeHtml(text: string): string {
  const map: Record<string, string> = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  }
  return text.replace(/[&<>"']/g, (char) => map[char])
}

// ==================== 页面渲染函数 ====================

function renderBasePage(title: string, content: string): string {
  return `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .container {
      background: white;
      border-radius: 16px;
      box-shadow: 0 20px 60px rgba(0,0,0,0.3);
      max-width: 600px;
      width: 100%;
      overflow: hidden;
    }
    .header {
      background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
      color: white;
      padding: 24px;
    }
    .header h1 { font-size: 20px; font-weight: 600; }
    .content { padding: 24px; }
    .comment-box {
      background: #f8f9fa;
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 20px;
    }
    .comment-meta {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 12px;
    }
    .avatar {
      width: 40px;
      height: 40px;
      border-radius: 50%;
      background: #667eea;
      display: flex;
      align-items: center;
      justify-content: center;
      color: white;
      font-weight: 600;
    }
    .avatar img { width: 100%; height: 100%; border-radius: 50%; object-fit: cover; }
    .user-info h3 { font-size: 14px; color: #333; }
    .user-info p { font-size: 12px; color: #666; }
    .comment-content {
      background: white;
      border-radius: 8px;
      padding: 12px;
      border-left: 3px solid #667eea;
      color: #333;
      line-height: 1.6;
    }
    .status-badge {
      display: inline-block;
      padding: 4px 12px;
      border-radius: 20px;
      font-size: 12px;
      font-weight: 500;
      margin-top: 12px;
    }
    .status-pending { background: #fff3cd; color: #856404; }
    .status-approved { background: #d4edda; color: #155724; }
    .status-spam { background: #f8d7da; color: #721c24; }
    .actions { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 24px; }
    .btn {
      flex: 1;
      min-width: 120px;
      padding: 12px 20px;
      border: none;
      border-radius: 8px;
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: all 0.2s;
    }
    .btn:hover { transform: translateY(-2px); box-shadow: 0 4px 12px rgba(0,0,0,0.15); }
    .btn-approve { background: #28a745; color: white; }
    .btn-spam { background: #dc3545; color: white; }
    .btn-reply { background: #007bff; color: white; }
    .reply-section {
      border-top: 1px solid #eee;
      padding-top: 20px;
    }
    .reply-section h3 {
      font-size: 16px;
      color: #333;
      margin-bottom: 12px;
    }
    textarea {
      width: 100%;
      min-height: 120px;
      padding: 12px;
      border: 2px solid #e9ecef;
      border-radius: 8px;
      font-size: 14px;
      font-family: inherit;
      resize: vertical;
      transition: border-color 0.2s;
    }
    textarea:focus { outline: none; border-color: #667eea; }
    .submit-reply {
      width: 100%;
      margin-top: 12px;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      color: white;
    }
    .info-row {
      display: flex;
      gap: 8px;
      font-size: 13px;
      color: #666;
      margin-bottom: 8px;
    }
    .info-label { font-weight: 500; color: #333; }
  </style>
</head>
<body>
  ${content}
</body>
</html>
  `
}

function renderManagePage(
  comment: {
    id: number
    post_slug: string
    content: string
    status: string
    created_at: string
    user_id: number
    display_name: string
    email: string
    avatar_url: string | null
  },
  token: string,
  domain: string
): string {
  const statusMap: Record<string, { label: string; class: string }> = {
    pending: { label: '待审核', class: 'status-pending' },
    approved: { label: '已通过', class: 'status-approved' },
    spam: { label: '垃圾评论', class: 'status-spam' }
  }
  const statusInfo = statusMap[comment.status] || { label: comment.status, class: '' }
  const avatarContent = comment.avatar_url
    ? `<img src="${comment.avatar_url}" alt="avatar">`
    : comment.display_name.charAt(0).toUpperCase()

  const content = `
    <div class="container">
      <div class="header">
        <h1>📝 评论管理</h1>
      </div>
      <div class="content">
        <div class="info-row">
          <span class="info-label">文章：</span>
          <span>${escapeHtml(comment.post_slug)}</span>
        </div>
        <div class="info-row">
          <span class="info-label">时间：</span>
          <span>${new Date(comment.created_at).toLocaleString('zh-CN')}</span>
        </div>

        <div class="comment-box">
          <div class="comment-meta">
            <div class="avatar">${avatarContent}</div>
            <div class="user-info">
              <h3>${escapeHtml(comment.display_name)}</h3>
              <p>${escapeHtml(comment.email)}</p>
            </div>
          </div>
          <div class="comment-content">${comment.content}</div>
          <span class="status-badge ${statusInfo.class}">${statusInfo.label}</span>
        </div>

        ${comment.status === 'pending' ? `
        <div class="actions">
          <form method="POST" action="https://${domain}/admin/manage/${comment.id}/approve" style="flex: 1; min-width: 120px;">
            <input type="hidden" name="token" value="${token}">
            <button type="submit" class="btn btn-approve">✅ 通过审核</button>
          </form>
          <form method="POST" action="https://${domain}/admin/manage/${comment.id}/spam" style="flex: 1; min-width: 120px;">
            <input type="hidden" name="token" value="${token}">
            <button type="submit" class="btn btn-spam">🚫 标记垃圾</button>
          </form>
        </div>
        ` : ''}

        <div class="reply-section">
          <h3>💬 回复此评论</h3>
          <form method="POST" action="https://${domain}/admin/manage/${comment.id}/reply">
            <input type="hidden" name="token" value="${token}">
            <textarea name="content" placeholder="输入回复内容..." required></textarea>
            <button type="submit" class="btn submit-reply">发送回复并通知用户</button>
          </form>
        </div>
      </div>
    </div>
  `
  return renderBasePage('评论管理', content)
}

function renderErrorPage(title: string, message: string): string {
  const content = `
    <div class="container">
      <div class="header" style="background: linear-gradient(135deg, #dc3545 0%, #c82333 100%);">
        <h1>❌ ${escapeHtml(title)}</h1>
      </div>
      <div class="content" style="text-align: center; padding: 40px;">
        <p style="color: #666; font-size: 16px;">${escapeHtml(message)}</p>
      </div>
    </div>
  `
  return renderBasePage(title, content)
}

function renderSuccessPage(title: string, message: string): string {
  const content = `
    <div class="container">
      <div class="header" style="background: linear-gradient(135deg, #28a745 0%, #20c997 100%);">
        <h1>✅ ${escapeHtml(title)}</h1>
      </div>
      <div class="content" style="text-align: center; padding: 40px;">
        <p style="color: #666; font-size: 16px;">${escapeHtml(message)}</p>
      </div>
    </div>
  `
  return renderBasePage(title, content)
}

// ==================== 应用初始化 ====================

const app = new Hono<{ Bindings: Env }>()

// CORS 中间件
app.use('*', async (c, next) => {
  const corsMiddleware = cors({
    origin: (origin) => {
      // 放行所有 localhost 请求
      if (origin && (origin.startsWith('http://localhost') || origin.startsWith('https://localhost'))) {
        return origin
      }
      return c.env.FRONTEND_URL
    },
    credentials: true
  })
  return corsMiddleware(c, next)
})

// ==================== OpenAPI 文档端点 ====================

app.get(
  '/openapi',
  openAPISpecs(app, {
    documentation: {
      info: {
        title: 'Comments Worker API',
        version: '1.0.0',
        description: '静态博客评论系统 API，支持 OTP 邮件验证和 GitHub OAuth 登录'
      },
      servers: [
        { url: 'http://localhost:8787', description: '本地开发' }
      ],
      components: {
        securitySchemes: {
          bearerAuth: {
            type: 'http',
            scheme: 'bearer',
            bearerFormat: 'JWT'
          }
        }
      }
    }
  })
)

// ==================== 身份验证路由 ====================

// OTP: 发送验证码
app.post(
  '/auth/otp/send',
  describeRoute({
    tags: ['认证'],
    summary: '发送 OTP 验证码',
    description: '向指定邮箱发送 6 位数字验证码，有效期 10 分钟',
    responses: {
      200: {
        description: '验证码发送成功',
        content: { 'application/json': { schema: resolver(SuccessMessageSchema) } }
      },
      400: {
        description: '请求参数错误',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      500: {
        description: '发送邮件失败',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  zValidator('json', OTPSendRequestSchema),
  async (c) => {
    const { email, turnstileToken } = c.req.valid('json')

    const turnstileValid = await verifyTurnstile(turnstileToken, c.env.TURNSTILE_SECRET_KEY)
    if (!turnstileValid) {
      return c.json({ error: '人机验证失败，请重试' }, 400)
    }

    const code = generateOTP()
    const expiresAt = Date.now() + 10 * 60 * 1000

    await c.env.DB.prepare(
      'INSERT OR REPLACE INTO auth_codes (email, code, expires_at) VALUES (?, ?, ?)'
    ).bind(email, code, expiresAt).run()

    const htmlBody = `
      <div style="font-family: sans-serif; max-width: 400px; margin: 0 auto; padding: 20px;">
        <h2 style="color: #333;">您的登录验证码</h2>
        <p style="font-size: 32px; font-weight: bold; color: #007bff; letter-spacing: 4px;">${code}</p>
        <p style="color: #666;">此验证码10分钟内有效，请勿泄露给他人。</p>
      </div>
    `

    try {
      await sendMail(c.env, email, '登录验证码', htmlBody)
      return c.json({ success: true, message: '验证码已发送' })
    } catch (error) {
      console.error('发送邮件失败:', error)
      return c.json({ error: '发送邮件失败，请稍后重试' }, 500)
    }
  }
)

// OTP: 验证验证码
app.post(
  '/auth/otp/verify',
  describeRoute({
    tags: ['认证'],
    summary: '验证 OTP 并登录',
    description: '验证邮箱验证码，成功后返回 JWT Token 和用户信息',
    responses: {
      200: {
        description: '验证成功',
        content: { 'application/json': { schema: resolver(OTPVerifyResponseSchema) } }
      },
      400: {
        description: '验证码错误或已过期',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      500: {
        description: '服务器错误',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  zValidator('json', OTPVerifyRequestSchema),
  async (c) => {
    const { email, code, displayName } = c.req.valid('json')

    const authCode = await c.env.DB.prepare(
      'SELECT * FROM auth_codes WHERE email = ?'
    ).bind(email).first<{ email: string; code: string; expires_at: number }>()

    if (!authCode) {
      return c.json({ error: '验证码不存在，请重新获取' }, 400)
    }

    if (Date.now() > authCode.expires_at) {
      await c.env.DB.prepare('DELETE FROM auth_codes WHERE email = ?').bind(email).run()
      return c.json({ error: '验证码已过期，请重新获取' }, 400)
    }

    if (authCode.code !== code) {
      return c.json({ error: '验证码错误' }, 400)
    }

    await c.env.DB.prepare('DELETE FROM auth_codes WHERE email = ?').bind(email).run()

    let user = await c.env.DB.prepare(
      'SELECT * FROM users WHERE email = ?'
    ).bind(email).first<User>()

    if (!user) {
      const name = displayName || email.split('@')[0]
      const isAdmin = email === c.env.ADMIN_EMAIL ? 1 : 0

      await c.env.DB.prepare(
        'INSERT INTO users (email, display_name, auth_provider, is_admin) VALUES (?, ?, ?, ?)'
      ).bind(email, name, 'otp', isAdmin).run()

      user = await c.env.DB.prepare(
        'SELECT * FROM users WHERE email = ?'
      ).bind(email).first<User>()
    }

    if (!user) {
      return c.json({ error: '用户创建失败' }, 500)
    }

    const token = await createToken(
      { userId: user.id, email: user.email, isAdmin: user.is_admin === 1 },
      c.env.JWT_SECRET
    )

    return c.json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        displayName: user.display_name,
        avatarUrl: user.avatar_url,
        isAdmin: user.is_admin === 1
      }
    })
  }
)

// GitHub OAuth: 登录重定向
app.get(
  '/auth/github/login',
  describeRoute({
    tags: ['认证'],
    summary: 'GitHub OAuth 登录',
    description: '重定向到 GitHub 授权页面。可通过 redirect 参数指定登录成功后的回调地址',
    responses: {
      302: { description: '重定向到 GitHub' }
    }
  }),
  (c) => {
    const redirectUri = `https://${c.env.DOMAIN}/auth/github/callback`
    const scope = 'read:user user:email'

    const redirectTo = c.req.query('redirect') || c.env.FRONTEND_URL

    let safeRedirect = c.env.FRONTEND_URL
    try {
      const redirectUrl = new URL(redirectTo)
      const frontendUrl = new URL(c.env.FRONTEND_URL)
      if (redirectUrl.origin === frontendUrl.origin ||
          redirectUrl.hostname === 'localhost' ||
          redirectUrl.hostname === '127.0.0.1') {
        safeRedirect = redirectTo
      }
    } catch {
      // URL 解析失败，使用默认值
    }

    const url = new URL('https://github.com/login/oauth/authorize')
    url.searchParams.set('client_id', c.env.GITHUB_CLIENT_ID)
    url.searchParams.set('redirect_uri', redirectUri)
    url.searchParams.set('scope', scope)
    url.searchParams.set('state', encodeURIComponent(safeRedirect))

    return c.redirect(url.toString())
  }
)

// GitHub OAuth: 回调处理
app.get(
  '/auth/github/callback',
  describeRoute({
    tags: ['认证'],
    summary: 'GitHub OAuth 回调',
    description: '处理 GitHub OAuth 授权回调，成功后重定向到来源页面并携带 token',
    responses: {
      302: { description: '重定向到来源页面' }
    }
  }),
  async (c) => {
    const code = c.req.query('code')
    const state = c.req.query('state')

    const redirectTo = state ? decodeURIComponent(state) : c.env.FRONTEND_URL

    if (!code) {
      return c.redirect(`${redirectTo}?error=missing_code`)
    }

    try {
      const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json'
        },
        body: JSON.stringify({
          client_id: c.env.GITHUB_CLIENT_ID,
          client_secret: c.env.GITHUB_CLIENT_SECRET,
          code
        })
      })

      const tokenData = await tokenResponse.json<{ access_token?: string; error?: string }>()

      if (!tokenData.access_token) {
        return c.redirect(`${redirectTo}?error=token_exchange_failed`)
      }

      const userResponse = await fetch('https://api.github.com/user', {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`,
          'User-Agent': 'Comments-Worker'
        }
      })

      const githubUser = await userResponse.json<{
        id: number
        login: string
        name: string | null
        avatar_url: string
        email: string | null
      }>()

      let email = githubUser.email
      if (!email) {
        const emailsResponse = await fetch('https://api.github.com/user/emails', {
          headers: {
            Authorization: `Bearer ${tokenData.access_token}`,
            'User-Agent': 'Comments-Worker'
          }
        })
        const emails = await emailsResponse.json<{ email: string; primary: boolean }[]>()
        const primaryEmail = emails.find((e: { email: string; primary: boolean }) => e.primary)
        email = primaryEmail?.email || `${githubUser.id}@github.local`
      }

      let user = await c.env.DB.prepare(
        'SELECT * FROM users WHERE email = ?'
      ).bind(email).first<User>()

      const displayName = githubUser.name || githubUser.login
      const avatarUrl = githubUser.avatar_url
      const isAdmin = email === c.env.ADMIN_EMAIL ? 1 : 0

      if (!user) {
        await c.env.DB.prepare(
          'INSERT INTO users (email, display_name, avatar_url, auth_provider, is_admin) VALUES (?, ?, ?, ?, ?)'
        ).bind(email, displayName, avatarUrl, 'github', isAdmin).run()

        user = await c.env.DB.prepare(
          'SELECT * FROM users WHERE email = ?'
        ).bind(email).first<User>()
      } else {
        await c.env.DB.prepare(
          'UPDATE users SET display_name = ?, avatar_url = ? WHERE id = ?'
        ).bind(displayName, avatarUrl, user.id).run()
      }

      if (!user) {
        return c.redirect(`${redirectTo}?error=user_creation_failed`)
      }

      const token = await createToken(
        { userId: user.id, email: user.email, isAdmin: user.is_admin === 1 },
        c.env.JWT_SECRET
      )

      // 构建带 token 的重定向 URL
      const finalRedirectUrl = new URL(redirectTo)
      finalRedirectUrl.searchParams.set('token', token)
      return c.redirect(finalRedirectUrl.toString())
    } catch (error) {
      console.error('GitHub OAuth 错误:', error)
      return c.redirect(`${redirectTo}?error=oauth_failed`)
    }
  }
)

// ==================== 评论路由 ====================

// 获取文章评论
app.get(
  '/comments/:slug?',
  describeRoute({
    tags: ['评论'],
    summary: '获取文章评论',
    description: '获取指定文章的已审核评论列表，支持路径参数或查询参数传递 slug',
    responses: {
      200: {
        description: '评论列表',
        content: { 'application/json': { schema: resolver(CommentsResponseSchema) } }
      },
      400: {
        description: '缺少 slug 参数',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  zValidator('query', SlugQuerySchema),
  async (c) => {
    const slug = c.req.param('slug') || c.req.valid('query').slug

    if (!slug) {
      return c.json({ error: '缺少 slug 参数' }, 400)
    }

    const { results } = await c.env.DB.prepare(`
      SELECT
        comments.id,
        comments.post_slug,
        comments.reply_to_user_id,
        comments.content,
        comments.status,
        comments.created_at,
        users.id as user_id,
        users.display_name,
        users.avatar_url,
        reply_user.id as reply_to_id,
        reply_user.display_name as reply_to_name
      FROM comments
      JOIN users ON comments.user_id = users.id
      LEFT JOIN users AS reply_user ON comments.reply_to_user_id = reply_user.id
      WHERE comments.post_slug = ? AND comments.status = 'approved'
      ORDER BY comments.created_at ASC
    `).bind(slug).all()

    return c.json({
      success: true,
      comments: results.map((row: Record<string, unknown>) => ({
        id: row.id,
        postSlug: row.post_slug,
        replyToUser: row.reply_to_id ? {
          id: row.reply_to_id,
          displayName: row.reply_to_name
        } : null,
        content: row.content,
        createdAt: row.created_at,
        user: {
          id: row.user_id,
          displayName: row.display_name,
          avatarUrl: row.avatar_url
        }
      }))
    })
  }
)

// 发表评论
app.post(
  '/comments',
  describeRoute({
    tags: ['评论'],
    summary: '发表评论',
    description: '发表新评论，需要 JWT 认证。管理员评论自动通过，其他用户需要审核',
    security: [{ bearerAuth: [] }],
    responses: {
      200: {
        description: '评论创建成功',
        content: { 'application/json': { schema: resolver(CreateCommentResponseSchema) } }
      },
      400: {
        description: '请求参数错误',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      401: {
        description: '未登录或 Token 无效',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  zValidator('json', CreateCommentRequestSchema),
  async (c) => {
    const authHeader = c.req.header('Authorization')
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return c.json({ error: '未登录' }, 401)
    }

    const token = authHeader.substring(7)
    const payload = await verifyToken(token, c.env.JWT_SECRET)

    if (!payload) {
      return c.json({ error: 'Token 无效或已过期' }, 401)
    }

    const { postSlug, content, replyToUserId } = c.req.valid('json')

    if (replyToUserId) {
      const replyToUser = await c.env.DB.prepare(
        'SELECT id FROM users WHERE id = ?'
      ).bind(replyToUserId).first()

      if (!replyToUser) {
        return c.json({ error: '回复的用户不存在' }, 400)
      }
    }

    const safeContent = escapeHtml(content.trim())
    const status = payload.isAdmin ? 'approved' : 'pending'

    const result = await c.env.DB.prepare(
      'INSERT INTO comments (post_slug, user_id, reply_to_user_id, content, status) VALUES (?, ?, ?, ?, ?)'
    ).bind(postSlug, payload.userId, replyToUserId || null, safeContent, status).run()

    const commentId = result.meta.last_row_id

    const user = await c.env.DB.prepare(
      'SELECT display_name, email FROM users WHERE id = ?'
    ).bind(payload.userId).first<{ display_name: string; email: string }>()

    if (!payload.isAdmin && user) {
      const adminToken = await createAdminPageToken(commentId as number, c.env.JWT_SECRET)
      const approveUrl = `https://${c.env.DOMAIN}/admin/manage/${commentId}?token=${adminToken}`
      const htmlBody = `
        <div style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
          <h2 style="color: #333;">新评论待审核</h2>
          <p><strong>文章：</strong>${escapeHtml(postSlug)}</p>
          <p><strong>用户：</strong>${escapeHtml(user.display_name)} (${escapeHtml(user.email)})</p>
          <p><strong>内容：</strong></p>
          <blockquote style="background: #f5f5f5; padding: 10px; border-left: 4px solid #007bff;">
            ${safeContent}
          </blockquote>
          <p>
            <a href="${approveUrl}" style="display: inline-block; padding: 10px 20px; background: #007bff; color: white; text-decoration: none; border-radius: 5px;">
              点击管理此评论
            </a>
          </p>
          <p style="color: #666; font-size: 12px;">此链接 24 小时内有效</p>
        </div>
      `

      try {
        await sendMail(c.env, c.env.ADMIN_EMAIL, `[评论审核] ${postSlug}`, htmlBody)
      } catch (error) {
        console.error('发送审核邮件失败:', error)
      }
    }

    // 获取被回复用户信息
    let replyToUser = null
    if (replyToUserId) {
      const replyUser = await c.env.DB.prepare(
        'SELECT id, display_name FROM users WHERE id = ?'
      ).bind(replyToUserId).first<{ id: number; display_name: string }>()
      if (replyUser) {
        replyToUser = { id: replyUser.id, displayName: replyUser.display_name }
      }
    }

    return c.json({
      success: true,
      comment: {
        id: commentId,
        postSlug,
        replyToUser,
        content: safeContent,
        status,
        createdAt: new Date().toISOString()
      }
    })
  }
)

// ==================== 管理路由 ====================

// 评论管理页面（GET 请求，返回 HTML）
app.get(
  '/admin/manage/:id',
  describeRoute({
    tags: ['管理'],
    summary: '评论管理页面',
    description: '通过邮件链接访问的评论管理页面，可审核评论、回复用户',
    responses: {
      200: { description: '管理页面 HTML' },
      401: { description: 'Token 无效或已过期' },
      404: { description: '评论不存在' }
    }
  }),
  async (c) => {
    const commentId = c.req.param('id')
    const token = c.req.query('token')

    if (!token) {
      return c.html(renderErrorPage('缺少认证 Token', '请通过邮件中的链接访问此页面'))
    }

    const tokenPayload = await verifyAdminPageToken(token, c.env.JWT_SECRET)
    if (!tokenPayload || tokenPayload.commentId !== parseInt(commentId)) {
      return c.html(renderErrorPage('Token 无效或已过期', '此链接已失效，请在邮件中使用最新的链接'))
    }

    // 获取评论详情
    const comment = await c.env.DB.prepare(`
      SELECT
        comments.id,
        comments.post_slug,
        comments.content,
        comments.status,
        comments.created_at,
        users.id as user_id,
        users.display_name,
        users.email,
        users.avatar_url
      FROM comments
      JOIN users ON comments.user_id = users.id
      WHERE comments.id = ?
    `).bind(commentId).first<{
      id: number
      post_slug: string
      content: string
      status: string
      created_at: string
      user_id: number
      display_name: string
      email: string
      avatar_url: string | null
    }>()

    if (!comment) {
      return c.html(renderErrorPage('评论不存在', '此评论可能已被删除'))
    }

    return c.html(renderManagePage(comment, token, c.env.DOMAIN))
  }
)

// 通过管理页面审核评论（带 token）
app.post(
  '/admin/manage/:id/approve',
  async (c) => {
    const commentId = c.req.param('id')
    const formData = await c.req.formData()
    const token = formData.get('token') as string

    if (!token) {
      return c.html(renderErrorPage('缺少认证 Token', '请通过邮件中的链接访问此页面'))
    }

    const tokenPayload = await verifyAdminPageToken(token, c.env.JWT_SECRET)
    if (!tokenPayload || tokenPayload.commentId !== parseInt(commentId)) {
      return c.html(renderErrorPage('Token 无效或已过期', '此链接已失效'))
    }

    const comment = await c.env.DB.prepare(
      'SELECT * FROM comments WHERE id = ?'
    ).bind(commentId).first<Comment>()

    if (!comment) {
      return c.html(renderErrorPage('评论不存在', '此评论可能已被删除'))
    }

    await c.env.DB.prepare(
      'UPDATE comments SET status = ? WHERE id = ?'
    ).bind('approved', commentId).run()

    return c.html(renderSuccessPage('评论已通过审核', '评论现已公开显示'))
  }
)

// 通过管理页面标记为垃圾评论（带 token）
app.post(
  '/admin/manage/:id/spam',
  async (c) => {
    const commentId = c.req.param('id')
    const formData = await c.req.formData()
    const token = formData.get('token') as string

    if (!token) {
      return c.html(renderErrorPage('缺少认证 Token', '请通过邮件中的链接访问此页面'))
    }

    const tokenPayload = await verifyAdminPageToken(token, c.env.JWT_SECRET)
    if (!tokenPayload || tokenPayload.commentId !== parseInt(commentId)) {
      return c.html(renderErrorPage('Token 无效或已过期', '此链接已失效'))
    }

    await c.env.DB.prepare(
      'UPDATE comments SET status = ? WHERE id = ?'
    ).bind('spam', commentId).run()

    return c.html(renderSuccessPage('已标记为垃圾评论', '此评论已被移除'))
  }
)

// 通过管理页面回复用户（带 token）
app.post(
  '/admin/manage/:id/reply',
  async (c) => {
    const commentId = c.req.param('id')
    const formData = await c.req.formData()
    const token = formData.get('token') as string
    const replyContent = formData.get('content') as string

    if (!token) {
      return c.html(renderErrorPage('缺少认证 Token', '请通过邮件中的链接访问此页面'))
    }

    const tokenPayload = await verifyAdminPageToken(token, c.env.JWT_SECRET)
    if (!tokenPayload || tokenPayload.commentId !== parseInt(commentId)) {
      return c.html(renderErrorPage('Token 无效或已过期', '此链接已失效'))
    }

    if (!replyContent || !replyContent.trim()) {
      return c.html(renderErrorPage('回复内容不能为空', '请输入回复内容'))
    }

    // 获取原评论信息
    const comment = await c.env.DB.prepare(`
      SELECT comments.*, users.id as commenter_id, users.email as commenter_email, users.display_name as commenter_name
      FROM comments
      JOIN users ON comments.user_id = users.id
      WHERE comments.id = ?
    `).bind(commentId).first<Comment & { commenter_id: number; commenter_email: string; commenter_name: string }>()

    if (!comment) {
      return c.html(renderErrorPage('评论不存在', '此评论可能已被删除'))
    }

    // 获取管理员用户
    const admin = await c.env.DB.prepare(
      'SELECT * FROM users WHERE email = ?'
    ).bind(c.env.ADMIN_EMAIL).first<User>()

    if (!admin) {
      return c.html(renderErrorPage('管理员账户不存在', '请先使用管理员邮箱登录系统'))
    }

    const safeContent = escapeHtml(replyContent.trim())

    // 插入管理员回复
    await c.env.DB.prepare(
      'INSERT INTO comments (post_slug, user_id, reply_to_user_id, content, status) VALUES (?, ?, ?, ?, ?)'
    ).bind(comment.post_slug, admin.id, comment.commenter_id, safeContent, 'approved').run()

    // 同时通过原评论
    if (comment.status === 'pending') {
      await c.env.DB.prepare(
        'UPDATE comments SET status = ? WHERE id = ?'
      ).bind('approved', commentId).run()
    }

    // 发送邮件通知被回复的用户
    const postUrl = `${c.env.FRONTEND_URL}/${comment.post_slug}`
    const emailBody = `
      <div style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
        <h2 style="color: #333;">您收到了一条回复</h2>
        <p>您在文章 <a href="${postUrl}">${escapeHtml(comment.post_slug)}</a> 的评论收到了回复：</p>
        <p><strong>您的评论：</strong></p>
        <blockquote style="background: #f5f5f5; padding: 10px; border-left: 4px solid #ccc;">
          ${comment.content}
        </blockquote>
        <p><strong>管理员回复：</strong></p>
        <blockquote style="background: #e8f4fd; padding: 10px; border-left: 4px solid #007bff;">
          ${safeContent}
        </blockquote>
        <p>
          <a href="${postUrl}" style="display: inline-block; padding: 10px 20px; background: #007bff; color: white; text-decoration: none; border-radius: 5px;">
            查看完整对话
          </a>
        </p>
      </div>
    `

    try {
      await sendMail(c.env, comment.commenter_email, `您在 ${comment.post_slug} 的评论收到了回复`, emailBody)
    } catch (error) {
      console.error('发送回复通知邮件失败:', error)
    }

    return c.html(renderSuccessPage('回复已发送', '评论已通过审核，回复已添加，并已通知用户'))
  }
)

// 审核评论
app.patch(
  '/admin/approve/:id',
  describeRoute({
    tags: ['管理'],
    summary: '审核通过评论',
    description: '将待审核评论标记为已通过，需要管理员权限',
    security: [{ bearerAuth: [] }],
    responses: {
      200: {
        description: '审核成功',
        content: { 'application/json': { schema: resolver(SuccessMessageSchema) } }
      },
      401: {
        description: '未登录',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      403: {
        description: '无权限',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      404: {
        description: '评论不存在',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  async (c) => {
    const commentId = c.req.param('id')

    const authHeader = c.req.header('Authorization')
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return c.json({ error: '未登录' }, 401)
    }

    const token = authHeader.substring(7)
    const payload = await verifyToken(token, c.env.JWT_SECRET)

    if (!payload) {
      return c.json({ error: 'Token 无效或已过期' }, 401)
    }

    if (!payload.isAdmin) {
      return c.json({ error: '无权限' }, 403)
    }

    const comment = await c.env.DB.prepare(
      'SELECT * FROM comments WHERE id = ?'
    ).bind(commentId).first<Comment>()

    if (!comment) {
      return c.json({ error: '评论不存在' }, 404)
    }

    await c.env.DB.prepare(
      'UPDATE comments SET status = ? WHERE id = ?'
    ).bind('approved', commentId).run()

    return c.json({ success: true, message: '评论已通过审核' })
  }
)

// 标记为垃圾评论
app.patch(
  '/admin/spam/:id',
  describeRoute({
    tags: ['管理'],
    summary: '标记垃圾评论',
    description: '将评论标记为垃圾评论，需要管理员权限',
    security: [{ bearerAuth: [] }],
    responses: {
      200: {
        description: '操作成功',
        content: { 'application/json': { schema: resolver(SuccessMessageSchema) } }
      },
      403: {
        description: '无权限',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      404: {
        description: '评论不存在',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  async (c) => {
    const commentId = c.req.param('id')

    const authHeader = c.req.header('Authorization')
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return c.json({ error: '未登录' }, 401)
    }

    const token = authHeader.substring(7)
    const payload = await verifyToken(token, c.env.JWT_SECRET)

    if (!payload || !payload.isAdmin) {
      return c.json({ error: '无权限' }, 403)
    }

    const comment = await c.env.DB.prepare(
      'SELECT * FROM comments WHERE id = ?'
    ).bind(commentId).first<Comment>()

    if (!comment) {
      return c.json({ error: '评论不存在' }, 404)
    }

    await c.env.DB.prepare(
      'UPDATE comments SET status = ? WHERE id = ?'
    ).bind('spam', commentId).run()

    return c.json({ success: true, message: '评论已标记为垃圾' })
  }
)

// 获取待审核评论列表
app.get(
  '/admin/pending',
  describeRoute({
    tags: ['管理'],
    summary: '获取待审核评论',
    description: '获取所有待审核的评论列表，需要管理员权限',
    security: [{ bearerAuth: [] }],
    responses: {
      200: {
        description: '待审核评论列表',
        content: { 'application/json': { schema: resolver(PendingCommentsResponseSchema) } }
      },
      403: {
        description: '无权限',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  async (c) => {
    const authHeader = c.req.header('Authorization')
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return c.json({ error: '未登录' }, 401)
    }

    const token = authHeader.substring(7)
    const payload = await verifyToken(token, c.env.JWT_SECRET)

    if (!payload || !payload.isAdmin) {
      return c.json({ error: '无权限' }, 403)
    }

    const { results } = await c.env.DB.prepare(`
      SELECT
        comments.id,
        comments.post_slug,
        comments.reply_to_user_id,
        comments.content,
        comments.status,
        comments.created_at,
        users.id as user_id,
        users.display_name,
        users.email,
        users.avatar_url,
        reply_user.id as reply_to_id,
        reply_user.display_name as reply_to_name
      FROM comments
      JOIN users ON comments.user_id = users.id
      LEFT JOIN users AS reply_user ON comments.reply_to_user_id = reply_user.id
      WHERE comments.status = 'pending'
      ORDER BY comments.created_at DESC
    `).all()

    return c.json({
      success: true,
      comments: results.map((row: Record<string, unknown>) => ({
        id: row.id,
        postSlug: row.post_slug,
        replyToUser: row.reply_to_id ? {
          id: row.reply_to_id,
          displayName: row.reply_to_name
        } : null,
        content: row.content,
        status: row.status,
        createdAt: row.created_at,
        user: {
          id: row.user_id,
          displayName: row.display_name,
          email: row.email,
          avatarUrl: row.avatar_url
        }
      }))
    })
  }
)

// 获取当前用户信息
app.get(
  '/me',
  describeRoute({
    tags: ['用户'],
    summary: '获取当前用户信息',
    description: '根据 JWT Token 获取当前登录用户的信息',
    security: [{ bearerAuth: [] }],
    responses: {
      200: {
        description: '用户信息',
        content: {
          'application/json': {
            schema: resolver(z.object({ success: z.boolean(), user: UserSchema }))
          }
        }
      },
      401: {
        description: '未登录',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      },
      404: {
        description: '用户不存在',
        content: { 'application/json': { schema: resolver(ErrorResponseSchema) } }
      }
    }
  }),
  async (c) => {
    const authHeader = c.req.header('Authorization')
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return c.json({ error: '未登录' }, 401)
    }

    const token = authHeader.substring(7)
    const payload = await verifyToken(token, c.env.JWT_SECRET)

    if (!payload) {
      return c.json({ error: 'Token 无效或已过期' }, 401)
    }

    const user = await c.env.DB.prepare(
      'SELECT * FROM users WHERE id = ?'
    ).bind(payload.userId).first<User>()

    if (!user) {
      return c.json({ error: '用户不存在' }, 404)
    }

    return c.json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        displayName: user.display_name,
        avatarUrl: user.avatar_url,
        isAdmin: user.is_admin === 1
      }
    })
  }
)

// 健康检查
app.get(
  '/',
  describeRoute({
    tags: ['系统'],
    summary: '健康检查',
    description: '检查服务是否正常运行',
    responses: {
      200: {
        description: '服务正常',
        content: {
          'application/json': {
            schema: resolver(z.object({ status: z.string(), service: z.string() }))
          }
        }
      }
    }
  }),
  (c) => {
    return c.json({ status: 'ok', service: 'comments-worker' })
  }
)

export default app
