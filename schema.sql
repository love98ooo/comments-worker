-- 用户表：存储身份信息
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    avatar_url TEXT,
    auth_provider TEXT NOT NULL, -- 'otp' 或 'github'
    is_admin INTEGER DEFAULT 0,  -- 1 为管理员
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 评论表：扁平结构，支持回复用户
CREATE TABLE comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_slug TEXT NOT NULL,              -- 文章唯一标识
    user_id INTEGER NOT NULL,             -- 评论者
    reply_to_user_id INTEGER DEFAULT NULL, -- 回复的目标用户（@某人）
    content TEXT NOT NULL,
    status TEXT DEFAULT 'pending',        -- 'pending', 'approved', 'spam'
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (reply_to_user_id) REFERENCES users(id)
);

-- 验证码表：用于 OTP 登录
CREATE TABLE auth_codes (
    email TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

-- 索引优化
CREATE INDEX idx_comments_post_slug ON comments(post_slug);
CREATE INDEX idx_comments_status ON comments(status);
CREATE INDEX idx_comments_user_id ON comments(user_id);
CREATE INDEX idx_auth_codes_expires ON auth_codes(expires_at);
