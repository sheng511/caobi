const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { pool, initDB, generateActivationCode, generateSessionId } = require('./db');

// ---------- Security: JWT secret is mandatory ----------
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('[FATAL] 环境变量 JWT_SECRET 未设置！请在部署平台的环境变量中配置一个随机字符串后再启动。');
  throw new Error('JWT_SECRET is required');
}

// ---------- Encryption helpers (API keys at rest) ----------
const ENC_KEY = crypto.createHash('sha256').update(JWT_SECRET).digest();
function encrypt(text) {
  if (text == null) return text;
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', ENC_KEY, iv);
  const enc = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
  return 'enc:' + iv.toString('hex') + ':' + enc.toString('hex');
}
function decrypt(text) {
  if (!text || typeof text !== 'string' || !text.startsWith('enc:')) return text;
  try {
    const p = text.slice(4).split(':');
    const iv = Buffer.from(p[0], 'hex');
    const enc = Buffer.from(p[1], 'hex');
    const decipher = crypto.createDecipheriv('aes-256-cbc', ENC_KEY, iv);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
  } catch { return text; }
}
function maskKey(key) {
  const d = decrypt(key);
  if (!d) return '';
  if (d.length <= 8) return '****';
  return d.slice(0, 4) + '****' + d.slice(-4);
}

const app = express();
const PORT = process.env.PORT || 3000;

// Resolve public dir: locally it's <root>/public, on Vercel the function lives in /api so it's <root>/public (one level up)
const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public'))
  ? path.join(__dirname, 'public')
  : path.join(__dirname, '..', 'public');

// ---------- Security headers ----------
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.removeHeader('X-Powered-By');
  next();
});

// ---------- Rate limiting (in-memory; effective on long-lived hosts like Railway) ----------
const rateBuckets = new Map();
function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim() || 'unknown';
    const key = ip + '|' + (req.path || req.url);
    const now = Date.now();
    const hits = (rateBuckets.get(key) || []).filter(t => now - t < windowMs);
    hits.push(now);
    rateBuckets.set(key, hits);
    if (hits.length > max) return res.status(429).json({ error: '请求过于频繁，请稍后再试' });
    next();
  };
}

const dbReady = initDB();
dbReady.catch(err => console.error('[DB] init failed:', err && (err.message || err.code) || err));
pool.on('error', err => console.error('[DB] pool error:', err && err.message));

app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));
app.use('/uploads', express.static(path.join(PUBLIC_DIR, 'uploads')));
app.use(express.static(PUBLIC_DIR));

// Ensure DB is initialized before handling API requests (pages still load).
// Does NOT short-circuit on failure so rate limiting below stays active even during DB outages.
app.use('/api', async (req, res, next) => {
  await dbReady.catch(() => {});
  next();
});

// Vercel rewrite fix: root may arrive as /api
app.use((req, res, next) => {
  if (req.url === '/api') req.url = '/';
  next();
});

// ---------- Multer (memory storage for serverless) ----------
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['.jpg', '.jpeg', '.png', '.gif', '.webp', '.txt', '.md', '.json', '.csv', '.pdf'];
    const ext = path.extname(file.originalname).toLowerCase();
    if (allowed.includes(ext)) cb(null, true);
    else cb(new Error('不支持的文件类型'));
  }
});

// ---------- Async wrapper ----------
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// ---------- Auth Middleware ----------
function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: '未登录' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: '登录已过期' });
  }
}

function adminAuth(req, res, next) {
  auth(req, res, () => {
    if (!req.user.isAdmin) return res.status(403).json({ error: '需要管理员权限' });
    next();
  });
}

function checkActivated(user) {
  if (user.is_admin) return true;
  if (!user.activated) return false;
  if (user.expires_at && new Date(user.expires_at) < new Date()) return false;
  return true;
}

function sanitizeUser(u) {
  const { password_hash, ...rest } = u;
  return {
    ...rest,
    is_admin: !!rest.is_admin,
    is_active: !!rest.is_active,
    activated: !!rest.activated,
    activated_now: checkActivated(u)
  };
}

// ================================================================
// AUTH ROUTES
// ================================================================
app.post('/api/auth/register', rateLimit(5, 3600000), ah(async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: '用户名和密码不能为空' });
  if (username.length < 2 || username.length > 20) return res.status(400).json({ error: '用户名 2-20 个字符' });
  if (password.length < 4) return res.status(400).json({ error: '密码至少 4 位' });
  if (username.toLowerCase() === 'dasheng') return res.status(400).json({ error: '该用户名已被保留' });

  const exists = (await pool.query('SELECT id FROM users WHERE username = $1', [username])).rows[0];
  if (exists) return res.status(400).json({ error: '用户名已存在' });

  const hash = bcrypt.hashSync(password, 10);
  const result = await pool.query(
    'INSERT INTO users (username, password_hash, nickname) VALUES ($1,$2,$3) RETURNING id',
    [username, hash, username]
  );
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [result.rows[0].id])).rows[0];
  const token = jwt.sign({ id: user.id, username: user.username, isAdmin: !!user.is_admin }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: sanitizeUser(user) });
}));

app.post('/api/auth/login', rateLimit(10, 900000), ah(async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: '用户名和密码不能为空' });

  const user = (await pool.query('SELECT * FROM users WHERE username = $1', [username])).rows[0];
  if (!user) return res.status(400).json({ error: '用户名或密码错误' });
  if (!bcrypt.compareSync(password, user.password_hash)) return res.status(400).json({ error: '用户名或密码错误' });
  if (!user.is_active) return res.status(403).json({ error: '账号已被禁用，请联系管理员' });

  const token = jwt.sign({ id: user.id, username: user.username, isAdmin: !!user.is_admin }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: sanitizeUser(user) });
}));

app.get('/api/auth/me', auth, ah(async (req, res) => {
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  if (!user) return res.status(404).json({ error: '用户不存在' });
  res.json({ user: sanitizeUser(user) });
}));

// ================================================================
// SESSION ROUTES
// ================================================================
app.get('/api/sessions', auth, ah(async (req, res) => {
  const sessions = (await pool.query(
    `SELECT s.*, m.display_name as model_name
     FROM sessions s LEFT JOIN models m ON s.model_id = m.id
     WHERE s.user_id = $1 ORDER BY s.updated_at DESC`, [req.user.id]
  )).rows;
  res.json({ sessions });
}));

app.post('/api/sessions', auth, ah(async (req, res) => {
  const id = generateSessionId();
  const { title, model_id } = req.body;
  await pool.query('INSERT INTO sessions (id, user_id, title, model_id) VALUES ($1,$2,$3,$4)',
    [id, req.user.id, title || '新对话', model_id || null]);
  res.json({ id, title: title || '新对话', model_id: model_id || null });
}));

app.put('/api/sessions/:id', auth, ah(async (req, res) => {
  const { title, model_id } = req.body;
  const session = (await pool.query('SELECT * FROM sessions WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id])).rows[0];
  if (!session) return res.status(404).json({ error: '会话不存在' });
  await pool.query('UPDATE sessions SET title = $1, model_id = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $3',
    [title ?? session.title, model_id ?? session.model_id, req.params.id]);
  res.json({ success: true });
}));

app.delete('/api/sessions/:id', auth, ah(async (req, res) => {
  await pool.query('DELETE FROM sessions WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
  res.json({ success: true });
}));

app.get('/api/sessions/:id/messages', auth, ah(async (req, res) => {
  const session = (await pool.query('SELECT * FROM sessions WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id])).rows[0];
  if (!session) return res.status(404).json({ error: '会话不存在' });
  const messages = (await pool.query('SELECT * FROM messages WHERE session_id = $1 ORDER BY id ASC', [req.params.id])).rows;
  res.json({ session, messages });
}));

app.delete('/api/sessions/:id/messages', auth, ah(async (req, res) => {
  const session = (await pool.query('SELECT * FROM sessions WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id])).rows[0];
  if (!session) return res.status(404).json({ error: '会话不存在' });
  await pool.query('DELETE FROM messages WHERE session_id = $1', [req.params.id]);
  res.json({ success: true });
}));

// ================================================================
// CHAT ROUTE (SSE Streaming)
// ================================================================
app.post('/api/chat', auth, ah(async (req, res) => {
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  if (!user) return res.status(404).json({ error: '用户不存在' });
  if (!checkActivated(user)) return res.status(403).json({ error: '未激活或已过期，请先激活' });
  if (user.must_change_pw) return res.status(403).json({ error: '出于安全考虑，请先在设置中修改初始密码' });

  const { session_id, model_id, message, attachments } = req.body;
  if (!message || !message.trim()) return res.status(400).json({ error: '消息不能为空' });

  const model = (await pool.query('SELECT * FROM models WHERE id = $1 AND is_active = 1', [model_id])).rows[0];
  if (!model) return res.status(400).json({ error: '模型不存在或未启用' });
  model.api_key = decrypt(model.api_key);

  // Save user message
  await pool.query('INSERT INTO messages (session_id, role, content, attachments) VALUES ($1,$2,$3,$4)',
    [session_id, 'user', message, JSON.stringify(attachments || [])]);

  // Update session title if first message
  const msgCount = (await pool.query('SELECT COUNT(*) as c FROM messages WHERE session_id = $1', [session_id])).rows[0].c;
  if (msgCount <= 1) {
    const title = message.substring(0, 30) + (message.length > 30 ? '...' : '');
    await pool.query('UPDATE sessions SET title = $1, model_id = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $3',
      [title, model_id, session_id]);
  } else {
    await pool.query('UPDATE sessions SET model_id = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
      [model_id, session_id]);
  }

  // Build conversation history
  const history = (await pool.query('SELECT role, content, attachments FROM messages WHERE session_id = $1 ORDER BY id ASC', [session_id])).rows;

  const messages = [];
  if (user.system_prompt) messages.push({ role: 'system', content: user.system_prompt });

  for (const h of history) {
    const atts = JSON.parse(h.attachments || '[]');
    if (atts.length > 0 && h.role === 'user') {
      const content = [{ type: 'text', text: h.content }];
      for (const a of atts) {
        if (a.type === 'image') {
          content.push({ type: 'image_url', image_url: { url: a.data } });
        } else if (a.type === 'text') {
          content[0].text += `\n\n[文件: ${a.name}]\n${a.data}`;
        }
      }
      messages.push({ role: h.role, content });
    } else {
      messages.push({ role: h.role, content: h.content });
    }
  }

  // SSE headers
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');

  let fullResponse = '';

  try {
    const fetch = globalThis.fetch;
    const response = await fetch(model.api_base.replace(/\/$/, '') + '/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${model.api_key}`
      },
      body: JSON.stringify({
        model: model.model_id,
        messages,
        stream: true,
        max_tokens: model.max_tokens || 4096,
        temperature: model.temperature || 0.7
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      res.write(`data: ${JSON.stringify({ error: `API错误 (${response.status}): ${errText.substring(0, 200)}` })}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';

      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || !trimmed.startsWith('data: ')) continue;
        const data = trimmed.slice(6);
        if (data === '[DONE]') continue;

        try {
          const json = JSON.parse(data);
          const delta = json.choices?.[0]?.delta?.content;
          if (delta) {
            fullResponse += delta;
            res.write(`data: ${JSON.stringify({ content: delta })}\n\n`);
          }
        } catch { /* skip malformed */ }
      }
    }

    await pool.query('INSERT INTO messages (session_id, role, content) VALUES ($1,$2,$3)',
      [session_id, 'assistant', fullResponse]);

    res.write('data: [DONE]\n\n');
    res.end();
  } catch (err) {
    res.write(`data: ${JSON.stringify({ error: `请求失败: ${err.message}` })}\n\n`);
    res.write('data: [DONE]\n\n');
    res.end();
  }
}));

// ================================================================
// MODEL ROUTES
// ================================================================
app.get('/api/models', auth, ah(async (req, res) => {
  const models = (await pool.query(
    'SELECT id, display_name, provider, supports_vision, description, sort_order FROM models WHERE is_active = 1 ORDER BY sort_order ASC, id ASC'
  )).rows;
  res.json({ models });
}));

app.get('/api/admin/models', adminAuth, ah(async (req, res) => {
  const models = (await pool.query('SELECT * FROM models ORDER BY sort_order ASC, id ASC')).rows;
  res.json({ models: models.map(m => ({ ...m, api_key: maskKey(m.api_key) })) });
}));

app.post('/api/admin/models', adminAuth, ah(async (req, res) => {
  const { display_name, provider, api_base, api_key, model_id, supports_vision, max_tokens, temperature, description } = req.body;
  if (!display_name || !api_base || !api_key || !model_id) return res.status(400).json({ error: '缺少必填字段' });
  const result = await pool.query(
    `INSERT INTO models (display_name, provider, api_base, api_key, model_id, supports_vision, max_tokens, temperature, description)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
    [display_name, provider || '', api_base, encrypt(api_key), model_id,
      supports_vision ? 1 : 0, max_tokens || 4096, temperature || 0.7, description || '']
  );
  res.json({ id: result.rows[0].id, success: true });
}));

app.put('/api/admin/models/:id', adminAuth, ah(async (req, res) => {
  const { display_name, provider, api_base, api_key, model_id, supports_vision, max_tokens, temperature, description, is_active, sort_order } = req.body;
  const model = (await pool.query('SELECT * FROM models WHERE id = $1', [req.params.id])).rows[0];
  if (!model) return res.status(404).json({ error: '模型不存在' });
  const finalApiKey = (api_key && !api_key.startsWith('enc:') && !api_key.includes('****')) ? encrypt(api_key) : model.api_key;
  await pool.query(
    `UPDATE models SET
      display_name = $1, provider = $2, api_base = $3, api_key = $4, model_id = $5,
      supports_vision = $6, max_tokens = $7, temperature = $8, description = $9,
      is_active = $10, sort_order = $11 WHERE id = $12`,
    [display_name ?? model.display_name, provider ?? model.provider,
      api_base ?? model.api_base, finalApiKey, model_id ?? model.model_id,
      supports_vision !== undefined ? (supports_vision ? 1 : 0) : model.supports_vision,
      max_tokens ?? model.max_tokens, temperature ?? model.temperature,
      description ?? model.description, is_active !== undefined ? (is_active ? 1 : 0) : model.is_active,
      sort_order ?? model.sort_order, req.params.id]
  );
  res.json({ success: true });
}));

// ---------- Model Connection Test ----------
app.post('/api/admin/models/:id/test', adminAuth, ah(async (req, res) => {
  const model = (await pool.query('SELECT * FROM models WHERE id = $1', [req.params.id])).rows[0];
  if (!model) return res.status(404).json({ error: '模型不存在' });
  model.api_key = decrypt(model.api_key);

  const startTime = Date.now();
  try {
    const fetch = globalThis.fetch;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);

    const response = await fetch(model.api_base.replace(/\/$/, '') + '/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${model.api_key}`
      },
      body: JSON.stringify({
        model: model.model_id,
        messages: [{ role: 'user', content: 'Hi' }],
        max_tokens: 5,
        stream: false
      }),
      signal: controller.signal
    });
    clearTimeout(timeout);

    const latency = Date.now() - startTime;

    if (response.ok) {
      let modelResponse = '';
      try {
        const data = await response.json();
        modelResponse = data.choices?.[0]?.message?.content || '(空回复)';
      } catch {}
      res.json({
        success: true,
        latency: `${latency}ms`,
        status: response.status,
        response: modelResponse.substring(0, 200)
      });
    } else {
      const errText = await response.text().catch(() => '');
      res.json({
        success: false,
        latency: `${latency}ms`,
        status: response.status,
        error: `HTTP ${response.status}: ${errText.substring(0, 300)}`
      });
    }
  } catch (err) {
    const latency = Date.now() - startTime;
    const errorMsg = err.name === 'AbortError' ? '请求超时（15秒）' : err.message;
    res.json({ success: false, latency: `${latency}ms`, status: 0, error: errorMsg });
  }
}));

app.delete('/api/admin/models/:id', adminAuth, ah(async (req, res) => {
  await pool.query('DELETE FROM models WHERE id = $1', [req.params.id]);
  res.json({ success: true });
}));

// ================================================================
// USER SETTINGS ROUTES
// ================================================================
app.put('/api/user/profile', auth, ah(async (req, res) => {
  const { nickname, avatar } = req.body;
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  await pool.query('UPDATE users SET nickname = $1, avatar = $2 WHERE id = $3',
    [nickname ?? user.nickname, avatar ?? user.avatar, req.user.id]);
  const updated = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  res.json({ user: sanitizeUser(updated) });
}));

app.put('/api/user/password', auth, ah(async (req, res) => {
  const { old_password, new_password } = req.body;
  if (!new_password || new_password.length < 4) return res.status(400).json({ error: '新密码至少 4 位' });
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  if (!bcrypt.compareSync(old_password, user.password_hash)) return res.status(400).json({ error: '旧密码错误' });
  const hash = bcrypt.hashSync(new_password, 10);
  await pool.query('UPDATE users SET password_hash = $1, must_change_pw = 0 WHERE id = $2', [hash, req.user.id]);
  res.json({ success: true });
}));

app.put('/api/user/system-prompt', auth, ah(async (req, res) => {
  await pool.query('UPDATE users SET system_prompt = $1 WHERE id = $2', [req.body.system_prompt || '', req.user.id]);
  res.json({ success: true });
}));

app.delete('/api/user/data', auth, ah(async (req, res) => {
  await pool.query('DELETE FROM sessions WHERE user_id = $1', [req.user.id]);
  res.json({ success: true });
}));

// ================================================================
// ACTIVATION ROUTES
// ================================================================
app.post('/api/activate', rateLimit(20, 3600000), auth, ah(async (req, res) => {
  const { code } = req.body;
  if (!code) return res.status(400).json({ error: '请输入激活码' });

  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  if (user.is_admin) return res.json({ success: true, message: '管理员无需激活' });
  if (user.activated && user.expires_at && new Date(user.expires_at) > new Date()) {
    return res.status(400).json({ error: '当前激活仍然有效', expires_at: user.expires_at });
  }

  const record = (await pool.query('SELECT * FROM activation_codes WHERE code = $1', [code.trim().toUpperCase()])).rows[0];
  if (!record) return res.status(400).json({ error: '激活码不存在' });
  if (record.status === 'revoked') return res.status(400).json({ error: '该激活码已被废除' });
  if (record.status === 'used') return res.status(400).json({ error: '该激活码已被使用' });

  const now = new Date();
  const expires = new Date(now.getTime() + record.duration_days * 24 * 60 * 60 * 1000);

  await pool.query(
    `UPDATE activation_codes SET status = 'used', activated_at = $1, expires_at = $2, used_by_user_id = $3 WHERE id = $4`,
    [now.toISOString(), expires.toISOString(), user.id, record.id]
  );
  await pool.query(
    `UPDATE users SET activated = 1, activation_code = $1, activated_at = $2, expires_at = $3 WHERE id = $4`,
    [record.code, now.toISOString(), expires.toISOString(), user.id]
  );

  const updated = (await pool.query('SELECT * FROM users WHERE id = $1', [user.id])).rows[0];
  res.json({ success: true, user: sanitizeUser(updated), expires_at: expires.toISOString() });
}));

app.get('/api/activation/status', auth, ah(async (req, res) => {
  const user = (await pool.query(
    'SELECT activated, activated_at, expires_at, activation_code FROM users WHERE id = $1', [req.user.id]
  )).rows[0];
  const full = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  res.json({
    ...user,
    activated: !!user.activated,
    is_valid: checkActivated(full)
  });
}));

// ================================================================
// ADMIN: ACTIVATION CODES
// ================================================================
app.get('/api/admin/codes', adminAuth, ah(async (req, res) => {
  const codes = (await pool.query(`
    SELECT c.*, u.username as used_by_username
    FROM activation_codes c
    LEFT JOIN users u ON c.used_by_user_id = u.id
    ORDER BY c.created_at DESC
  `)).rows;
  res.json({ codes });
}));

app.post('/api/admin/codes/generate', adminAuth, ah(async (req, res) => {
  const { count, duration_days } = req.body;
  const n = Math.min(Math.max(parseInt(count) || 1, 1), 500);
  const days = parseInt(duration_days) || 30;
  const validDays = [30, 90, 180, 365].includes(days) ? days : 30;

  const codes = [];
  for (let i = 0; i < n; i++) {
    let code;
    do {
      code = generateActivationCode();
    } while ((await pool.query('SELECT id FROM activation_codes WHERE code = $1', [code])).rows.length);
    await pool.query('INSERT INTO activation_codes (code, duration_days) VALUES ($1,$2)', [code, validDays]);
    codes.push({ code, duration_days: validDays });
  }
  res.json({ codes, count: codes.length });
}));

app.put('/api/admin/codes/:id/revoke', adminAuth, ah(async (req, res) => {
  const record = (await pool.query('SELECT * FROM activation_codes WHERE id = $1', [req.params.id])).rows[0];
  if (!record) return res.status(404).json({ error: '激活码不存在' });
  if (record.status === 'revoked') return res.status(400).json({ error: '该激活码已被废除' });

  await pool.query('UPDATE activation_codes SET status = $1 WHERE id = $2', ['revoked', req.params.id]);
  if (record.used_by_user_id) {
    await pool.query('UPDATE users SET activated = 0 WHERE id = $1', [record.used_by_user_id]);
  }
  res.json({ success: true });
}));

app.delete('/api/admin/codes/:id', adminAuth, ah(async (req, res) => {
  await pool.query('DELETE FROM activation_codes WHERE id = $1', [req.params.id]);
  res.json({ success: true });
}));

// ================================================================
// ADMIN: USERS
// ================================================================
app.get('/api/admin/users', adminAuth, ah(async (req, res) => {
  const users = (await pool.query(`
    SELECT u.*,
      (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id) as session_count,
      (SELECT COUNT(*) FROM messages m JOIN sessions s ON m.session_id = s.id WHERE s.user_id = u.id) as message_count
    FROM users u ORDER BY u.created_at DESC
  `)).rows;
  res.json({ users: users.map(sanitizeUser) });
}));

app.put('/api/admin/users/:id/toggle', adminAuth, ah(async (req, res) => {
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id])).rows[0];
  if (!user) return res.status(404).json({ error: '用户不存在' });
  if (user.is_admin) return res.status(400).json({ error: '不能禁用管理员' });
  await pool.query('UPDATE users SET is_active = $1 WHERE id = $2', [user.is_active ? 0 : 1, req.params.id]);
  res.json({ success: true });
}));

app.put('/api/admin/users/:id/deactivate', adminAuth, ah(async (req, res) => {
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id])).rows[0];
  if (!user) return res.status(404).json({ error: '用户不存在' });
  if (user.is_admin) return res.status(400).json({ error: '不能操作管理员' });
  await pool.query('UPDATE users SET activated = 0, activation_code = NULL, activated_at = NULL, expires_at = NULL WHERE id = $1', [req.params.id]);
  if (user.activation_code) {
    await pool.query('UPDATE activation_codes SET status = $1 WHERE code = $2', ['revoked', user.activation_code]);
  }
  res.json({ success: true });
}));

// ================================================================
// ADMIN: STATISTICS
// ================================================================
app.get('/api/admin/stats', adminAuth, ah(async (req, res) => {
  const q = async (sql, params = []) => (await pool.query(sql, params)).rows[0];
  const stats = {
    total_users: (await q('SELECT COUNT(*) as c FROM users WHERE is_admin = 0')).c,
    active_users: (await q('SELECT COUNT(*) as c FROM users WHERE is_active = 1 AND is_admin = 0')).c,
    activated_users: (await q('SELECT COUNT(*) as c FROM users WHERE activated = 1 AND is_admin = 0')).c,
    total_sessions: (await q('SELECT COUNT(*) as c FROM sessions')).c,
    total_messages: (await q('SELECT COUNT(*) as c FROM messages')).c,
    total_models: (await q('SELECT COUNT(*) as c FROM models')).c,
    active_models: (await q('SELECT COUNT(*) as c FROM models WHERE is_active = 1')).c,
    total_codes: (await q('SELECT COUNT(*) as c FROM activation_codes')).c,
    used_codes: (await q("SELECT COUNT(*) as c FROM activation_codes WHERE status = 'used'")).c,
    unused_codes: (await q("SELECT COUNT(*) as c FROM activation_codes WHERE status = 'unused'")).c,
    revoked_codes: (await q("SELECT COUNT(*) as c FROM activation_codes WHERE status = 'revoked'")).c,
    recent_users: (await pool.query(`SELECT username, created_at FROM users WHERE is_admin = 0 ORDER BY created_at DESC LIMIT 5`)).rows,
    recent_messages: (await pool.query(`
      SELECT m.role, m.created_at, s.title, u.username
      FROM messages m JOIN sessions s ON m.session_id = s.id JOIN users u ON s.user_id = u.id
      ORDER BY m.created_at DESC LIMIT 10
    `)).rows
  };
  res.json({ stats });
}));

// ================================================================
// ADMIN: CONVERSATION MONITOR
// ================================================================
app.get('/api/admin/sessions', adminAuth, ah(async (req, res) => {
  const sessions = (await pool.query(`
    SELECT s.*, u.username, m.display_name as model_name,
      (SELECT COUNT(*) FROM messages WHERE session_id = s.id) as message_count
    FROM sessions s
    LEFT JOIN users u ON s.user_id = u.id
    LEFT JOIN models m ON s.model_id = m.id
    ORDER BY s.updated_at DESC
    LIMIT 200
  `)).rows;
  res.json({ sessions });
}));

app.get('/api/admin/sessions/:id/messages', adminAuth, ah(async (req, res) => {
  const messages = (await pool.query('SELECT * FROM messages WHERE session_id = $1 ORDER BY id ASC', [req.params.id])).rows;
  const session = (await pool.query(`
    SELECT s.*, u.username FROM sessions s LEFT JOIN users u ON s.user_id = u.id WHERE s.id = $1
  `, [req.params.id])).rows[0];
  res.json({ session, messages });
}));

app.delete('/api/admin/sessions/:id', adminAuth, ah(async (req, res) => {
  await pool.query('DELETE FROM sessions WHERE id = $1', [req.params.id]);
  res.json({ success: true });
}));

// ================================================================
// FILE UPLOAD (memory storage)
// ================================================================
app.post('/api/upload', auth, upload.array('files', 5), ah(async (req, res) => {
  const user = (await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id])).rows[0];
  if (!checkActivated(user)) return res.status(403).json({ error: '未激活或已过期' });

  const results = [];
  for (const file of req.files) {
    const ext = path.extname(file.originalname).toLowerCase();
    const isImage = ['.jpg', '.jpeg', '.png', '.gif', '.webp'].includes(ext);

    if (isImage) {
      const base64 = `data:${file.mimetype};base64,${file.buffer.toString('base64')}`;
      results.push({ type: 'image', name: file.originalname, data: base64, size: file.size });
    } else {
      const content = file.buffer.toString('utf-8');
      results.push({ type: 'text', name: file.originalname, data: content.substring(0, 50000), size: file.size });
    }
  }
  res.json({ files: results });
}));

// ================================================================
// ERROR HANDLER (returns JSON for /api, prevents HTML leak)
// ================================================================
app.use((err, req, res, next) => {
  console.error('[API Error]', err && err.message);
  if (req.path && req.path.startsWith('/api')) {
    return res.status(err.status || 500).json({ error: '服务器内部错误' });
  }
  next(err);
});

// ================================================================
// PAGE ROUTES
// ================================================================
app.get('/login', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'login.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'admin.html')));
app.get('*', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'index.html')));

// Only listen when run directly (local dev), not as a serverless function
if (require.main === module) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`大胜顶尖模型站 running on port ${PORT}`);
  });
}

module.exports = app;
