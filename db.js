const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const pool = new Pool({
  connectionString: process.env.POSTGRES_URL || process.env.DATABASE_URL,
  ssl: (process.env.POSTGRES_URL || process.env.DATABASE_URL) ? { rejectUnauthorized: false } : false,
  max: 5
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      is_admin INTEGER DEFAULT 0,
      is_active INTEGER DEFAULT 1,
      nickname TEXT DEFAULT '',
      avatar TEXT DEFAULT '',
      system_prompt TEXT DEFAULT '',
      activated INTEGER DEFAULT 0,
      activation_code TEXT,
      must_change_pw INTEGER DEFAULT 0,
      activated_at TIMESTAMP,
      expires_at TIMESTAMP,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS models (
      id SERIAL PRIMARY KEY,
      display_name TEXT NOT NULL,
      provider TEXT DEFAULT '',
      api_base TEXT NOT NULL,
      api_key TEXT NOT NULL,
      model_id TEXT NOT NULL,
      supports_vision INTEGER DEFAULT 0,
      max_tokens INTEGER DEFAULT 4096,
      temperature REAL DEFAULT 0.7,
      description TEXT DEFAULT '',
      is_active INTEGER DEFAULT 1,
      sort_order INTEGER DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT DEFAULT '新对话',
      model_id INTEGER,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
      role TEXT NOT NULL,
      content TEXT NOT NULL,
      attachments TEXT DEFAULT '[]',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS activation_codes (
      id SERIAL PRIMARY KEY,
      code TEXT UNIQUE NOT NULL,
      duration_days INTEGER NOT NULL,
      status TEXT DEFAULT 'unused',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      activated_at TIMESTAMP,
      expires_at TIMESTAMP,
      used_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
    );
  `);

  const { rows } = await pool.query('SELECT id FROM users WHERE username = $1', ['dasheng']);
  if (rows.length === 0) {
    const hash = bcrypt.hashSync('511417', 10);
    await pool.query(
      'INSERT INTO users (username, password_hash, is_admin, is_active, activated, nickname, must_change_pw) VALUES ($1,$2,1,1,1,$3,1)',
      ['dasheng', hash, '管理员']
    );
    console.log('[DB] Admin account created: dasheng (must change password on first login)');
  }
}

function generateActivationCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = () => {
    let s = '';
    for (let i = 0; i < 4; i++) s += chars[Math.floor(Math.random() * chars.length)];
    return s;
  };
  return `DASHENG-${seg()}-${seg()}-${seg()}`;
}

function generateSessionId() {
  return Date.now().toString(36) + Math.random().toString(36).substring(2, 10);
}

module.exports = { pool, initDB, generateActivationCode, generateSessionId };
