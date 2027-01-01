const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
const required = ['DATABASE_URL', 'SESSION_SECRET', 'ADMIN_EMAIL'];
for (const key of required) if (!process.env[key]) throw new Error('Missing environment variable: ' + key);
if (process.env.NODE_ENV === 'production') app.set('trust proxy', 1);

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes('sslmode=require') ? { rejectUnauthorized: false } : undefined
});

app.use(express.json({ limit: '20kb' }));
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 1000 * 60 * 60 * 24 * 7 }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const emailValid = v => typeof v === 'string' && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const safeUser = u => ({ id: u.id, email: u.email, role: u.role, created_at: u.created_at });
const requireLogin = (req,res,next) => req.session.userId ? next() : res.status(401).json({ error: 'Tafadhali ingia kwanza.' });
const requireAdmin = async (req,res,next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Login inahitajika.' });
    const result = await pool.query('SELECT id,email,role FROM users WHERE id=$1', [req.session.userId]);
    if (!result.rowCount || result.rows[0].role !== 'admin' || result.rows[0].email !== process.env.ADMIN_EMAIL.toLowerCase()) return res.status(403).json({ error: 'Huna ruhusa ya admin.' });
    req.admin = result.rows[0]; next();
  } catch (e) { next(e); }
};

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query('UPDATE users SET role = CASE WHEN lower(email)=$1 THEN \'admin\' ELSE \'user\' END', [process.env.ADMIN_EMAIL.toLowerCase()]);
}
app.post('/api/register', authLimiter, async (req,res,next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = req.body.password;
    if (!emailValid(email) || typeof password !== 'string' || password.length < 10 || password.length > 72)
      return res.status(400).json({ error: 'Weka email sahihi na password yenye herufi angalau 10 (hadi 72).' });
    const hash = await bcrypt.hash(password, 12);
    const role = email === process.env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'user';
    const q = await pool.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3) RETURNING id,email,role,created_at', [email,hash,role]);
    req.session.userId = q.rows[0].id;
    res.status(201).json({ user: safeUser(q.rows[0]) });
  } catch (e) { if (e.code === '23505') return res.status(409).json({ error: 'Email hii tayari imesajiliwa.' }); next(e); }
});
app.post('/api/login', authLimiter, async (req,res,next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = req.body.password;
    const q = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
    if (!q.rowCount || typeof password !== 'string' || !(await bcrypt.compare(password, q.rows[0].password_hash)))
      return res.status(401).json({ error: 'Email au password si sahihi.' });
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = q.rows[0].id;
      res.json({ user: safeUser(q.rows[0]) });
    });
  } catch (e) { next(e); }
});
app.get('/api/me', async (req,res,next) => {
  try {
    if (!req.session.userId) return res.json({ user: null });
    const q = await pool.query('SELECT id,email,role,created_at FROM users WHERE id=$1', [req.session.userId]);
    if (!q.rowCount) return res.json({ user: null });
    res.json({ user: safeUser(q.rows[0]) });
  } catch(e) { next(e); }
});
app.post('/api/logout', (req,res) => req.session.destroy(() => res.clearCookie('connect.sid').json({ ok: true })));
app.get('/api/admin/stats', requireAdmin, async (req,res,next) => {
  try {
    const [total, recent] = await Promise.all([
      pool.query('SELECT COUNT(*)::int AS count FROM users'),
      pool.query('SELECT id,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 50')
    ]);
    res.json({ totalUsers: total.rows[0].count, users: recent.rows });
  } catch(e) { next(e); }
});
app.get('/admin', (req,res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.use(express.static(__dirname));
app.use((err,req,res,next) => { console.error(err); res.status(500).json({ error: 'Hitilafu ya server. Jaribu tena.' }); });

init().then(() => app.listen(process.env.PORT || 3000, () => console.log('ICONIC SONG server ready')))
  .catch(err => { console.error('Database startup failed:', err); process.exit(1); });
