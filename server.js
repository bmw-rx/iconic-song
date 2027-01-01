const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const dns = require('dns').promises;
const { Readable } = require('stream');

const app = express();
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.SESSION_SECRET) console.warn('[AI Studio] SESSION_SECRET not set — using ephemeral session secret');
app.set('trust proxy', 1);

// In-memory mock fallback for environments without a reachable PostgreSQL database.
function createMockPool() {
  const users = [];
  const songs = [];
  const playlists = [];
  const playlistSongs = [];
  const playlistExt = [];
  let nextUserId = 1, nextSongId = 1, nextPlaylistId = 1;
  const dupError = () => Object.assign(new Error('duplicate key value violates unique constraint'), { code: '23505' });
  const songPublic = s => ({
    id: s.id, title: s.title, artist: s.artist, caption: s.caption, mood: s.mood,
    created_at: s.created_at, cover_mime: s.cover_mime, duration_seconds: s.duration_seconds
  });
  return {
    async query(text, params = []) {
      const q = String(text).replace(/\s+/g, ' ').trim();
      if (/^(CREATE|ALTER) TABLE/i.test(q) || /^UPDATE users SET role/i.test(q) || /^DELETE FROM songs WHERE \(title, artist\)/i.test(q) || q === 'SELECT 1') {
        return { rows: [], rowCount: 0 };
      }
      if (/^SELECT id,email,role FROM users WHERE id=\$1$/i.test(q)) {
        const u = users.find(x => String(x.id) === String(params[0]));
        return { rows: u ? [{ id: u.id, email: u.email, role: u.role }] : [], rowCount: u ? 1 : 0 };
      }
      if (/^SELECT id,email,role,display_name,created_at FROM users WHERE id=\$1$/i.test(q) || /^SELECT id,email,role,created_at FROM users WHERE id=\$1$/i.test(q)) {
        const u = users.find(x => String(x.id) === String(params[0]));
        return { rows: u ? [{ id: u.id, email: u.email, role: u.role, display_name: u.display_name || '', created_at: u.created_at }] : [], rowCount: u ? 1 : 0 };
      }
      if (/^UPDATE users SET display_name=\$1 WHERE id=\$2 RETURNING/i.test(q)) {
        const u = users.find(x => String(x.id) === String(params[1]));
        if (!u) return { rows: [], rowCount: 0 };
        u.display_name = params[0];
        return { rows: [{ id: u.id, email: u.email, role: u.role, display_name: u.display_name, created_at: u.created_at }], rowCount: 1 };
      }
      if (/^SELECT \* FROM users WHERE email=\$1$/i.test(q)) {
        const u = users.find(x => x.email === String(params[0]).toLowerCase());
        return { rows: u ? [u] : [], rowCount: u ? 1 : 0 };
      }
      if (/^INSERT INTO users/i.test(q)) {
        const email = String(params[0]).toLowerCase();
        if (users.some(x => x.email === email)) throw dupError();
        const u = { id: nextUserId++, email, password_hash: params[1], role: params[2], display_name: params[3] || email.split('@')[0], created_at: new Date().toISOString() };
        users.push(u);
        return { rows: [{ id: u.id, email: u.email, role: u.role, display_name: u.display_name, created_at: u.created_at }], rowCount: 1 };
      }
      if (/^SELECT COUNT\(\*\)::int AS count FROM users$/i.test(q)) {
        return { rows: [{ count: users.length }], rowCount: 1 };
      }
      if (/^SELECT COUNT\(\*\)::int AS count FROM songs WHERE uploader_id = \$1$/i.test(q)) {
        return { rows: [{ count: songs.filter(s => String(s.uploader_id) === String(params[0])).length }], rowCount: 1 };
      }
      if (/^SELECT id,email,role,created_at FROM users ORDER BY created_at DESC/i.test(q)) {
        const rows = [...users].reverse().slice(0, 100).map(u => ({ id: u.id, email: u.email, role: u.role, created_at: u.created_at }));
        return { rows, rowCount: rows.length };
      }
      if (/^SELECT id,title,artist,caption,mood,created_at FROM songs ORDER BY created_at DESC$/i.test(q)) {
        const rows = [...songs].reverse().map(s => ({ id: s.id, title: s.title, artist: s.artist, caption: s.caption, mood: s.mood, created_at: s.created_at }));
        return { rows, rowCount: rows.length };
      }
      if (/^SELECT id,title,artist,caption,mood,created_at,cover_mime,duration_seconds FROM songs ORDER BY created_at DESC$/i.test(q)) {
        const rows = [...songs].reverse().map(songPublic);
        return { rows, rowCount: rows.length };
      }
      if (/^INSERT INTO songs/i.test(q)) {
        const s = {
          id: nextSongId++, title: params[0], artist: params[1], caption: params[2], mood: params[3],
          audio_data: params[4], audio_mime: params[5], cover_data: params[6], cover_mime: params[7],
          uploader_id: params[8] ?? null, duration_seconds: null, created_at: new Date().toISOString()
        };
        songs.push(s);
        return { rows: [{ id: s.id, title: s.title, artist: s.artist, caption: s.caption, mood: s.mood, created_at: s.created_at }], rowCount: 1 };
      }
      if (/^DELETE FROM songs WHERE id=\$1$/i.test(q)) {
        const idx = songs.findIndex(x => String(x.id) === String(params[0]));
        if (idx >= 0) {
          const [removed] = songs.splice(idx, 1);
          for (let i = playlistSongs.length - 1; i >= 0; i--) {
            if (String(playlistSongs[i].song_id) === String(removed.id)) playlistSongs.splice(i, 1);
          }
          return { rows: [{ id: removed.id }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      }
      if (/^SELECT id FROM songs WHERE lower\(title\)=lower\(\$1\) AND lower\(artist\)=lower\(\$2\) LIMIT 1$/i.test(q)) {
        const s = songs.find(x => x.title.toLowerCase() === String(params[0]).toLowerCase() && x.artist.toLowerCase() === String(params[1]).toLowerCase());
        return { rows: s ? [{ id: s.id }] : [], rowCount: s ? 1 : 0 };
      }
      if (/^SELECT id FROM songs WHERE id=\$1$/i.test(q)) {
        const s = songs.find(x => String(x.id) === String(params[0]));
        return { rows: s ? [{ id: s.id }] : [], rowCount: s ? 1 : 0 };
      }
      if (/^SELECT audio_data,audio_mime,cover_data,cover_mime FROM songs WHERE id=\$1$/i.test(q)) {
        const s = songs.find(x => String(x.id) === String(params[0]));
        return { rows: s ? [{ audio_data: s.audio_data, audio_mime: s.audio_mime, cover_data: s.cover_data, cover_mime: s.cover_mime }] : [], rowCount: s ? 1 : 0 };
      }
      if (/^SELECT .* FROM playlist_songs ps JOIN songs s ON s\.id = ps\.song_id/i.test(q)) {
        const rows = playlistSongs
          .filter(ps => String(ps.playlist_id) === String(params[0]))
          .map(ps => songs.find(s => String(s.id) === String(ps.song_id)))
          .filter(Boolean)
          .map(songPublic);
        return { rows, rowCount: rows.length };
      }
      if (/^SELECT .* FROM playlist_external_songs WHERE playlist_id=\$1/i.test(q)) {
        const rows = playlistExt.filter(pe => String(pe.playlist_id) === String(params[0]));
        return { rows, rowCount: rows.length };
      }
      if (/^SELECT .* FROM playlists p WHERE p\.owner_id = \$1/i.test(q)) {
        const rows = playlists
          .filter(p => String(p.owner_id) === String(params[0]))
          .reverse()
          .map(p => ({
            id: p.id, name: p.name, share_token: p.share_token, created_at: p.created_at,
            count: playlistSongs.filter(ps => String(ps.playlist_id) === String(p.id)).length
                 + playlistExt.filter(pe => String(pe.playlist_id) === String(p.id)).length
          }));
        return { rows, rowCount: rows.length };
      }
      if (/^SELECT COUNT\(\*\)::int AS count FROM playlists WHERE owner_id = \$1$/i.test(q)) {
        return { rows: [{ count: playlists.filter(p => String(p.owner_id) === String(params[0])).length }], rowCount: 1 };
      }
      if (/^INSERT INTO playlists/i.test(q)) {
        const p = { id: nextPlaylistId++, name: params[0], owner_id: params[1], share_token: params[2], created_at: new Date().toISOString() };
        playlists.push(p);
        return { rows: [{ id: p.id, name: p.name, share_token: p.share_token, created_at: p.created_at }], rowCount: 1 };
      }
      if (/^SELECT id,name,share_token,created_at FROM playlists WHERE share_token=\$1$/i.test(q)) {
        const p = playlists.find(x => x.share_token === String(params[0]));
        return { rows: p ? [{ id: p.id, name: p.name, share_token: p.share_token, created_at: p.created_at }] : [], rowCount: p ? 1 : 0 };
      }
      if (/^SELECT id,name,share_token,created_at FROM playlists WHERE id=\$1 AND owner_id=\$2$/i.test(q)) {
        const p = playlists.find(x => String(x.id) === String(params[0]) && String(x.owner_id) === String(params[1]));
        return { rows: p ? [{ id: p.id, name: p.name, share_token: p.share_token, created_at: p.created_at }] : [], rowCount: p ? 1 : 0 };
      }
      if (/^SELECT id FROM playlists WHERE id=\$1 AND owner_id=\$2$/i.test(q)) {
        const p = playlists.find(x => String(x.id) === String(params[0]) && String(x.owner_id) === String(params[1]));
        return { rows: p ? [{ id: p.id }] : [], rowCount: p ? 1 : 0 };
      }
      if (/^INSERT INTO playlist_songs/i.test(q)) {
        const exists = playlistSongs.some(ps => String(ps.playlist_id) === String(params[0]) && String(ps.song_id) === String(params[1]));
        if (exists) return { rows: [], rowCount: 0 };
        playlistSongs.push({ playlist_id: params[0], song_id: params[1], added_at: new Date().toISOString() });
        return { rows: [{ song_id: params[1] }], rowCount: 1 };
      }
      if (/^INSERT INTO playlist_external_songs/i.test(q)) {
        const exists = playlistExt.some(pe => String(pe.playlist_id) === String(params[0]) && String(pe.track_id) === String(params[1]));
        if (exists) return { rows: [], rowCount: 0 };
        playlistExt.push({
          playlist_id: params[0], track_id: params[1], title: params[2], artist: params[3],
          album: params[4], mood: params[5], cover_url: params[6], audio_url: params[7],
          duration: params[8], duration_seconds: params[9], added_at: new Date().toISOString()
        });
        return { rows: [{ track_id: params[1] }], rowCount: 1 };
      }
      if (/^DELETE FROM playlist_songs WHERE playlist_id=\$1 AND song_id=\$2$/i.test(q)) {
        const idx = playlistSongs.findIndex(ps => String(ps.playlist_id) === String(params[0]) && String(ps.song_id) === String(params[1]));
        if (idx >= 0) playlistSongs.splice(idx, 1);
        return { rows: [], rowCount: idx >= 0 ? 1 : 0 };
      }
      if (/^DELETE FROM playlist_external_songs WHERE playlist_id=\$1 AND track_id=\$2$/i.test(q)) {
        const idx = playlistExt.findIndex(pe => String(pe.playlist_id) === String(params[0]) && String(pe.track_id) === String(params[1]));
        if (idx >= 0) playlistExt.splice(idx, 1);
        return { rows: [], rowCount: idx >= 0 ? 1 : 0 };
      }
      if (/^DELETE FROM playlists WHERE id=\$1 AND owner_id=\$2 RETURNING id$/i.test(q)) {
        const idx = playlists.findIndex(p => String(p.id) === String(params[0]) && String(p.owner_id) === String(params[1]));
        if (idx >= 0) {
          const [removed] = playlists.splice(idx, 1);
          for (let i = playlistSongs.length - 1; i >= 0; i--) {
            if (String(playlistSongs[i].playlist_id) === String(removed.id)) playlistSongs.splice(i, 1);
          }
          for (let i = playlistExt.length - 1; i >= 0; i--) {
            if (String(playlistExt[i].playlist_id) === String(removed.id)) playlistExt.splice(i, 1);
          }
          return { rows: [{ id: removed.id }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      }
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return { query: this.query.bind(this), release: () => {} };
    },
    async end() {}
  };
}

let pool = createMockPool();
let sessionMiddleware = null;
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => (sessionMiddleware ? sessionMiddleware(req, res, next) : next()));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const uploadLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const emailValid = v => typeof v === 'string' && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const safeUser = u => ({ id: u.id, email: u.email, role: u.role, display_name: u.display_name || (u.email ? u.email.split('@')[0] : ''), created_at: u.created_at });
const requireAdmin = async (req,res,next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Login inahitajika.' });
    const result = await pool.query('SELECT id,email,role FROM users WHERE id=$1', [req.session.userId]);
    if (!result.rowCount || result.rows[0].role !== 'admin' || (ADMIN_EMAIL && result.rows[0].email !== ADMIN_EMAIL)) return res.status(403).json({ error: 'Huna ruhusa ya admin.' });
    req.admin = result.rows[0]; next();
  } catch (e) { next(e); }
};
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024, files: 2 },
  fileFilter: (req,file,cb) => {
    const ok = file.fieldname === 'audio'
      ? ['audio/mpeg','audio/mp3','audio/mp4','audio/aac','audio/ogg','audio/wav','audio/x-wav'].includes(file.mimetype)
      : file.fieldname === 'cover'
        ? ['image/jpeg','image/png','image/webp'].includes(file.mimetype)
        : false;
    cb(ok ? null : new Error('Aina ya file hairuhusiwi.'), ok);
  }
});

async function init() {
  let usePg = false;
  if (process.env.DATABASE_URL) {
    const pgPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_URL.includes('sslmode=require') ? { rejectUnauthorized: false } : undefined,
      connectionTimeoutMillis: 3000
    });
    try {
      await pgPool.query('SELECT 1');
      pool = pgPool;
      usePg = true;
    } catch (err) {
      console.warn('[AI Studio] Database not reachable — using in-memory mock store:', err.message);
      pgPool.end().catch(() => {});
    }
  } else {
    console.warn('[AI Studio] DATABASE_URL not set — using in-memory mock store');
  }
  sessionMiddleware = session({
    ...(usePg ? { store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }) } : {}),
    secret: SESSION_SECRET, resave: false, saveUninitialized: false,
    cookie: { httpOnly: true, secure: 'auto', sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 }
  });
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  if (ADMIN_EMAIL) {
    await pool.query('UPDATE users SET role = CASE WHEN lower(email)=$1 THEN \'admin\' ELSE \'user\' END', [ADMIN_EMAIL]);
  }
  await pool.query(`CREATE TABLE IF NOT EXISTS songs (
    id BIGSERIAL PRIMARY KEY, title VARCHAR(120) NOT NULL, artist VARCHAR(120) NOT NULL,
    caption VARCHAR(300) NOT NULL DEFAULT '', mood VARCHAR(40) NOT NULL DEFAULT 'Afrobeats',
    audio_data BYTEA NOT NULL, audio_mime VARCHAR(80) NOT NULL,
    cover_data BYTEA, cover_mime VARCHAR(80), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query('ALTER TABLE songs ADD COLUMN IF NOT EXISTS uploader_id BIGINT REFERENCES users(id) ON DELETE SET NULL');
  await pool.query('ALTER TABLE songs ADD COLUMN IF NOT EXISTS duration_seconds INTEGER');
  await pool.query(`CREATE TABLE IF NOT EXISTS playlists (
    id BIGSERIAL PRIMARY KEY, name VARCHAR(80) NOT NULL,
    owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_token VARCHAR(24) UNIQUE NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS playlist_songs (
    playlist_id BIGINT NOT NULL REFERENCES playlists(id) ON DELETE CASCADE,
    song_id BIGINT NOT NULL REFERENCES songs(id) ON DELETE CASCADE,
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (playlist_id, song_id)
  )`);
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name TEXT');
  await pool.query(`CREATE TABLE IF NOT EXISTS playlist_external_songs (
    playlist_id BIGINT NOT NULL REFERENCES playlists(id) ON DELETE CASCADE,
    track_id VARCHAR(80) NOT NULL,
    title VARCHAR(120) NOT NULL,
    artist VARCHAR(120) NOT NULL,
    album VARCHAR(120) NOT NULL DEFAULT '',
    mood VARCHAR(40) NOT NULL DEFAULT 'Afrobeats',
    cover_url TEXT,
    audio_url TEXT NOT NULL,
    duration VARCHAR(16) NOT NULL DEFAULT '',
    duration_seconds INTEGER,
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (playlist_id, track_id)
  )`);
  await pool.query("DELETE FROM songs WHERE (title, artist) IN (('Golden Hour','The Sunsets'),('Midnight Drive','Nova & Friends'),('Ocean Eyes','Mira Sol'),('Electric Dreams','Kairo'),('Safari Nights','Juma Wave'),('Soft Landing','Luna Grey'))");
}

function songDuration(seconds) {
  return Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0') : '';
}
function playlistSongJson(s) {
  return {
    id: s.id, title: s.title, artist: s.artist, caption: s.caption, mood: s.mood, created_at: s.created_at,
    album: s.caption || 'Uploaded',
    coverUrl: s.cover_mime ? '/api/songs/' + s.id + '/cover' : null,
    audioUrl: '/api/songs/' + s.id + '/audio',
    duration: songDuration(s.duration_seconds),
    source: 'uploaded',
    sourceLabel: 'Uploaded',
    downloadable: true
  };
}
function playlistExtJson(s) {
  return {
    id: s.track_id, title: s.title, artist: s.artist, caption: s.album || 'Full track', album: s.album || 'Full track',
    mood: s.mood || 'Afrobeats', coverUrl: s.cover_url || null, audioUrl: s.audio_url,
    duration: s.duration || songDuration(s.duration_seconds),
    durationSeconds: s.duration_seconds || null,
    source: 'full', sourceLabel: 'Full track', downloadable: true
  };
}
const playlistToken = () => crypto.randomBytes(9).toString('base64url');
const idOk = value => /^\d{1,12}$/.test(String(value));
async function playlistSongList(playlistId) {
  const [uploaded, ext] = await Promise.all([
    pool.query(
      `SELECT s.id,s.title,s.artist,s.caption,s.mood,s.created_at,s.cover_mime,s.duration_seconds
       FROM playlist_songs ps JOIN songs s ON s.id = ps.song_id
       WHERE ps.playlist_id = $1 ORDER BY ps.added_at ASC, s.id ASC`, [playlistId]),
    pool.query('SELECT track_id,title,artist,album,mood,cover_url,audio_url,duration,duration_seconds,added_at FROM playlist_external_songs WHERE playlist_id=$1 ORDER BY added_at ASC', [playlistId])
  ]);
  return [...uploaded.rows.map(playlistSongJson), ...ext.rows.map(playlistExtJson)];
}
app.post('/api/register', authLimiter, async (req,res,next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase(), password = req.body.password;
    const rawName = String(req.body.displayName || '').trim().slice(0, 60);
    if (!emailValid(email) || typeof password !== 'string' || password.length < 10 || password.length > 72) return res.status(400).json({ error: 'Weka email sahihi na password yenye herufi angalau 10 (hadi 72).' });
    const displayName = rawName || email.split('@')[0];
    const hash = await bcrypt.hash(password, 12), role = ADMIN_EMAIL && email === ADMIN_EMAIL ? 'admin' : 'user';
    const q = await pool.query('INSERT INTO users(email,password_hash,role,display_name) VALUES($1,$2,$3,$4) RETURNING id,email,role,display_name,created_at', [email,hash,role,displayName]);
    req.session.userId = q.rows[0].id; res.status(201).json({ user: safeUser(q.rows[0]) });
  } catch (e) { if (e.code === '23505') return res.status(409).json({ error: 'Email hii tayari imesajiliwa.' }); next(e); }
});
app.post('/api/login', authLimiter, async (req,res,next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase(), password = req.body.password;
    const q = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
    if (!q.rowCount || typeof password !== 'string' || !(await bcrypt.compare(password, q.rows[0].password_hash))) return res.status(401).json({ error: 'Email au password si sahihi.' });
    req.session.regenerate(err => { if (err) return next(err); req.session.userId = q.rows[0].id; res.json({ user: safeUser(q.rows[0]) }); });
  } catch (e) { next(e); }
});
app.get('/api/me', async (req,res,next) => {
  try { if (!req.session.userId) return res.json({ user: null }); const q = await pool.query('SELECT id,email,role,display_name,created_at FROM users WHERE id=$1', [req.session.userId]); res.json({ user: q.rowCount ? safeUser(q.rows[0]) : null }); }
  catch(e) { next(e); }
});
app.patch('/api/me', async (req,res,next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const displayName = String(req.body?.displayName || '').trim().slice(0, 60);
    if (!displayName) return res.status(400).json({ error: 'Weka jina lako.' });
    const q = await pool.query('UPDATE users SET display_name=$1 WHERE id=$2 RETURNING id,email,role,display_name,created_at', [displayName, req.session.userId]);
    if (!q.rowCount) return res.status(404).json({ error: 'Akaunti haikupatikana.' });
    res.json({ user: safeUser(q.rows[0]) });
  } catch (e) { next(e); }
});
app.get('/api/profile/stats', async (req,res,next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const [pl, up] = await Promise.all([
      pool.query('SELECT COUNT(*)::int AS count FROM playlists WHERE owner_id = $1', [req.session.userId]),
      pool.query('SELECT COUNT(*)::int AS count FROM songs WHERE uploader_id = $1', [req.session.userId])
    ]);
    res.json({ playlistsCount: pl.rows[0]?.count || 0, uploadsCount: up.rows[0]?.count || 0 });
  } catch (e) { next(e); }
});
app.post('/api/logout', (req,res) => req.session.destroy(() => res.clearCookie('connect.sid').json({ ok: true })));
app.get('/api/admin/stats', requireAdmin, async (req,res,next) => {
  try {
    const [total, recent, songs] = await Promise.all([
      pool.query('SELECT COUNT(*)::int AS count FROM users'),
      pool.query('SELECT id,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 100'),
      pool.query('SELECT id,title,artist,caption,mood,created_at FROM songs ORDER BY created_at DESC')
    ]);
    res.json({ totalUsers: total.rows[0].count, users: recent.rows, songs: songs.rows });
  } catch(e) { next(e); }
});
app.post('/api/admin/songs', requireAdmin, uploadLimiter, upload.fields([{name:'audio',maxCount:1},{name:'cover',maxCount:1}]), async (req,res,next) => {
  try {
    const {title,artist,caption='',mood='Afrobeats'} = req.body;
    const audio = req.files && req.files.audio && req.files.audio[0], cover = req.files && req.files.cover && req.files.cover[0];
    if (!title || title.trim().length > 120 || !artist || artist.trim().length > 120 || String(caption).length > 300 || !audio) return res.status(400).json({error:'Jaza jina la wimbo, msanii na chagua music file.'});
    const q = await pool.query(
      'INSERT INTO songs(title,artist,caption,mood,audio_data,audio_mime,cover_data,cover_mime) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,title,artist,caption,mood,created_at',
      [title.trim(),artist.trim(),String(caption).trim(),String(mood).slice(0,40),audio.buffer,audio.mimetype,cover?cover.buffer:null,cover?cover.mimetype:null]
    );
    res.status(201).json({song:q.rows[0]});
  } catch(e) { next(e); }
});
// Signed-in users may add audio they own or are licensed to share.
app.post('/api/songs', uploadLimiter, (req,res,next) => {
  if (!req.session.userId) return res.status(401).json({error:'Ingia kwenye akaunti kwanza.'});
  upload.fields([{name:'audio',maxCount:1},{name:'cover',maxCount:1}])(req,res,async err => {
    if (err) return next(err);
    try {
      const {title,artist,caption='',mood='Afrobeats'} = req.body;
      const audio = req.files && req.files.audio && req.files.audio[0];
      const cover = req.files && req.files.cover && req.files.cover[0];
      if (!title || !artist || title.trim().length > 120 || artist.trim().length > 120 || String(caption).length > 300 || !audio) {
        return res.status(400).json({error:'Jaza jina la wimbo, msanii na chagua audio file.'});
      }
      const q = await pool.query(
        'INSERT INTO songs(title,artist,caption,mood,audio_data,audio_mime,cover_data,cover_mime,uploader_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,title,artist,caption,mood,created_at',
        [title.trim(),artist.trim(),String(caption).trim(),String(mood).slice(0,40),audio.buffer,audio.mimetype,cover?cover.buffer:null,cover?cover.mimetype:null,req.session.userId]
      );
      const s=q.rows[0];
      res.status(201).json({song:{...s,coverUrl:cover?'/api/songs/'+s.id+'/cover':null,audioUrl:'/api/songs/'+s.id+'/audio'}});
    } catch(e) { next(e); }
  });
});
app.delete('/api/admin/songs/:id', requireAdmin, async (req,res,next) => {
  try { await pool.query('DELETE FROM songs WHERE id=$1',[req.params.id]); res.json({ok:true}); } catch(e){next(e);}
});

// Velixs NCS (NoCopyrightSounds royalty-free catalog). The API key stays on the server.
const NCS_API = 'https://api.velixs.com/v1/ncs';
const ncsCache = new Map();
const ncsHostAllowed = host => host === 'api.velixs.com' || host === 'ncs.io' || host.endsWith('.ncs.io');
const httpError = (status, message) => Object.assign(new Error(message), { status });

function ncsCacheGet(key) {
  const hit = ncsCache.get(key);
  if (!hit) return null;
  if (hit.expires < Date.now()) { ncsCache.delete(key); return null; }
  return hit.value;
}
function ncsCacheSet(key, value, ttlMs) {
  if (ncsCache.size > 200) ncsCache.clear();
  ncsCache.set(key, { value, expires: Date.now() + ttlMs });
}
async function ncsRequest(params) {
  const key = process.env.apikey;
  if (!key) throw httpError(503, 'Huduma ya nyimbo haijawekwa kwenye server.');
  const url = new URL(NCS_API);
  url.searchParams.set('apikey', key);
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') url.searchParams.set(name, value);
  }
  let response, body = null;
  try {
    response = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(20000) });
    body = await response.json();
  } catch { response = null; }
  if (!response || !response.ok || !body || body.success !== true) {
    console.error('NCS lookup failed:', body && body.message);
    throw httpError(502, 'Huduma ya nyimbo haipatikani kwa sasa. Jaribu tena baadaye.');
  }
  return body;
}
async function ncsFilters() {
  const cached = ncsCacheGet('filters');
  if (cached) return cached;
  const body = await ncsRequest({ action: 'filters' });
  const toList = items => (Array.isArray(items) ? items : [])
    .map(item => ({ id: String(item?.id ?? ''), name: String(item?.name ?? '') }))
    .filter(item => item.id && item.name);
  const filters = { genres: toList(body.data?.genres), moods: toList(body.data?.moods) };
  if (filters.genres.length) ncsCacheSet('filters', filters, 10 * 60 * 1000);
  return filters;
}
function ncsText(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (value && typeof value === 'object' && typeof value.name === 'string' && value.name.trim()) return value.name.trim();
  }
  return '';
}
function ncsNormalizeTrack(track) {
  if (!track || typeof track !== 'object') return null;
  const tid = ncsText(track.tid, track.track_id, track.trackId, track.id, track.uuid);
  const title = ncsText(track.title, track.name, track.song);
  if (!tid || !title) return null;
  return {
    tid, title,
    artist: ncsText(track.artist, track.channel, track.creator, track.author, track.uploader),
    genre: ncsText(track.genre, track.genre_name),
    mood: ncsText(track.mood, track.mood_name),
    version: ncsText(track.version),
    image: ncsText(track.image_url, track.image, track.thumbnail, track.thumb, track.cover, track.cover_url),
    attribution: ncsText(track.attribution_text, track.attribution)
  };
}
async function ncsTrackInfo(tid) {
  const body = await ncsRequest({ tid });
  const info = body.data || {};
  return {
    tid: String(info.tid || tid),
    title: ncsText(info.title),
    artist: ncsText(info.artist),
    genre: ncsText(info.genre),
    version: ncsText(info.version),
    downloadUrl: ncsText(info.download_url),
    imageUrl: ncsText(info.image_url),
    attribution: ncsText(info.attribution_text)
  };
}
async function ncsDownload(rawUrl, maxBytes) {
  let url;
  try { url = new URL(rawUrl); } catch { throw httpError(422, 'Link ya kupakua si sahihi.'); }
  if (url.protocol !== 'https:' || !ncsHostAllowed(url.hostname)) throw httpError(422, 'Link ya kupakua haikubaliwi.');
  let response;
  try {
    response = await fetch(url, { redirect: 'follow', headers: { 'User-Agent': 'ICONIC-SONG/1.0' }, signal: AbortSignal.timeout(40000) });
  } catch { throw httpError(502, 'Upakuaji umeshindikana. Jaribu tena.'); }
  const finalUrl = new URL(response.url || url.href);
  if (!response.ok || !response.body) throw httpError(502, 'Upakuaji umeshindikana (HTTP ' + response.status + ').');
  if (finalUrl.protocol !== 'https:' || !ncsHostAllowed(finalUrl.hostname)) throw httpError(422, 'Link ya kupakua haikubaliwi.');
  if (Number(response.headers.get('content-length') || 0) > maxBytes) throw httpError(422, 'Faili limezidi ukubwa unaoruhusiwa.');
  const chunks = [];
  let size = 0;
  for await (const chunk of Readable.fromWeb(response.body)) {
    size += chunk.length;
    if (size > maxBytes) throw httpError(422, 'Faili limezidi ukubwa unaoruhusiwa.');
    chunks.push(chunk);
  }
  return { buffer: Buffer.concat(chunks, size), contentType: (response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase() };
}
function ncsAudioMime(buffer, fallback) {
  if (buffer.length >= 12) {
    if (buffer[0] === 0x49 && buffer[1] === 0x44 && buffer[2] === 0x33) return 'audio/mpeg';
    if (buffer[0] === 0xff && (buffer[1] & 0xe0) === 0xe0) return 'audio/mpeg';
    if (buffer.toString('ascii', 4, 8) === 'ftyp') return 'audio/mp4';
    const signature = buffer.toString('ascii', 0, 4);
    if (signature === 'OggS') return 'audio/ogg';
    if (signature === 'RIFF') return 'audio/wav';
    if (signature === 'fLaC') return 'audio/flac';
  }
  return /^audio\//.test(fallback) ? fallback : null;
}
function ncsImageMime(buffer, fallback) {
  if (buffer.length >= 12) {
    if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'image/jpeg';
    if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) return 'image/png';
    if (buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  }
  return /^image\/(jpeg|png|webp)/.test(fallback) ? fallback : null;
}
function ncsMood(genre) {
  const name = String(genre || '').toLowerCase();
  if (/lofi|chill|ambient|rnb|r&b|pop|jazz|indie/.test(name)) return 'Chill';
  if (/trap|phonk|hip|jersey|drill/.test(name)) return 'Hip-hop';
  return 'Other';
}

app.get('/api/ncs/filters', async (req, res, next) => {
  try { res.json(await ncsFilters()); } catch (e) { next(e); }
});
app.get('/api/ncs/search', async (req, res, next) => {
  try {
    const query = String(req.query.q || '').trim().replace(/\s+/g, ' ');
    if (query.length < 2 || query.length > 80) return res.status(400).json({ error: 'Weka neno la kutafuta (herufi 2 hadi 80).' });
    const genre = String(req.query.genre || ''), mood = String(req.query.mood || '');
    const filters = await ncsFilters();
    if (genre && !filters.genres.some(g => g.id === genre)) return res.status(400).json({ error: 'Genre uliyochagua si sahihi.' });
    if (mood && !filters.moods.some(m => m.id === mood)) return res.status(400).json({ error: 'Mood uliyochagua si sahihi.' });
    const cacheKey = 'search:' + query.toLowerCase() + '|' + genre + '|' + mood;
    const cached = ncsCacheGet(cacheKey);
    if (cached) return res.json(cached);
    const body = await ncsRequest({ query, genre, mood });
    const raw = Array.isArray(body.data) ? body.data : Array.isArray(body.data?.tracks) ? body.data.tracks : [];
    const tracks = raw.map(ncsNormalizeTrack).filter(Boolean);
    const payload = { tracks, total: tracks.length, query };
    if (tracks.length) ncsCacheSet(cacheKey, payload, 2 * 60 * 1000);
    res.json(payload);
  } catch (e) { next(e); }
});
app.post('/api/ncs/import', uploadLimiter, async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const tid = String(req.body?.tid || '');
    if (!/^[A-Za-z0-9_-]{1,80}$/.test(tid)) return res.status(400).json({ error: 'Track ID si sahihi.' });
    const info = await ncsTrackInfo(tid);
    if (!info.title || !info.downloadUrl) return res.status(422).json({ error: 'NCS haitoi taarifa za wimbo huu kwa sasa.' });
    const duplicate = await pool.query('SELECT id FROM songs WHERE lower(title)=lower($1) AND lower(artist)=lower($2) LIMIT 1', [info.title, info.artist]);
    if (duplicate.rowCount) return res.status(409).json({ error: 'Wimbo huu tayari upo kwenye library.' });
    const audio = await ncsDownload(info.downloadUrl, 25 * 1024 * 1024);
    const audioMime = ncsAudioMime(audio.buffer, audio.contentType);
    if (!audioMime) return res.status(422).json({ error: 'Faili linalotoka kwenye NCS si la muziki.' });
    let cover = null, coverMime = null;
    if (info.imageUrl) {
      try {
        const image = await ncsDownload(info.imageUrl, 5 * 1024 * 1024);
        coverMime = ncsImageMime(image.buffer, image.contentType);
        if (coverMime) cover = image.buffer;
      } catch (e) { console.error('NCS cover download failed:', e.message); }
    }
    const caption = ('NCS · ' + [info.genre, info.version, info.attribution].filter(Boolean).join(' · ')).slice(0, 300);
    const inserted = await pool.query(
      'INSERT INTO songs(title,artist,caption,mood,audio_data,audio_mime,cover_data,cover_mime,uploader_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,title,artist,caption,mood,created_at',
      [info.title.slice(0, 120), (info.artist || 'Unknown artist').slice(0, 120), caption, ncsMood(info.genre), audio.buffer, audioMime, cover, coverMime, req.session.userId]
    );
    const song = inserted.rows[0];
    res.status(201).json({ song: { ...song, coverUrl: cover ? '/api/songs/' + song.id + '/cover' : null, audioUrl: '/api/songs/' + song.id + '/audio' } });
  } catch (e) { next(e); }
});

// Public feature flags so the frontend avoids needless failing requests when optional keys are unset.
app.get('/api/config', (req, res) => {
  res.json({
    youtubeEnabled: Boolean(process.env.YOUTUBE_API_KEY),
    ncsEnabled: Boolean(process.env.apikey)
  });
});

// Full-length live music catalog (no API key required):
// All tracks play start-to-finish via Audius and stream through our same-origin proxy
// so seeking, downloading, and browser offline caching all work reliably.
const catalogCache = new Map();
const AUDIUS_APP = 'iconic_song';
const AUDIUS_MOOD_QUERIES = {
  All: ['diamond platnumz', 'asake', 'wizkid', 'amapiano'],
  Bongo: ['diamond platnumz', 'barnaba diamond', 'yope diamond', 'harmonize'],
  Afrobeats: ['asake', 'wizkid ojuelegba', 'burna boy tshwala', 'afrobeats'],
  Amapiano: ['amapiano', 'tshwala bam', 'asake amapiano'],
  Chill: ['wizkid lagos vibes', 'chill afro', 'lo-fi'],
  'Hip-hop': ['hip hop', 'afro hip hop']
};
const AUDIUS_MOOD_GENRES = {
  All: '',
  Bongo: '',
  Afrobeats: '',
  Amapiano: '',
  Chill: 'Lo-Fi',
  'Hip-hop': 'Hip-Hop/Rap'
};
const BAD_AUDIUS_RE = /\b(type\s+beat|free\s+beat|bongo\s+flava\s+beat|afro\s*beat\s+instrumental|instrumental|inst\.|karaoke|podcast|radio\s+show|episode|shit|fuck|nsfw|snippet|snipet|acapella|a\s*capella|drum\s*kit|loop\s*kit|sample\s*pack|beat\s*pack|beat\s*tape)\b|\b(?:free|new|hot|hard|chill|sad|dark|slow|fast|afro|bongo|amapiano|drill|trap)\s+beats?\b|\bbeat\s*(?:20\d{2}|vol\.?\s*\d+|#\d+|\)|\]|$)/i;
function isBeatTrack(title, artist, genre, userQuery = '') {
  const q = String(userQuery || '').toLowerCase();
  if (/\b(beat|beats|instrumental|karaoke|acapella|type beat)\b/.test(q)) return false;
  const t = String(title || '');
  const a = String(artist || '');
  const g = String(genre || '');
  if (BAD_AUDIUS_RE.test(t)) return true;
  if (/^beats?$/i.test(g)) return true;
  if (/\bbeats?\b/i.test(t) && /\bbeats?\b/i.test(a)) return true;
  return false;
}
function isNoisyYouTubeVideo(title, channel, userQuery = '') {
  const q = String(userQuery || '').toLowerCase();
  const hay = (String(title || '') + ' ' + String(channel || '')).toLowerCase();
  if (!/\b(beat|beats|instrumental|karaoke|type beat)\b/.test(q)) {
    if (/\b(type\s*beat|free\s*beat|instrumental|karaoke|prod\.?\s*by.*beat|beat\s*20\d{2})\b/i.test(title)) return true;
  }
  if (!/\b(shorts|short|clip)\b/.test(q) && /#shorts\b/i.test(title)) return true;
  if (!/\b(reaction|reacts|interview|gossip|news|podcast|tutorial|lesson|review)\b/.test(q)) {
    if (/\b(reaction|reacting\s+to|interview|podcast|tutorial|guitar\s+lesson|piano\s+lesson|dance\s+tutorial|how\s+to\s+play|lyrics\s+explained)\b/i.test(hay)) return true;
  }
  return false;
}
function scoreYouTubeMatch(v, qLower) {
  const t = String(v.title || '').toLowerCase();
  const c = String(v.channel || '').toLowerCase();
  let score = 0;
  if (c.includes(qLower)) score += 35;
  if (t.includes(qLower)) score += 25;
  const tokens = qLower.split(/\s+/).filter(w => w.length >= 2);
  if (tokens.length && tokens.every(tok => (t + ' ' + c).includes(tok))) score += 20;
  if (/\bofficial\s*(music\s*)?video\b|\bofficial\s*audio\b|\bvisualizer\b/i.test(t)) score += 18;
  if (/\blive\b|\bperformance\b|\bstadium\b|\bconcert\b/i.test(t) && !/\blive\b/.test(qLower)) score -= 12;
  if (/\bmix\b|\bnonstop\b/i.test(t) && !/\bmix\b/.test(qLower)) score -= 10;
  if (/\bdance\s+video\b|\bchallenge\b/i.test(t) && !/\bdance\b/.test(qLower)) score -= 8;
  return score;
}

function fmtSeconds(sec) {
  const s = Math.round(Number(sec) || 0);
  if (s <= 0) return '';
  return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}
function cleanTitle(raw) {
  let s = String(raw || '')
    .replace(/\.(mp3|m4a|wav|aac|flac|ogg)$/i, '')
    .replace(/[\(\[]\s*(?:official(?:\s+(?:music\s+)?(?:video|audio|lyric(?:s|\s+video)?|visualizer))?|lyrics?(?:\s+video)?|visualizer|audio|hd|hq|320\s*kbps|mp3|full\s*(?:song|track|audio)|free\s*dl|download)\s*[\)\]]/ig, '')
    .replace(/[\(\[]\s*(?:trendybeatz|justnaija|naijaloaded|9jaflaver|tooxclusive|mp3bullet|mdundo|tubidy|fakaza|wapkiz|gbedu|hiphopkit|audiomack|spotify|apple\s*music)[^)\]]*[\)\]]?/ig, '')
    .replace(/\b(?:trendybeatz|justnaija|naijaloaded|9jaflaver|tooxclusive|mp3bullet|mdundo|tubidy|fakaza)(?:\.[a-z.]+)?\b/ig, '')
    .replace(/\[[A-Za-z0-9_-]{11}\]/g, '')
    .replace(/[_]+/g, ' ');
  const hyphenCount = (s.match(/-/g) || []).length;
  const spaceCount = (s.match(/\s/g) || []).length;
  // Convert slugged filenames like "BNXN-fka-Buju-GWAGWALADA-Ft-Kizz-Daniel" into readable titles
  if (hyphenCount >= 3 && hyphenCount >= spaceCount) {
    s = s.replace(/-+/g, ' ');
  }
  s = s
    .replace(/\bft\.?\s+/ig, 'ft. ')
    .replace(/\s*[\(\[]\s*$/g, '')
    .replace(/\s*[-–—|•]+\s*$/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
  return s;
}
function guessMood(text, fallback) {
  const t = String(text || '').toLowerCase();
  if (/bongo|tanzania|swahili|platnumz|barnaba|harmonize|yope|jux/.test(t)) return 'Bongo';
  if (/amapiano|tshwala|kabza|piano/.test(t)) return 'Amapiano';
  if (/afro|burna|asake|rema|wizkid|davido|ojuelegba|sungba|omo/.test(t)) return 'Afrobeats';
  if (/hip|rap|trap|drill/.test(t)) return 'Hip-hop';
  if (/chill|lo-?fi|ambient|r&b|soul/.test(t)) return 'Chill';
  return fallback && fallback !== 'All' ? fallback : 'Afrobeats';
}
const allowedArtworkUrls = new Set();
function registerArtworkUrl(url) {
  if (!url || !/^https:\/\//i.test(url)) return null;
  if (allowedArtworkUrls.size > 4000) allowedArtworkUrls.clear();
  allowedArtworkUrls.add(url);
  return '/api/artwork?url=' + encodeURIComponent(url);
}
function mapAudiusTrack(t, moodLabel) {
  const rawArt = t.artwork?.['1000x1000'] || t.artwork?.['480x480'] || t.artwork?.['150x150'] || null;
  const art = registerArtworkUrl(rawArt);
  const genreText = t.genre || 'Music';
  const title = cleanTitle(t.title);
  const artist = String(t.user?.name || 'Artist').trim().slice(0, 120);
  return {
    id: 'au-' + t.id,
    title: title || String(t.title).trim().slice(0, 120),
    artist,
    album: genreText,
    caption: genreText + ' · Full track',
    mood: moodLabel && moodLabel !== 'All' ? moodLabel : guessMood(genreText + ' ' + title, 'Afrobeats'),
    coverUrl: art,
    audioUrl: '/api/audius/' + encodeURIComponent(t.id) + '/stream',
    durationSeconds: Number(t.duration),
    duration: fmtSeconds(t.duration),
    source: 'full',
    sourceLabel: 'Full track',
    externalUrl: t.permalink ? 'https://audius.co' + t.permalink : null,
    downloadable: true
  };
}
async function fetchAudiusTracksRaw(moodLabel, query, limit = 100, offset = 0) {
  let url;
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 100));
  const safeOffset = Math.max(0, Number(offset) || 0);
  if (query) {
    url = new URL('https://api.audius.co/v1/tracks/search');
    url.search = new URLSearchParams({
      query,
      limit: String(safeLimit),
      offset: String(safeOffset),
      app_name: AUDIUS_APP
    }).toString();
  } else {
    url = new URL('https://api.audius.co/v1/tracks/trending');
    const genre = AUDIUS_MOOD_GENRES[moodLabel] || '';
    const params = { limit: String(safeLimit), app_name: AUDIUS_APP };
    if (genre) params.genre = genre;
    url.search = new URLSearchParams(params).toString();
  }
  const res = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(12000) });
  if (!res.ok) return { tracks: [], rawCount: 0 };
  const data = await res.json();
  const raw = Array.isArray(data.data) ? data.data : [];
  const tracks = raw
    .filter(t => t.id && t.title && t.user?.name && Number(t.duration) >= 60 && Number(t.duration) <= 660 && !isBeatTrack(t.title, t.user.name, t.genre, query))
    .map(t => mapAudiusTrack(t, moodLabel));
  return { tracks, rawCount: raw.length };
}
async function fetchAudiusTracks(moodLabel, query, limit = 100, offset = 0) {
  const { tracks } = await fetchAudiusTracksRaw(moodLabel, query, limit, offset);
  return tracks.slice(0, limit);
}
function dedupeTracks(list) {
  const seenIds = new Set();
  const seenKeys = new Set();
  const out = [];
  for (const t of list) {
    const idKey = String(t.id || '');
    const key = (t.title + '|' + t.artist).toLowerCase().replace(/\s+/g, ' ').trim();
    if ((idKey && seenIds.has(idKey)) || seenKeys.has(key)) continue;
    if (idKey) seenIds.add(idKey);
    seenKeys.add(key);
    out.push(t);
  }
  return out;
}

// Same-origin full-length audio stream + download proxy (strictly allowlisted to Audius track IDs).
app.get('/api/audius/:id/stream', async (req, res) => {
  const id = String(req.params.id || '');
  if (!/^[A-Za-z0-9_-]{3,24}$/.test(id)) return res.status(400).json({ error: 'Track ID si sahihi.' });
  const target = 'https://api.audius.co/v1/tracks/' + encodeURIComponent(id) + '/stream?app_name=' + AUDIUS_APP;
  const headers = { 'User-Agent': 'ICONIC-SONG/1.0' };
  const isDownload = req.query.download === '1';
  if (!isDownload && req.headers.range) headers.Range = req.headers.range;
  try {
    const upstream = await fetch(target, { redirect: 'follow', headers, signal: AbortSignal.timeout(30000) });
    if (!upstream.ok || !upstream.body) return res.status(upstream.status === 404 ? 404 : 502).end();
    const contentType = upstream.headers.get('content-type') || 'audio/mpeg';
    const contentLength = upstream.headers.get('content-length');
    const contentRange = upstream.headers.get('content-range');
    res.status(upstream.status === 206 ? 206 : 200);
    res.set('Content-Type', contentType);
    res.set('Accept-Ranges', 'bytes');
    res.set('Cache-Control', 'public, max-age=86400');
    if (contentLength) res.set('Content-Length', contentLength);
    if (contentRange) res.set('Content-Range', contentRange);
    if (isDownload) {
      const safeName = String(req.query.name || ('iconic-' + id)).replace(/[^A-Za-z0-9 _.-]/g, '').trim().slice(0, 80) || ('iconic-' + id);
      res.set('Content-Disposition', 'attachment; filename="' + safeName + '.mp3"');
    }
    const stream = Readable.fromWeb(upstream.body);
    stream.on('error', () => { if (!res.headersSent) res.status(502).end(); else res.end(); });
    req.on('close', () => { stream.destroy(); });
    stream.pipe(res);
  } catch (err) {
    console.error('Audius proxy error:', err.message);
    if (!res.headersSent) res.status(502).json({ error: 'Stream haipatikani kwa sasa.' });
  }
});

// Same-origin cover artwork proxy so Chrome/Android MediaSession receives proper image Content-Type
// (many Audius creator nodes return application/octet-stream + attachment + nosniff, which breaks lock-screen art).
function sniffImageMime(buf, urlStr) {
  if (buf && buf.length >= 12) {
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
    if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
    if (buf.subarray(0, 4).toString('ascii') === 'GIF8') return 'image/gif';
  }
  const lower = String(urlStr || '').toLowerCase();
  if (/\.png(\?|$)/.test(lower)) return 'image/png';
  if (/\.webp(\?|$)/.test(lower)) return 'image/webp';
  return null;
}
function isPublicIpAddress(ip) {
  const v = String(ip || '').toLowerCase();
  if (!v) return false;
  if (v.includes(':')) {
    return !(v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80') || v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') || v.startsWith('::ffff:192.168.') || v.startsWith('::ffff:169.254.'));
  }
  const parts = v.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a >= 224) return false;
  return true;
}
async function isSafeArtworkUrl(parsed) {
  if (!parsed || parsed.protocol !== 'https:') return false;
  const h = parsed.hostname.toLowerCase();
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return false;
  if (parsed.port && parsed.port !== '443') return false;
  try {
    const addrs = await dns.lookup(h, { all: true });
    return addrs.length > 0 && addrs.every(a => isPublicIpAddress(a.address));
  } catch {
    return false;
  }
}
app.get('/api/artwork', async (req, res) => {
  const sendFallback = () => {
    res.set('Cache-Control', 'public, max-age=3600');
    return res.sendFile(path.join(publicDir, 'icon-512.png'));
  };
  try {
    const raw = String(req.query.url || '').trim();
    if (!raw || raw.length > 600) return sendFallback();
    let parsed;
    try { parsed = new URL(raw); } catch { return sendFallback(); }
    const isKnown = allowedArtworkUrls.has(raw) || /\/content\/[A-Za-z0-9_-]{10,}\/\d+x\d+\.(?:jpg|jpeg|png|webp)$/i.test(parsed.pathname);
    if (!isKnown) return sendFallback();
    if (!(await isSafeArtworkUrl(parsed))) return sendFallback();
    let upstream = null;
    let current = parsed;
    for (let hop = 0; hop < 3; hop++) {
      upstream = await fetch(current.href, {
        redirect: 'manual',
        headers: { 'User-Agent': 'ICONIC-SONG/1.0', Accept: 'image/*,*/*;q=0.8' },
        signal: AbortSignal.timeout(8000)
      });
      if (upstream.status >= 300 && upstream.status < 400) {
        const loc = upstream.headers.get('location');
        if (!loc) return sendFallback();
        const nextUrl = new URL(loc, current);
        if (!(await isSafeArtworkUrl(nextUrl))) return sendFallback();
        current = nextUrl;
        continue;
      }
      break;
    }
    if (!upstream || !upstream.ok) return sendFallback();
    const declaredLen = Number(upstream.headers.get('content-length') || 0);
    if (declaredLen > 5 * 1024 * 1024) return sendFallback();
    const arr = new Uint8Array(await upstream.arrayBuffer());
    if (!arr.length || arr.length > 5 * 1024 * 1024) return sendFallback();
    const buf = Buffer.from(arr);
    const mime = sniffImageMime(buf, current.pathname);
    if (!mime) return sendFallback();
    res.set('Content-Type', mime);
    res.set('Content-Disposition', 'inline');
    res.set('Cache-Control', 'public, max-age=86400');
    res.set('Access-Control-Allow-Origin', '*');
    return res.send(buf);
  } catch {
    return sendFallback();
  }
});

app.get('/api/catalog', async (req, res) => {
  const rawMood = String(req.query.mood || 'All').trim();
  const mood = ['All', 'Bongo', 'Afrobeats', 'Amapiano', 'Chill', 'Hip-hop'].includes(rawMood) ? rawMood : 'All';
  const query = String(req.query.q || '').trim().replace(/\s+/g, ' ').slice(0, 80);
  const offset = Math.max(0, Math.min(500, parseInt(String(req.query.offset || '0'), 10) || 0));
  const cacheKey = 'full|' + mood + '|' + query.toLowerCase() + '|' + offset;
  const hit = catalogCache.get(cacheKey);
  if (hit && hit.expires > Date.now()) return res.json(hit.value);

  try {
    let tracks = [];
    let hasMore = false;
    if (query.length >= 2) {
      const primary = await fetchAudiusTracksRaw(mood, query, 100, offset);
      let combined = [...primary.tracks];
      hasMore = primary.rawCount >= 100;

      // For multi-word searches on page 1, also query individual distinctive tokens
      // but strictly require ALL query words to match title/artist so unrelated songs never sneak in.
      if (offset === 0) {
        const tokens = query.toLowerCase().split(/\s+/).filter(w => w.length >= 3).slice(0, 3);
        if (tokens.length >= 2) {
          const extra = await Promise.allSettled(
            tokens.slice(0, 2).map(tok => fetchAudiusTracksRaw(mood, tok, 100, 0).then(r => r.tracks))
          );
          for (const s of extra) {
            if (s.status !== 'fulfilled') continue;
            const filtered = s.value.filter(t => {
              const hay = (t.title + ' ' + t.artist).toLowerCase();
              return tokens.every(tok => hay.includes(tok));
            });
            combined.push(...filtered);
          }
        }
      }
      const qLower = query.toLowerCase();
      const allTokens = qLower.split(/\s+/).filter(w => w.length >= 2);
      // Strictly keep tracks containing ALL searched words so Audius fuzzy matching
      // never returns unrelated songs (e.g. "Alicia Keys" for "alikiba" or "Wasabi" for "wasafi").
      const strictFiltered = dedupeTracks(combined).filter(t => {
        const hay = (t.title + ' ' + t.artist).toLowerCase();
        if (allTokens.length === 1) {
          return hay.includes(allTokens[0]);
        }
        return allTokens.every(tok => hay.includes(tok));
      });
      tracks = strictFiltered.sort((a, b) => {
        const at = a.title.toLowerCase();
        const aa = a.artist.toLowerCase();
        const bt = b.title.toLowerCase();
        const ba = b.artist.toLowerCase();
        const aScore = ((at + ' ' + aa).includes(qLower) ? 10 : 0) + (at.includes(qLower) ? 6 : 0) + (aa.includes(qLower) ? 4 : 0);
        const bScore = ((bt + ' ' + ba).includes(qLower) ? 10 : 0) + (bt.includes(qLower) ? 6 : 0) + (ba.includes(qLower) ? 4 : 0);
        return bScore - aScore;
      });
    } else {
      const queries = AUDIUS_MOOD_QUERIES[mood] || AUDIUS_MOOD_QUERIES.All;
      const tasks = queries.map(q => fetchAudiusTracks(mood, q, 20, offset));
      if (['All', 'Chill', 'Hip-hop'].includes(mood) && offset === 0) {
        tasks.push(fetchAudiusTracks(mood, '', 20, 0));
      }
      const settled = await Promise.allSettled(tasks);
      const list = [];
      for (const s of settled) {
        if (s.status === 'fulfilled') list.push(...s.value);
      }
      tracks = dedupeTracks(list).slice(0, 60);
      hasMore = tracks.length >= 40 && offset < 120;
    }
    const payload = { tracks, mood, query, offset, hasMore };
    if (tracks.length) {
      if (catalogCache.size > 80) catalogCache.clear();
      catalogCache.set(cacheKey, { value: payload, expires: Date.now() + 15 * 60 * 1000 });
    }
    res.json(payload);
  } catch (err) {
    console.error('Catalog lookup error:', err.message);
    res.json({ tracks: [], mood, query });
  }
});

// YouTube Data API v3: public video metadata only. The key remains server-side.
const youtubeCache = new Map();
function decodeHtmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>');
}
app.get('/api/youtube/search', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim().replace(/\s+/g, ' ');
    if (q.length < 2 || q.length > 100) return res.status(400).json({ error: 'Weka maneno ya kutafuta (herufi 2 hadi 100).' });
    const key = process.env.YOUTUBE_API_KEY;
    if (!key) return res.status(503).json({ error: 'YouTube haijaunganishwa. Weka YOUTUBE_API_KEY kwenye Render Environment.' });
    const cacheKey = 'm2|' + q.toLowerCase();
    const cached = youtubeCache.get(cacheKey);
    if (cached && cached.expires > Date.now()) return res.json(cached.value);
    const url = new URL('https://www.googleapis.com/youtube/v3/search');
    url.search = new URLSearchParams({
      part: 'snippet',
      type: 'video',
      videoCategoryId: '10',
      videoEmbeddable: 'true',
      maxResults: '25',
      safeSearch: 'moderate',
      q,
      key
    }).toString();
    const response = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(15000) });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      console.error('YouTube search failed:', body.error?.message || response.status);
      const status = response.status === 403 ? 502 : response.status;
      return res.status(status).json({ error: response.status === 403 ? 'YouTube API imekataa ombi. Hakikisha YouTube Data API v3 imewashwa na key ina ruhusa.' : 'Utafutaji wa YouTube haujafanikiwa.' });
    }
    const qLower = q.toLowerCase();
    const rawVideos = (Array.isArray(body.items) ? body.items : []).map(item => ({
      videoId: item.id?.videoId || '',
      title: decodeHtmlEntities(item.snippet?.title || ''),
      channel: decodeHtmlEntities(item.snippet?.channelTitle || ''),
      publishedAt: item.snippet?.publishedAt || null,
      thumbnail: item.snippet?.thumbnails?.high?.url || item.snippet?.thumbnails?.medium?.url || item.snippet?.thumbnails?.default?.url || ''
    })).filter(item => item.videoId && item.title);
    const filteredVideos = rawVideos.filter(v => !isNoisyYouTubeVideo(v.title, v.channel, q));
    const videos = (filteredVideos.length >= 3 ? filteredVideos : rawVideos)
      .sort((a, b) => scoreYouTubeMatch(b, qLower) - scoreYouTubeMatch(a, qLower));
    const payload = { videos, total: videos.length };
    if (youtubeCache.size > 100) youtubeCache.clear();
    youtubeCache.set(cacheKey, { value: payload, expires: Date.now() + 5 * 60 * 1000 });
    res.json(payload);
  } catch (e) {
    if (e.name === 'TimeoutError' || e.name === 'AbortError') return res.status(504).json({ error: 'YouTube imechelewa kujibu. Jaribu tena.' });
    next(e);
  }
});

app.get('/api/songs', async (req,res,next) => {
  try { const q=await pool.query('SELECT id,title,artist,caption,mood,created_at,cover_mime,duration_seconds FROM songs ORDER BY created_at DESC'); res.json({songs:q.rows.map(s=>({...s,coverUrl:s.cover_mime?'/api/songs/'+s.id+'/cover':null,audioUrl:'/api/songs/'+s.id+'/audio',duration:songDuration(s.duration_seconds)}))}); } catch(e){next(e);}
});

app.get('/api/playlists', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const q = await pool.query(
      `SELECT p.id, p.name, p.share_token, p.created_at,
        ((SELECT COUNT(*)::int FROM playlist_songs ps WHERE ps.playlist_id = p.id)
         + (SELECT COUNT(*)::int FROM playlist_external_songs pe WHERE pe.playlist_id = p.id)) AS count
       FROM playlists p WHERE p.owner_id = $1 ORDER BY p.created_at DESC`, [req.session.userId]);
    res.json({ playlists: q.rows });
  } catch (e) { next(e); }
});
app.post('/api/playlists', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const name = String(req.body?.name || '').trim();
    if (name.length < 1 || name.length > 80) return res.status(400).json({ error: 'Weka jina la playlist (herufi 1 hadi 80).' });
    const count = await pool.query('SELECT COUNT(*)::int AS count FROM playlists WHERE owner_id = $1', [req.session.userId]);
    if (count.rows[0].count >= 50) return res.status(400).json({ error: 'Umefikia kikomo cha playlist 50.' });
    const q = await pool.query('INSERT INTO playlists(name,owner_id,share_token) VALUES($1,$2,$3) RETURNING id,name,share_token,created_at',
      [name, req.session.userId, playlistToken()]);
    res.status(201).json({ playlist: { ...q.rows[0], count: 0 } });
  } catch (e) { next(e); }
});
app.get('/api/playlists/shared/:token', async (req, res, next) => {
  try {
    const token = String(req.params.token);
    if (!/^[A-Za-z0-9_-]{8,40}$/.test(token)) return res.status(400).json({ error: 'Link si sahihi.' });
    const q = await pool.query('SELECT id,name,share_token,created_at FROM playlists WHERE share_token=$1', [token]);
    if (!q.rowCount) return res.status(404).json({ error: 'Playlist haipatikani. Huenda link si sahihi.' });
    const p = q.rows[0];
    res.json({ playlist: { name: p.name, shareToken: p.share_token, createdAt: p.created_at, songs: await playlistSongList(p.id) } });
  } catch (e) { next(e); }
});
app.get('/api/playlists/:id', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    if (!idOk(req.params.id)) return res.status(400).json({ error: 'Playlist si sahihi.' });
    const q = await pool.query('SELECT id,name,share_token,created_at FROM playlists WHERE id=$1 AND owner_id=$2', [req.params.id, req.session.userId]);
    if (!q.rowCount) return res.status(404).json({ error: 'Playlist haikupatikana.' });
    const p = q.rows[0];
    res.json({ playlist: { id: p.id, name: p.name, shareToken: p.share_token, createdAt: p.created_at, songs: await playlistSongList(p.id) } });
  } catch (e) { next(e); }
});
app.post('/api/playlists/:id/songs', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    if (!idOk(req.params.id)) return res.status(400).json({ error: 'Playlist si sahihi.' });
    const owned = await pool.query('SELECT id FROM playlists WHERE id=$1 AND owner_id=$2', [req.params.id, req.session.userId]);
    if (!owned.rowCount) return res.status(404).json({ error: 'Playlist haikupatikana.' });

    const ext = req.body?.track;
    if (ext && typeof ext === 'object' && ext.id && ext.audioUrl) {
      const trackId = String(ext.id).slice(0, 80);
      const audioUrl = String(ext.audioUrl);
      if (!/^[A-Za-z0-9_-]{3,80}$/.test(trackId) || !/^\/api\/audius\/[A-Za-z0-9_-]{3,24}\/stream$/.test(audioUrl)) {
        return res.status(400).json({ error: 'Wimbo huu haukubaliwi kwenye playlist.' });
      }
      const coverUrl = typeof ext.coverUrl === 'string' && /^https:\/\//.test(ext.coverUrl) ? ext.coverUrl.slice(0, 500) : null;
      const inserted = await pool.query(
        'INSERT INTO playlist_external_songs(playlist_id,track_id,title,artist,album,mood,cover_url,audio_url,duration,duration_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING RETURNING track_id',
        [
          req.params.id, trackId,
          String(ext.title || 'Untitled').slice(0, 120),
          String(ext.artist || 'Artist').slice(0, 120),
          String(ext.album || '').slice(0, 120),
          String(ext.mood || 'Afrobeats').slice(0, 40),
          coverUrl, audioUrl,
          String(ext.duration || '').slice(0, 16),
          Number.isFinite(Number(ext.durationSeconds)) ? Math.round(Number(ext.durationSeconds)) : null
        ]
      );
      if (!inserted.rowCount) return res.status(409).json({ error: 'Wimbo huu tayari upo kwenye playlist.' });
      return res.status(201).json({ ok: true });
    }

    const songId = String(req.body?.songId || '');
    if (!idOk(songId)) return res.status(400).json({ error: 'Wimbo si sahihi.' });
    const song = await pool.query('SELECT id FROM songs WHERE id=$1', [songId]);
    if (!song.rowCount) return res.status(404).json({ error: 'Wimbo haukupatikana.' });
    const inserted = await pool.query('INSERT INTO playlist_songs(playlist_id,song_id) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING song_id', [req.params.id, songId]);
    if (!inserted.rowCount) return res.status(409).json({ error: 'Wimbo huu tayari upo kwenye playlist.' });
    res.status(201).json({ ok: true });
  } catch (e) { next(e); }
});
app.delete('/api/playlists/:id/songs/:songId', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const rawSongId = String(req.params.songId || '');
    if (!idOk(req.params.id) || !/^[A-Za-z0-9_-]{1,80}$/.test(rawSongId)) return res.status(400).json({ error: 'Playlist si sahihi.' });
    const owned = await pool.query('SELECT id FROM playlists WHERE id=$1 AND owner_id=$2', [req.params.id, req.session.userId]);
    if (!owned.rowCount) return res.status(404).json({ error: 'Playlist haikupatikana.' });
    if (idOk(rawSongId)) {
      await pool.query('DELETE FROM playlist_songs WHERE playlist_id=$1 AND song_id=$2', [req.params.id, rawSongId]);
    } else {
      await pool.query('DELETE FROM playlist_external_songs WHERE playlist_id=$1 AND track_id=$2', [req.params.id, rawSongId]);
    }
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.delete('/api/playlists/:id', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    if (!idOk(req.params.id)) return res.status(400).json({ error: 'Playlist si sahihi.' });
    const del = await pool.query('DELETE FROM playlists WHERE id=$1 AND owner_id=$2 RETURNING id', [req.params.id, req.session.userId]);
    if (!del.rowCount) return res.status(404).json({ error: 'Playlist haikupatikana.' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/songs/:id/:kind', async (req,res,next) => {
  try {
    if (!['audio','cover'].includes(req.params.kind)) return res.sendStatus(404);
    const q=await pool.query('SELECT audio_data,audio_mime,cover_data,cover_mime FROM songs WHERE id=$1',[req.params.id]);
    if(!q.rowCount) return res.sendStatus(404);
    const audio=req.params.kind==='audio', data=audio?q.rows[0].audio_data:q.rows[0].cover_data, mime=audio?q.rows[0].audio_mime:q.rows[0].cover_mime;
    if(!data) return res.sendStatus(404);
    const total = data.length;
    res.set('Content-Type', mime);
    res.set('Cache-Control', 'public, max-age=3600');
    if (audio && req.query.download === '1') {
      res.set('Content-Length', String(total));
      res.set('Content-Disposition', 'attachment; filename="iconic-song-' + req.params.id + '.mp3"');
      return res.send(data);
    }
    if (audio && req.headers.range) {
      const m = /bytes=(\d*)-(\d*)/.exec(req.headers.range);
      if (m) {
        const start = m[1] ? parseInt(m[1], 10) : 0;
        const end = m[2] ? Math.min(parseInt(m[2], 10), total - 1) : total - 1;
        if (Number.isFinite(start) && Number.isFinite(end) && start <= end && start < total) {
          res.status(206);
          res.set('Accept-Ranges', 'bytes');
          res.set('Content-Range', `bytes ${start}-${end}/${total}`);
          res.set('Content-Length', String(end - start + 1));
          return res.send(data.subarray(start, end + 1));
        }
      }
      res.status(416).set('Content-Range', `bytes */${total}`).end();
      return;
    }
    res.set('Accept-Ranges', 'bytes');
    res.set('Content-Length', String(total));
    res.send(data);
  } catch(e){next(e);}
});
const distDir = path.join(__dirname, 'dist');
const publicDir = path.join(__dirname, 'public');
const webDir = fs.existsSync(path.join(distDir, 'index.html')) ? distDir : __dirname;
const resolvePwaFile = name => {
  const inWeb = path.join(webDir, name);
  if (fs.existsSync(inWeb)) return inWeb;
  return path.join(publicDir, name);
};
app.get('/manifest.json', (req, res) => {
  res.type('application/manifest+json');
  res.set('Cache-Control', 'no-cache');
  res.sendFile(resolvePwaFile('manifest.json'));
});
app.get('/manifest.webmanifest', (req, res) => {
  res.type('application/manifest+json');
  res.set('Cache-Control', 'no-cache');
  res.sendFile(resolvePwaFile('manifest.json'));
});
app.get('/sw.js', (req, res) => {
  res.type('application/javascript; charset=UTF-8');
  res.set('Cache-Control', 'no-cache');
  res.set('Service-Worker-Allowed', '/');
  res.sendFile(resolvePwaFile('sw.js'));
});
app.get('/offline.html', (req, res) => {
  res.type('text/html; charset=UTF-8');
  res.sendFile(resolvePwaFile('offline.html'));
});
app.get('/admin', (req,res) => res.sendFile(path.join(webDir, 'admin.html')));
app.get('/playlist/:token', (req,res) => res.sendFile(path.join(webDir, 'index.html')));
app.use(express.static(webDir));
app.use(express.static(publicDir));
app.use((err,req,res,next) => { console.error(err); if(err instanceof multer.MulterError) return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'File imezidi 25MB.':'Upload haikukubaliwa.'}); if(err.status) return res.status(err.status).json({error:err.message}); res.status(500).json({error:err.message==='Aina ya file hairuhusiwi.'?err.message:'Hitilafu ya server. Jaribu tena.'}); });
const PORT = Number(process.env.PORT) || 3000;
init().then(() => app.listen(PORT, '0.0.0.0', () => console.log('ICONIC SONG server ready on http://0.0.0.0:' + PORT))).catch(err => { console.error('Startup failed:', err); process.exit(1); });
