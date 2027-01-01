const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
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
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 }
}));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const uploadLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const emailValid = v => typeof v === 'string' && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const safeUser = u => ({ id: u.id, email: u.email, role: u.role, created_at: u.created_at });
const requireAdmin = async (req,res,next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Login inahitajika.' });
    const result = await pool.query('SELECT id,email,role FROM users WHERE id=$1', [req.session.userId]);
    if (!result.rowCount || result.rows[0].role !== 'admin' || result.rows[0].email !== process.env.ADMIN_EMAIL.toLowerCase()) return res.status(403).json({ error: 'Huna ruhusa ya admin.' });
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
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query('UPDATE users SET role = CASE WHEN lower(email)=$1 THEN \'admin\' ELSE \'user\' END', [process.env.ADMIN_EMAIL.toLowerCase()]);
  await pool.query(`CREATE TABLE IF NOT EXISTS songs (
    id BIGSERIAL PRIMARY KEY, title VARCHAR(120) NOT NULL, artist VARCHAR(120) NOT NULL,
    caption VARCHAR(300) NOT NULL DEFAULT '', mood VARCHAR(40) NOT NULL DEFAULT 'Afrobeats',
    audio_data BYTEA NOT NULL, audio_mime VARCHAR(80) NOT NULL,
    cover_data BYTEA, cover_mime VARCHAR(80), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query('ALTER TABLE songs ADD COLUMN IF NOT EXISTS uploader_id BIGINT REFERENCES users(id) ON DELETE SET NULL');
}
app.post('/api/register', authLimiter, async (req,res,next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase(), password = req.body.password;
    if (!emailValid(email) || typeof password !== 'string' || password.length < 10 || password.length > 72) return res.status(400).json({ error: 'Weka email sahihi na password yenye herufi angalau 10 (hadi 72).' });
    const hash = await bcrypt.hash(password, 12), role = email === process.env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'user';
    const q = await pool.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3) RETURNING id,email,role,created_at', [email,hash,role]);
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
  try { if (!req.session.userId) return res.json({ user: null }); const q = await pool.query('SELECT id,email,role,created_at FROM users WHERE id=$1', [req.session.userId]); res.json({ user: q.rowCount ? safeUser(q.rows[0]) : null }); }
  catch(e) { next(e); }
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

// Toptu metadata lookup only. Audio must be uploaded by a user with sharing rights.
/*
Created by : febry.is-a.dev
GitHub : vandebry10-star
Date : 13-07-2026
Do not remove the creator's watermark, please respect the creator.
*/
app.get('/api/toptu/metadata', uploadLimiter, async (req,res) => {
  try {
    const input = String(req.query.url || '').trim();
    let videoId = input;
    if (/^https?:\\/\\//i.test(input)) {
      let parsed;
      try { parsed = new URL(input); } catch { return res.status(400).json({error:'Weka YouTube URL sahihi.'}); }
      if (parsed.hostname === 'youtu.be') videoId = parsed.pathname.split('/').filter(Boolean)[0] || '';
      else if (['youtube.com','www.youtube.com','m.youtube.com','music.youtube.com'].includes(parsed.hostname)) {
        videoId = parsed.searchParams.get('v') || parsed.pathname.match(/\\/(?:shorts|embed)\\/([\\w-]{11})/)?.[1] || '';
      } else return res.status(400).json({error:'URL ya YouTube pekee inakubaliwa.'});
    }
    if (!/^[A-Za-z0-9_-]{11}$/.test(videoId)) return res.status(400).json({error:'Weka YouTube URL au video ID sahihi.'});
    const response = await fetch('https://toptu.pl/check?q=' + encodeURIComponent(videoId), {headers:{'Accept':'application/json'}});
    if (!response.ok) return res.status(502).json({error:'Toptu haikupatikana kwa sasa.'});
    const data = await response.json();
    res.json({videoId, metadata:data, source:'Toptu'});
  } catch (e) {
    console.error('Toptu metadata lookup failed:',e.message);
    res.status(502).json({error:'Imeshindikana kupata taarifa za wimbo kutoka Toptu.'});
  }
});

app.get('/api/songs', async (req,res,next) => {
  try { const q=await pool.query('SELECT id,title,artist,caption,mood,created_at,cover_mime FROM songs ORDER BY created_at DESC'); res.json({songs:q.rows.map(s=>({...s,coverUrl:s.cover_mime?'/api/songs/'+s.id+'/cover':null,audioUrl:'/api/songs/'+s.id+'/audio'}))}); } catch(e){next(e);}
});
app.get('/api/songs/:id/:kind', async (req,res,next) => {
  try {
    if (!['audio','cover'].includes(req.params.kind)) return res.sendStatus(404);
    const q=await pool.query('SELECT audio_data,audio_mime,cover_data,cover_mime FROM songs WHERE id=$1',[req.params.id]);
    if(!q.rowCount) return res.sendStatus(404);
    const audio=req.params.kind==='audio', data=audio?q.rows[0].audio_data:q.rows[0].cover_data, mime=audio?q.rows[0].audio_mime:q.rows[0].cover_mime;
    if(!data) return res.sendStatus(404);
    res.set('Content-Type',mime);res.set('Content-Length',String(data.length));res.set('Cache-Control','public, max-age=3600');res.send(data);
  } catch(e){next(e);}
});
app.get('/admin', (req,res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.use(express.static(__dirname));
app.use((err,req,res,next) => { console.error(err); if(err instanceof multer.MulterError) return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'File imezidi 25MB.':'Upload haikukubaliwa.'}); res.status(500).json({error:err.message==='Aina ya file hairuhusiwi.'?err.message:'Hitilafu ya server. Jaribu tena.'}); });
init().then(() => app.listen(process.env.PORT || 3000, () => console.log('ICONIC SONG server ready'))).catch(err => { console.error('Database startup failed:', err); process.exit(1); });
