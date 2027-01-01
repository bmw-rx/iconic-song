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
const { Readable } = require('stream');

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
  await seedDemoSongs();
}

// The built-in demo tracks are seeded once so playlists and share links can reference them by id.
const demoSeed = [
  { title: 'Golden Hour', artist: 'The Sunsets', mood: 'Afrobeats', caption: 'Summer Frequencies', file: 'golden-hour', cover: 'cover-golden-hour.jpg', seconds: 29 },
  { title: 'Midnight Drive', artist: 'Nova & Friends', mood: 'Amapiano', caption: 'After Dark', file: 'midnight-drive', cover: 'cover-midnight-drive.jpg', seconds: 27 },
  { title: 'Ocean Eyes', artist: 'Mira Sol', mood: 'Chill', caption: 'Blue Notes', file: 'ocean-eyes', cover: 'cover-ocean-eyes.jpg', seconds: 35 },
  { title: 'Electric Dreams', artist: 'Kairo', mood: 'Hip-hop', caption: 'Neon City', file: 'electric-dreams', cover: 'cover-electric-dreams.jpg', seconds: 24 },
  { title: 'Safari Nights', artist: 'Juma Wave', mood: 'Bongo', caption: 'New Horizons', file: 'safari-nights', cover: 'cover-safari-nights.jpg', seconds: 30 },
  { title: 'Soft Landing', artist: 'Luna Grey', mood: 'Chill', caption: 'Quiet Places', file: 'soft-landing', cover: 'cover-soft-landing.jpg', seconds: 36 }
];
async function seedDemoSongs() {
  const dir = path.join(__dirname, 'public', 'demo');
  for (const [index, demo] of demoSeed.entries()) {
    const existing = await pool.query('SELECT id FROM songs WHERE title=$1 AND artist=$2 LIMIT 1', [demo.title, demo.artist]);
    if (existing.rowCount) continue;
    const audioPath = path.join(dir, demo.file + '.mp3');
    if (!fs.existsSync(audioPath)) continue;
    const coverPath = path.join(dir, demo.cover);
    const audio = await fs.promises.readFile(audioPath);
    const cover = fs.existsSync(coverPath) ? await fs.promises.readFile(coverPath) : null;
    await pool.query(
      `INSERT INTO songs(title,artist,caption,mood,audio_data,audio_mime,cover_data,cover_mime,duration_seconds,created_at)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9, NOW() - ($10 * INTERVAL '1 minute'))`,
      [demo.title, demo.artist, demo.caption, demo.mood, audio, 'audio/mpeg', cover, cover ? 'image/jpeg' : null, demo.seconds, index]
    );
  }
}
function songDuration(seconds) {
  return Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0') : '';
}
function playlistSongJson(s) {
  return {
    id: s.id, title: s.title, artist: s.artist, caption: s.caption, mood: s.mood, created_at: s.created_at,
    coverUrl: s.cover_mime ? '/api/songs/' + s.id + '/cover' : null,
    audioUrl: '/api/songs/' + s.id + '/audio',
    duration: songDuration(s.duration_seconds)
  };
}
const playlistToken = () => crypto.randomBytes(9).toString('base64url');
const idOk = value => /^\d{1,12}$/.test(String(value));
async function playlistSongList(playlistId) {
  const q = await pool.query(
    `SELECT s.id,s.title,s.artist,s.caption,s.mood,s.created_at,s.cover_mime,s.duration_seconds
     FROM playlist_songs ps JOIN songs s ON s.id = ps.song_id
     WHERE ps.playlist_id = $1 ORDER BY ps.added_at ASC, s.id ASC`, [playlistId]);
  return q.rows.map(playlistSongJson);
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
    if (/^https?:\/\//i.test(input)) {
      let parsed;
      try { parsed = new URL(input); } catch { return res.status(400).json({error:'Weka YouTube URL sahihi.'}); }
      if (parsed.hostname === 'youtu.be') videoId = parsed.pathname.split('/').filter(Boolean)[0] || '';
      else if (['youtube.com','www.youtube.com','m.youtube.com','music.youtube.com'].includes(parsed.hostname)) {
        videoId = parsed.searchParams.get('v') || parsed.pathname.match(/\/(?:shorts|embed)\/([\w-]{11})/)?.[1] || '';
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

app.get('/api/songs', async (req,res,next) => {
  try { const q=await pool.query('SELECT id,title,artist,caption,mood,created_at,cover_mime,duration_seconds FROM songs ORDER BY created_at DESC'); res.json({songs:q.rows.map(s=>({...s,coverUrl:s.cover_mime?'/api/songs/'+s.id+'/cover':null,audioUrl:'/api/songs/'+s.id+'/audio',duration:songDuration(s.duration_seconds)}))}); } catch(e){next(e);}
});

app.get('/api/playlists', async (req, res, next) => {
  try {
    if (!req.session.userId) return res.status(401).json({ error: 'Ingia kwenye akaunti kwanza.' });
    const q = await pool.query(
      `SELECT p.id, p.name, p.share_token, p.created_at,
        (SELECT COUNT(*)::int FROM playlist_songs ps WHERE ps.playlist_id = p.id) AS count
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
    if (!idOk(req.params.id) || !idOk(req.params.songId)) return res.status(400).json({ error: 'Playlist si sahihi.' });
    const owned = await pool.query('SELECT id FROM playlists WHERE id=$1 AND owner_id=$2', [req.params.id, req.session.userId]);
    if (!owned.rowCount) return res.status(404).json({ error: 'Playlist haikupatikana.' });
    await pool.query('DELETE FROM playlist_songs WHERE playlist_id=$1 AND song_id=$2', [req.params.id, req.params.songId]);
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
    res.set('Content-Type',mime);res.set('Content-Length',String(data.length));res.set('Cache-Control','public, max-age=3600');res.send(data);
  } catch(e){next(e);}
});
const distDir = path.join(__dirname, 'dist');
const webDir = fs.existsSync(path.join(distDir, 'index.html')) ? distDir : __dirname;
app.get('/admin', (req,res) => res.sendFile(path.join(webDir, 'admin.html')));
app.get('/playlist/:token', (req,res) => res.sendFile(path.join(webDir, 'index.html')));
app.use(express.static(webDir));
app.use((err,req,res,next) => { console.error(err); if(err instanceof multer.MulterError) return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'File imezidi 25MB.':'Upload haikukubaliwa.'}); if(err.status) return res.status(err.status).json({error:err.message}); res.status(500).json({error:err.message==='Aina ya file hairuhusiwi.'?err.message:'Hitilafu ya server. Jaribu tena.'}); });
init().then(() => app.listen(process.env.PORT || 3000, () => console.log('ICONIC SONG server ready'))).catch(err => { console.error('Database startup failed:', err); process.exit(1); });
