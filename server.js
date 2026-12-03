const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
const server = http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 5e5,
  // Sadece kendi sitenden gelen bağlantılara izin ver (CORS '*' kaldırıldı)
  allowRequest: (req, cb) => {
    const o = req.headers.origin;
    cb(null, !o || o === `https://${req.headers.host}` || o === `http://${req.headers.host}`);
  }
});

/* ================= Ayarlar (Render > Environment'tan gelir, koda YAZMA) ================= */
const OWNER = (process.env.OWNER_EMAIL || 'nolileh960@gmail.com').trim().toLowerCase();   // senin e-postan -> "Vexa sahibi"
const BREVO_KEY = process.env.BREVO_API_KEY || '';                    // e-posta gönderimi
const MAIL_FROM = process.env.MAIL_FROM || '';                        // Brevo'da doğruladığın gmail
const TS_SECRET = process.env.TURNSTILE_SECRET || '';                 // robot testi (gizli anahtar)
const TS_SITE = process.env.TURNSTILE_SITE_KEY || '';                 // robot testi (site anahtarı)
const DEV = process.env.DEV_LOG === '1';
// Sahip hesabı: sunucu her açıldığında yoksa otomatik oluşturulur (yeniden kayıt gerekmez).
// OWNER_PASSWORD tanımlı değilse sahip hesabı otomatik oluşturulmaz (normal kayıtla, aynı e-posta ile sahip olursun).
const OWNER_PASS = process.env.OWNER_PASSWORD || '';   // SADECE Render > Environment'tan gelir, koda yazma
const OWNER_NAME = process.env.OWNER_USERNAME || 'Efe';                              // sadece yerelde test için

/* ================= Basit dosya veritabanı ================= */
const FILE = path.join(process.env.DATA_DIR || __dirname, 'users.json');
let db = { users: {}, sessions: {}, servers: {} };
try { db = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) {}
db.users = db.users || {}; db.sessions = db.sessions || {}; db.servers = db.servers || {};
let saveT;
const save = () => {
  clearTimeout(saveT);
  saveT = setTimeout(() => {
    syncServers();
    if (RURL) return void flushRemote();
    try { fs.writeFileSync(FILE + '.tmp', JSON.stringify(db)); fs.renameSync(FILE + '.tmp', FILE); }
    catch (e) { console.error('Kayıt hatası'); }
  }, 500);
};
// Sunucu + mesajlar da kalıcı (anlık ses/üye bilgisi hariç)
const syncServers = () => {
  if (typeof servers === 'undefined') return;
  db.servers = {};
  for (const id in servers) { const { voiceUsers, members, ...rest } = servers[id]; db.servers[id] = rest; }
};
let srvT;
const saveSrv = () => { clearTimeout(srvT); srvT = setTimeout(save, 8000); }; // mesajlar için daha seyrek kayıt (Redis limitini korur)
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');

/* ===== Kalıcı kayıt (Upstash Redis, ücretsiz). Env yoksa eski dosya yöntemi kullanılır ===== */
const RURL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/$/, ''), RTOK = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const rpipe = async cmds => {
  const r = await fetch(RURL + '/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + RTOK, 'Content-Type': 'application/json' }, body: JSON.stringify(cmds) });
  if (!r.ok) throw new Error('redis ' + r.status);
  return r.json();
};
const lastSaved = {};
async function loadDB() {
  if (!RURL) return;
  try {
    const [k] = await rpipe([['KEYS', 'user:*']]), ks = k.result || [];
    if (ks.length) { const [m] = await rpipe([['MGET', ...ks]]); m.result.forEach((v, i) => { if (v) { const u = JSON.parse(v); db.users[u.id] = u; lastSaved[ks[i]] = v; } }); }
    const [sk] = await rpipe([['KEYS', 'srv:*']]), sks = sk.result || [];
    if (sks.length) { const [m] = await rpipe([['MGET', ...sks]]); m.result.forEach((v, i) => { if (v) { const o = JSON.parse(v); db.servers[o.id] = o; lastSaved[sks[i]] = v; } }); }
    const [s, b] = await rpipe([['GET', 'sessions'], ['GET', 'bans']]);
    if (s.result) { db.sessions = JSON.parse(s.result); lastSaved.sessions = s.result; }
    if (b.result) { db.bans = JSON.parse(b.result); lastSaved.bans = b.result; }
    console.log('Kayıtlar yüklendi:', Object.keys(db.users).length, 'kullanıcı');
  } catch (e) { console.error('Redis yükleme hatası:', e.message); }
}
async function flushRemote() {
  const cmds = [], put = (k, v) => { if (lastSaved[k] !== v) { cmds.push(['SET', k, v]); lastSaved[k] = v; } };
  for (const id in db.users) put('user:' + id, JSON.stringify(db.users[id]));
  for (const id in db.servers) put('srv:' + id, JSON.stringify(db.servers[id]));
  put('sessions', JSON.stringify(db.sessions)); put('bans', JSON.stringify(db.bans || {}));
  try {
    let batch = [], sz = 0;
    for (const c of cmds) { if (batch.length && sz + c[2].length > 8e5) { await rpipe(batch); batch = []; sz = 0; } batch.push(c); sz += c[2].length; }
    if (batch.length) await rpipe(batch);
  } catch (e) { console.error('Redis kayıt hatası:', e.message); cmds.forEach(c => delete lastSaved[c[1]]); }
}
process.on('SIGTERM', async () => {
  syncServers();
  if (RURL) await flushRemote();
  else { try { fs.writeFileSync(FILE + '.tmp', JSON.stringify(db)); fs.renameSync(FILE + '.tmp', FILE); } catch (e) {} }
  process.exit(0);
});
const findEmail = e => Object.values(db.users).find(u => u.email === e);
const nameTaken = n => Object.values(db.users).some(u => u.username.toLowerCase() === n.toLowerCase());
// Herkese açık profil (e-posta/şifre ASLA burada yok)
const pub = u => ({ id: u.id, username: u.username, bio: u.bio || '', av: u.avatar ? u.avatarV : 0, bn: u.banner ? u.bannerV : 0, owner: !!OWNER && u.email === OWNER, st: u.status === 'invisible' ? 'offline' : (u.status || 'online'), game: u.game || '', wl: u.wall ? u.wallV : 0, eq: u.eq || {} });
// Mağaza öğeleri (kozmetik). Sahip hepsine ücretsiz sahip. Satın alma bağlanınca u.own'a eklenecek.
const SHOP = { frame: ['neon', 'gold', 'ice', 'rgb', 'sakura'], plate: ['aurora', 'ember', 'mono', 'gold'], effect: ['snow', 'stars', 'aurora', 'fire'] };
const ALL_ITEMS = Object.entries(SHOP).flatMap(([c, a]) => a.map(i => c + ':' + i));
const mine = u => ({ ...pub(u), email: u.email, rules: !!u.rules, status: u.status || 'online', own: pub(u).owner ? ALL_ITEMS : (u.own || []) });
function newSession(uid, rem = true) {
  const tok = crypto.randomBytes(32).toString('hex');
  db.sessions[sha(tok)] = { uid, exp: Date.now() + (rem ? 180 : 1) * 864e5 };
  save(); return tok;
}
function userByToken(tok) {
  if (!tok) return null;
  const k = sha(tok), s = db.sessions[k];
  if (!s) return null;
  if (s.exp < Date.now()) { delete db.sessions[k]; return null; }
  return db.users[s.uid] || null;
}

/* ================= Güvenlik başlıkları + hız sınırları ================= */
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", 'https://cdn.tailwindcss.com', 'https://challenges.cloudflare.com'],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'blob:'],
      mediaSrc: ["'self'", 'blob:'],
      connectSrc: ["'self'", 'ws:', 'wss:'],
      frameSrc: ['https://challenges.cloudflare.com'],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: null
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(rateLimit({ windowMs: 60e3, limit: 300, standardHeaders: true, legacyHeaders: false }));
const authLim = rateLimit({ windowMs: 15 * 60e3, limit: 30, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla deneme. Biraz bekle.' } });
app.use(express.json({ limit: '10kb' }));

// Gizlilik / güvenlik sayfaları + hesap silme + veri dışa aktarma
require('./legal')(app, {
  db, io, getServers: () => servers, userByToken, bcrypt, save, limiter: authLim,
  isOwner: u => pub(u).owner,
  purgeUser: id => { if (RURL) { delete lastSaved['user:' + id]; rpipe([['DEL', 'user:' + id]]).catch(() => {}); } }
});

app.get(['/favicon.svg', '/favicon.ico'], (q, r) => r.type('image/svg+xml').set('Cache-Control', 'public, max-age=86400').sendFile(path.join(__dirname, 'favicon.svg')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/api/config', (req, res) => res.json({ turnstile: TS_SITE }));
app.get('/robots.txt', (q, r) => r.type('text/plain').send(`User-agent: *\nAllow: /\nSitemap: https://${q.headers.host}/sitemap.xml\n`));
app.get('/sitemap.xml', (q, r) => r.type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://${q.headers.host}/</loc><changefreq>weekly</changefreq></url></urlset>`));

// Avatar / banner görselleri
app.get('/u/:id/:k', (req, res) => {
  const u = db.users[req.params.id], k = req.params.k;
  if (!u || (k !== 'avatar' && k !== 'banner' && k !== 'wall') || !u[k]) return res.sendStatus(404);
  const m = /^data:(image\/(?:png|jpeg|webp));base64,(.+)$/.exec(u[k]);
  if (!m) return res.sendStatus(404);
  res.set({ 'Content-Type': m[1], 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
  res.send(Buffer.from(m[2], 'base64'));
});

/* ================= Kayıt / giriş ================= */
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const pending = new Map();
setInterval(() => { const n = Date.now(); for (const [k, v] of pending) if (v.exp < n) pending.delete(k); }, 60e3);

async function captchaOk(token, ip) {
  if (!TS_SECRET) { console.error('TURNSTILE_SECRET tanımlı değil!'); return DEV; }
  if (!token) return false;
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: TS_SECRET, response: String(token), remoteip: ip || '' })
    });
    const j = await r.json();
    if (!j.success) console.error('Turnstile reddetti:', JSON.stringify(j['error-codes'] || j));
    return !!j.success;
  } catch (e) { console.error('Turnstile istek hatası:', e.message); return false; }
}
async function sendMail(to, code) {
  if (!BREVO_KEY || !MAIL_FROM) { if (DEV) { console.log('[DEV] kod', to, code); return true; } return false; }
  try {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': BREVO_KEY, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({
        sender: { name: 'Vexa', email: MAIL_FROM }, to: [{ email: to }],
        subject: `Vexa doğrulama kodun: ${code}`,
        htmlContent: `<div style="font-family:sans-serif"><h2>Vexa'ya hoş geldin 👋</h2><p>Doğrulama kodun:</p><p style="font-size:30px;font-weight:bold;letter-spacing:6px">${code}</p><p>Kod 10 dakika geçerli. Sen istemediysen bu e-postayı yok say.</p></div>`
      })
    });
    if (!r.ok) console.error('Mail hatası', r.status);
    return r.ok;
  } catch (e) { return false; }
}

app.post('/api/register', authLim, async (q, r) => {
  try {
    const email = String(q.body.email || '').trim().toLowerCase();
    const username = String(q.body.username || '').trim();
    const pw = String(q.body.password || '');
    if (q.body.consent !== true) return r.status(400).json({ error: 'Gizlilik ve Güvenlik Politikası’nı kabul etmelisin.' });
    if (!EMAIL_RE.test(email)) return r.status(400).json({ error: 'Geçerli bir e-posta gir.' });
    if (username.length < 2 || username.length > 24) return r.status(400).json({ error: 'Kullanıcı adı 2-24 karakter olmalı.' });
    if (pw.length < 8 || pw.length > 72) return r.status(400).json({ error: 'Şifre en az 8 karakter olmalı.' });
    if (!(await captchaOk(q.body.captcha, q.ip))) return r.status(400).json({ error: 'Robot doğrulaması başarısız.' });
    if (findEmail(email)) return r.status(400).json({ error: 'Bu e-posta zaten kayıtlı.' });
    if (nameTaken(username)) return r.status(400).json({ error: 'Bu kullanıcı adı alınmış.' });
    const old = pending.get(email);
    if (old && Date.now() - old.last < 60e3) return r.status(429).json({ error: 'Yeni kod için 1 dakika bekle.' });
    const code = String(crypto.randomInt(100000, 1000000));
    pending.set(email, { username, hash: await bcrypt.hash(pw, 10), code: sha(code), exp: Date.now() + 10 * 60e3, tries: 0, last: Date.now() });
    if (!(await sendMail(email, code))) { pending.delete(email); return r.status(500).json({ error: 'Kod gönderilemedi. Daha sonra tekrar dene.' }); }
    r.json({ ok: true });
  } catch (e) { r.status(500).json({ error: 'Sunucu hatası.' }); }
});

app.post('/api/verify', authLim, (q, r) => {
  const email = String(q.body.email || '').trim().toLowerCase();
  const code = String(q.body.code || '').trim();
  const p = pending.get(email);
  if (!p || p.exp < Date.now()) return r.status(400).json({ error: 'Kodun süresi doldu. Yeniden kayıt ol.' });
  if (++p.tries > 5) { pending.delete(email); return r.status(429).json({ error: 'Çok fazla yanlış deneme. Yeniden kayıt ol.' }); }
  if (sha(code) !== p.code) return r.status(400).json({ error: 'Kod yanlış.' });
  pending.delete(email);
  if (findEmail(email) || nameTaken(p.username)) return r.status(400).json({ error: 'Kayıt tamamlanamadı.' });
  const id = crypto.randomBytes(8).toString('hex');
  db.users[id] = { id, email, username: p.username, pass: p.hash, avatar: '', banner: '', bio: '', avatarV: 0, bannerV: 0, created: Date.now() };
  save();
  r.json({ token: newSession(id), me: mine(db.users[id]) });
});

const DUMMY = bcrypt.hashSync('dummy-password', 10);
app.post('/api/login', authLim, async (q, r) => {
  try {
    const email = String(q.body.email || '').trim().toLowerCase();
    const u = findEmail(email);
    const ok = await bcrypt.compare(String(q.body.password || '').slice(0, 72), u ? u.pass : DUMMY);
    if (!u || !ok) return r.status(401).json({ error: 'E-posta veya şifre hatalı.' });
    r.json({ token: newSession(u.id, q.body.remember !== false), me: mine(u) });
  } catch (e) { r.status(500).json({ error: 'Sunucu hatası.' }); }
});
app.post('/api/me', authLim, (q, r) => {
  const u = userByToken(q.body.token);
  u ? r.json({ me: mine(u) }) : r.status(401).json({ error: 'oturum yok' });
});
app.post('/api/logout', (q, r) => { delete db.sessions[sha(q.body.token || '')]; save(); r.json({ ok: true }); });

/* ================= Şifre sıfırlama / e-posta değiştirme ================= */
const chk = (key, code) => { const p = pending.get(key); if (!p || p.exp < Date.now()) return null; if (++p.tries > 5) { pending.delete(key); return null; } if (sha(String(code || '').trim()) !== p.code) return null; pending.delete(key); return p; };
async function issue(key, to, extra) {
  const o = pending.get(key); if (o && Date.now() - o.last < 60e3) return 'wait';
  const code = String(crypto.randomInt(100000, 1000000));
  pending.set(key, { ...extra, code: sha(code), exp: Date.now() + 10 * 60e3, tries: 0, last: Date.now() });
  if (!(await sendMail(to, code))) { pending.delete(key); return 'fail'; }
  return 'ok';
}
const ERR = { wait: 'Yeni kod için 1 dakika bekle.', fail: 'Kod gönderilemedi.' };
const em = x => String(x || '').trim().toLowerCase();
app.post('/api/forgot', authLim, async (q, r) => {
  const email = em(q.body.email);
  if (findEmail(email) && (await issue('rst:' + email, email, {})) === 'wait') return r.status(429).json({ error: ERR.wait });
  r.json({ ok: true });
});
app.post('/api/reset', authLim, async (q, r) => {
  const email = em(q.body.email), pw = String(q.body.password || '');
  if (pw.length < 8 || pw.length > 72) return r.status(400).json({ error: 'Şifre en az 8 karakter olmalı.' });
  const u = findEmail(email), p = u && chk('rst:' + email, q.body.code);
  if (!p) return r.status(400).json({ error: 'Kod yanlış veya süresi dolmuş.' });
  u.pass = await bcrypt.hash(pw, 10);
  for (const k in db.sessions) if (db.sessions[k].uid === u.id) delete db.sessions[k];
  save(); r.json({ ok: true });
});
app.post('/api/email/start', authLim, async (q, r) => {
  const u = userByToken(q.body.token); if (!u) return r.status(401).json({ error: 'oturum yok' });
  const ne = em(q.body.email);
  if (!EMAIL_RE.test(ne)) return r.status(400).json({ error: 'Geçerli bir e-posta gir.' });
  if (!(await bcrypt.compare(String(q.body.password || '').slice(0, 72), u.pass))) return r.status(401).json({ error: 'Şifre hatalı.' });
  if (findEmail(ne)) return r.status(400).json({ error: 'Bu e-posta zaten kayıtlı.' });
  const st = await issue('chg:' + u.id, ne, { ne });
  st === 'ok' ? r.json({ ok: true }) : r.status(st === 'wait' ? 429 : 500).json({ error: ERR[st] });
});
app.post('/api/email/confirm', authLim, (q, r) => {
  const u = userByToken(q.body.token); if (!u) return r.status(401).json({ error: 'oturum yok' });
  const p = chk('chg:' + u.id, q.body.code);
  if (!p || findEmail(p.ne)) return r.status(400).json({ error: 'Kod yanlış veya süresi dolmuş.' });
  u.email = p.ne; save(); r.json({ me: mine(u) });
});

/* ================= Sunucu / sohbet / ses ================= */
const BOT = text => ({ uid: 'bot', username: 'Vexa Bot', bot: true, av: 0, owner: false, text, time: new Date().toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Istanbul' }) });
const MAX_VOICE = 4;
const servers = {
  'ANA-ODA': {
    id: 'ANA-ODA', name: 'Vexa Topluluk', icon: 'C',
    channels: [{ id: 'c-hosgeldin', name: 'hoş-geldin', type: 'text' }, { id: 'c-genel', name: 'genel', type: 'text' }, { id: 'v-genel', name: 'Genel', type: 'voice' }],
    messages: { 'c-hosgeldin': [BOT('📜 Kurallar: küfür, hakaret ve nefret söylemi yok. Herkese saygılı ol, spam yapma, kişisel bilgi paylaşma. Kuralları kabul eden herkes #genel kanalında yazabilir.')], 'c-genel': [] }, voiceUsers: {}, members: {}
  }
};
const ack = f => (typeof f === 'function' ? f : () => {});
// Soket başına hız sınırı (spam / flood koruması)
const rl = (s, k, max, ms) => {
  const b = (s.rl = s.rl || {}), n = Date.now();
  const a = (b[k] = (b[k] || []).filter(t => n - t < ms));
  if (a.length >= max) return false;
  a.push(n); return true;
};

// Giriş yapmayan soketler bağlanamaz
io.use((s, next) => {
  const u = userByToken(s.handshake.auth && s.handshake.auth.token);
  if (!u) return next(new Error('auth'));
  s.uid = u.id; next();
});

io.on('connection', socket => {
  let sid = null;
  const U = () => db.users[socket.uid];
  const S = () => servers[sid];

  const leaveVoiceInternal = () => {
    const srv = S();
    if (srv && srv.voiceUsers[socket.id]) {
      delete srv.voiceUsers[socket.id];
      io.to(sid).emit('update-voice-users', srv.voiceUsers);
    }
  };

  socket.on('create-server', ({ serverName, template } = {}, cb) => {
    cb = ack(cb);
    if (!rl(socket, 'cs', 3, 60e3) || Object.keys(servers).length > 500) return cb({ error: 'Şu an sunucu oluşturulamıyor.' });
    const code = crypto.randomBytes(4).toString('hex').toUpperCase();
    let channels = [{ id: 'c-genel', name: 'genel', type: 'text' }, { id: 'v-genel', name: 'Genel', type: 'voice' }];
    if (template === 'Oyun') {
      channels = [
        { id: 'c-genel', name: 'genel-sohbet', type: 'text' },
        { id: 'c-klipler', name: 'klipler-ve-yayin', type: 'text' },
        { id: 'v-oyun', name: 'Oyun Odası', type: 'voice' }
      ];
    } else if (template === 'Arkadaşlar') {
      channels = [
        { id: 'c-genel', name: 'muhabbet', type: 'text' },
        { id: 'v-yayin', name: 'Film & Ekran Paylaşımı', type: 'voice' }
      ];
    }
    const messages = {};
    channels.filter(c => c.type === 'text').forEach(c => (messages[c.id] = []));
    const name = String(serverName || '').trim().slice(0, 32) || `${U().username} Sunucusu`;
    servers[code] = { id: code, name, icon: name[0].toUpperCase(), ownerId: socket.uid, channels, messages, voiceUsers: {}, members: {} };
    save();
    cb(servers[code]);
  });

  socket.on('join-server', ({ serverId } = {}, cb) => {
    cb = ack(cb);
    if (!rl(socket, 'js', 12, 60e3)) return cb({ error: 'Çok hızlı. Biraz bekle.' });
    const srv = servers[String(serverId || '').toUpperCase()];
    if (!srv) return cb({ error: 'Sunucu bulunamadı! Davet kodunu kontrol et.' });
    if (db.bans && db.bans[srv.id + ':' + socket.uid]) return cb({ error: 'Bu sunucudan yasaklandın.' });
    if (sid && servers[sid]) {
      leaveVoiceInternal();
      delete servers[sid].members[socket.id];
      io.to(sid).emit('update-members', servers[sid].members);
      socket.leave(sid);
    }
    sid = srv.id;
    socket.join(sid);
    srv.members[socket.id] = pub(U());
    if (srv.id === 'ANA-ODA' && !U().welcomed) {
      U().welcomed = true; save();
      const m = BOT(`Hoş geldin ${U().username}! 👋 Vexa'ya katıldın. Kuralları kabul edince sohbete yazabilirsin.`), L = srv.messages['c-hosgeldin'];
      L.push(m); if (L.length > 60) L.splice(1, 1);
      socket.to(sid).emit('new-message', { channelId: 'c-hosgeldin', msg: m });
    }
    cb({ server: srv });
    io.to(sid).emit('update-members', srv.members);
    io.to(sid).emit('update-voice-users', srv.voiceUsers);
  });

  socket.on('create-channel', ({ name, type } = {}) => {
    const srv = S();
    if (!srv || !name || !rl(socket, 'cc', 5, 60e3) || srv.channels.length >= 40) return;
    if (type !== 'text' && type !== 'voice') return;
    const id = (type === 'text' ? 'c-' : 'v-') + Date.now();
    const clean = type === 'text' ? String(name).toLowerCase().trim().replace(/\s+/g, '-') : String(name).trim();
    srv.channels.push({ id, name: clean.slice(0, 32), type });
    if (type === 'text') srv.messages[id] = [];
    save();
    io.to(sid).emit('channels-updated', srv.channels);
  });

  socket.on('send-message', ({ channelId, text } = {}) => {
    const srv = S();
    if (!srv || !srv.messages[channelId] || !text || channelId === 'c-hosgeldin' || !U().rules || !rl(socket, 'msg', 6, 4e3)) return;
    const p = pub(U());
    const msg = {
      uid: p.id, username: p.username, owner: p.owner, av: p.av, bn: p.bn, wl: p.wl, eq: p.eq,
      text: String(text).slice(0, 1000),
      time: new Date().toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Istanbul' })
    };
    srv.messages[channelId].push(msg);
    if (srv.messages[channelId].length > 60) srv.messages[channelId].shift();
    saveSrv();
    io.to(sid).emit('new-message', { channelId, msg });
  });

  socket.on('update-profile', (d, cb) => {
    cb = ack(cb);
    if (!rl(socket, 'prof', 6, 60e3)) return cb({ error: 'Biraz yavaş ol.' });
    const u = U(); d = d || {};
    const okImg = x => typeof x === 'string' && x.length <= 220000 && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(x);
    if (d.username !== undefined && String(d.username).trim() !== u.username) {
      const nn = String(d.username).trim();
      if (nn.length < 2 || nn.length > 24) return cb({ error: 'Kullanıcı adı 2-24 karakter olmalı.' });
      if (Object.values(db.users).some(x => x.id !== u.id && x.username.toLowerCase() === nn.toLowerCase())) return cb({ error: 'Bu kullanıcı adı alınmış.' });
      u.username = nn;
      for (const id in servers) for (const cid in servers[id].messages) for (const m of servers[id].messages[cid]) if (m.uid === u.id) m.username = nn;
    }
    if (d.bio !== undefined) u.bio = String(d.bio).slice(0, 190);
    if (['online', 'idle', 'dnd', 'invisible'].includes(d.status)) u.status = d.status;
    if (d.game !== undefined) u.game = String(d.game).slice(0, 40);
    for (const k of ['avatar', 'banner', 'wall']) {
      if (d[k] === null) { u[k] = ''; u[k + 'V'] = 0; }
      else if (d[k] !== undefined) {
        if (!okImg(d[k])) return cb({ error: 'Geçersiz görsel.' });
        u[k] = d[k]; u[k + 'V'] = Date.now();
      }
    }
    save();
    const p = pub(u), srv = S();
    if (srv) {
      srv.members[socket.id] = p;
      if (srv.voiceUsers[socket.id]) Object.assign(srv.voiceUsers[socket.id], p);
      io.to(sid).emit('update-members', srv.members);
      io.to(sid).emit('update-voice-users', srv.voiceUsers);
    }
    cb({ me: mine(u) });
  });

  socket.on('equip', ({ cat, id } = {}, cb) => {
    cb = ack(cb); const u = U();
    if (!SHOP[cat] || !(id === null || SHOP[cat].includes(id))) return cb({ error: 'Geçersiz öğe.' });
    if (id && !mine(u).own.includes(cat + ':' + id)) return cb({ error: 'Bu öğe sende yok.' });
    u.eq = u.eq || {}; if (id) u.eq[cat] = id; else delete u.eq[cat];
    save();
    const p = pub(u), srv = S();
    if (srv) {
      srv.members[socket.id] = p;
      if (srv.voiceUsers[socket.id]) Object.assign(srv.voiceUsers[socket.id], p);
      io.to(sid).emit('update-members', srv.members); io.to(sid).emit('update-voice-users', srv.voiceUsers);
    }
    cb({ me: mine(u) });
  });

  // Moderasyon: sunucu sahibi (veya Vexa sahibi) at / yasakla / sustur
  socket.on('mod', ({ uid, act } = {}, cb) => {
    cb = ack(cb); const srv = S();
    if (!srv || !rl(socket, 'mod', 10, 60e3)) return cb({ error: 'Biraz yavaş ol.' });
    if (!(pub(U()).owner || srv.ownerId === socket.uid)) return cb({ error: 'Yetkin yok.' });
    const tu = db.users[uid];
    if (!tu || uid === socket.uid || pub(tu).owner || uid === srv.ownerId) return cb({ error: 'Bu kişiye işlem yapılamaz.' });
    const ent = Object.entries(srv.members).find(([, m]) => m.id === uid), t = ent && io.sockets.sockets.get(ent[0]);
    const vu = t && srv.voiceUsers[t.id];
    const refresh = () => io.to(sid).emit('update-voice-users', srv.voiceUsers);
    if (act === 'mute' || act === 'unmute') {
      if (!vu) return cb({ error: 'Kullanıcı ses kanalında değil.' });
      vu.forceMuted = act === 'mute'; if (vu.forceMuted) vu.isMuted = true;
      t.emit(act === 'mute' ? 'force-mute' : 'force-unmute'); refresh(); return cb({ ok: true });
    }
    if (act === 'deafen' || act === 'undeafen') {
      if (!vu) return cb({ error: 'Kullanıcı ses kanalında değil.' });
      vu.forceDeaf = act === 'deafen'; if (vu.forceDeaf) vu.isDeafened = true;
      t.emit(act === 'deafen' ? 'force-deaf' : 'force-undeaf'); refresh(); return cb({ ok: true });
    }
    if (act === 'vkick') {
      if (!vu) return cb({ error: 'Kullanıcı ses kanalında değil.' });
      delete srv.voiceUsers[t.id]; t.emit('voice-kicked'); refresh(); return cb({ ok: true });
    }
    if (act === 'unban') { if (db.bans) delete db.bans[srv.id + ':' + uid]; save(); return cb({ ok: true }); }
    if (act === 'ban') { db.bans = db.bans || {}; db.bans[srv.id + ':' + uid] = 1; save(); }
    else if (act !== 'kick') return cb({ error: 'Geçersiz işlem.' });
    if (t) { t.emit('kicked', { ban: act === 'ban' }); t.disconnect(true); }
    cb({ ok: true });
  });
  socket.on('list-bans', (_, cb) => {
    cb = ack(cb); const srv = S();
    if (!srv || !(pub(U()).owner || srv.ownerId === socket.uid)) return cb({ error: 'Yetkin yok.' });
    const pre = srv.id + ':';
    cb({ bans: Object.keys(db.bans || {}).filter(k => k.startsWith(pre)).map(k => { const u = db.users[k.slice(pre.length)]; return u ? { id: u.id, username: u.username } : null; }).filter(Boolean) });
  });
  socket.on('accept-rules', (_, cb) => { U().rules = true; save(); ack(cb)({ ok: true }); });

  // Sadece sahibe (OWNER_EMAIL) açık: kayıtlı üyeler
  socket.on('admin-users', (_, cb) => {
    cb = ack(cb);
    if (!pub(U()).owner) return cb({ error: 'yetki yok' });
    cb({ users: Object.values(db.users).map(u => ({ id: u.id, username: u.username, email: u.email, created: u.created })) });
  });

  socket.on('join-voice', ({ channelId } = {}, cb) => {
    cb = ack(cb);
    const srv = S();
    if (!srv) return cb({ error: 'Sunucu yok.' });
    if (!srv.channels.some(c => c.id === channelId && c.type === 'voice')) return cb({ error: 'Kanal yok.' });
    const peers = Object.keys(srv.voiceUsers).filter(id => id !== socket.id && srv.voiceUsers[id].channelId === channelId);
    if (peers.length >= MAX_VOICE - 1) return cb({ error: 'Ses kanalı dolu (en fazla 4 kişi).' });
    srv.voiceUsers[socket.id] = { ...pub(U()), channelId, isSharing: false, isMuted: false, isDeafened: false, streamId: null };
    cb({ peers });
    io.to(sid).emit('update-voice-users', srv.voiceUsers);
  });

  socket.on('leave-voice', leaveVoiceInternal);

  socket.on('voice-state', state => {
    const srv = S();
    if (srv && srv.voiceUsers[socket.id] && rl(socket, 'vs', 30, 10e3)) {
      const { isSharing, isMuted, isDeafened, streamId } = state || {};
      const vu = srv.voiceUsers[socket.id];
      Object.assign(vu, { isSharing: !!isSharing, isMuted: !!isMuted || !!vu.forceMuted, isDeafened: !!isDeafened || !!vu.forceDeaf, streamId: typeof streamId === 'string' ? streamId.slice(0, 80) : null });
      io.to(sid).emit('update-voice-users', srv.voiceUsers);
    }
  });

  // WebRTC sinyalleşme: sadece aynı ses kanalındakiler birbirine sinyal yollayabilir
  socket.on('signal', ({ to, signal } = {}) => {
    const srv = S();
    const a = srv && srv.voiceUsers[socket.id], b = srv && srv.voiceUsers[to];
    if (!a || !b || a.channelId !== b.channelId || !rl(socket, 'sig', 400, 10e3)) return;
    io.to(to).emit('signal', { from: socket.id, signal });
  });

  socket.on('disconnect', () => {
    const srv = S();
    if (!srv) return;
    leaveVoiceInternal();
    delete srv.members[socket.id];
    io.to(sid).emit('update-members', srv.members);
  });
});

process.on('unhandledRejection', e => console.error('Hata:', e && e.message));
const PORT = process.env.PORT || 3000;
async function seedOwner() {
  if (!OWNER || !OWNER_PASS || findEmail(OWNER)) return;
  let name = OWNER_NAME, n = 1;
  while (nameTaken(name)) name = OWNER_NAME + (++n);
  const id = crypto.randomBytes(8).toString('hex');
  db.users[id] = { id, email: OWNER, username: name, pass: await bcrypt.hash(OWNER_PASS.slice(0, 72), 10), avatar: '', banner: '', bio: '', avatarV: 0, bannerV: 0, created: Date.now(), rules: true };
  save(); console.log('Sahip hesabı oluşturuldu:', OWNER);
}
// Ek hesaplar (arkadaşlar vb.): Render > Environment > SEED_USERS = e-posta|kullanıcıadı|şifre;e-posta2|ad2|şifre2
// Hesap yoksa açılışta oluşturulur (e-posta kodu gerekmez). Şifre koda yazılmaz.
async function seedExtra() {
  for (const part of String(process.env.SEED_USERS || '').split(';')) {
    const [e, n, ...pw] = part.split('|'), email = String(e || '').trim().toLowerCase(), pass = pw.join('|');
    if (!EMAIL_RE.test(email) || !n || pass.length < 8 || findEmail(email)) continue;
    let name = n.trim().slice(0, 24), i = 1;
    while (nameTaken(name)) name = n.trim().slice(0, 20) + (++i);
    const id = crypto.randomBytes(8).toString('hex');
    db.users[id] = { id, email, username: name, pass: await bcrypt.hash(pass.slice(0, 72), 10), avatar: '', banner: '', bio: '', avatarV: 0, bannerV: 0, created: Date.now(), rules: true };
    save(); console.log('Hesap oluşturuldu:', email);
  }
}
function restoreServers() {
  for (const id in db.servers) {
    const o = db.servers[id]; if (!o || !o.channels) continue;
    servers[id] = { ...o, voiceUsers: {}, members: {} };
    for (const c of o.channels) if (c.type === 'text' && !servers[id].messages[c.id]) servers[id].messages[c.id] = [];
  }
}
// Render ücretsiz planda uyumasın diye 5 dakikada bir kendini yoklar
const SELF = (process.env.SELF_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
if (SELF) setInterval(() => fetch(SELF + '/healthz').catch(() => {}), 5 * 60e3);
app.get('/healthz', (q, r) => r.send('ok'));
loadDB().then(restoreServers).then(seedOwner).then(seedExtra).then(() => server.listen(PORT, '0.0.0.0', () => console.log(`✅ Sunucu hazır: http://localhost:${PORT}`)));
