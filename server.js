// خادم «دعوة بظهر الغيب» — Node.js بدون أي تبعيات خارجية
// تسجيل ودخول، هموم بدون أسماء، دعاء، انفراج، إشعارات، فلترة، تحديد معدل.
// قاعدة البيانات ملف JSON مشفر AES-256-GCM. شغّله خلف HTTPS (وكيل عكسي) في الإنتاج.
'use strict';
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = parseInt(process.env.PORT || '8080', 10);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'duaa-db.enc');
const KEY_FILE = path.join(DATA_DIR, 'data.key');
fs.mkdirSync(DATA_DIR, { recursive: true });

// مفتاح تشفير قاعدة البيانات: من البيئة DATA_KEY (hex 64) أو ملف مفتاح بصلاحيات 0600
function loadKey() {
  if (process.env.DATA_KEY) {
    const k = Buffer.from(process.env.DATA_KEY, 'hex');
    if (k.length !== 32) throw new Error('DATA_KEY must be 64 hex chars (32 bytes)');
    return k;
  }
  if (fs.existsSync(KEY_FILE)) return Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex');
  const k = crypto.randomBytes(32);
  fs.writeFileSync(KEY_FILE, k.toString('hex'), { mode: 0o600 });
  return k;
}
const KEY = loadKey();

let db = { users: [], worries: [], sessions: [] };
function saveDb() {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(db), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify({
    iv: iv.toString('base64'), tag: tag.toString('base64'), data: enc.toString('base64')
  }), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
}
function loadDb() {
  if (!fs.existsSync(DB_FILE)) return;
  const raw = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(raw.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(raw.tag, 'base64'));
  const dec = Buffer.concat([decipher.update(Buffer.from(raw.data, 'base64')), decipher.final()]);
  db = JSON.parse(dec.toString('utf8'));
}
loadDb();

// ---------- كلمات المرور والتوكنات ----------
function hashPassword(pass, salt) {
  return crypto.pbkdf2Sync(pass, salt, 120000, 32, 'sha256').toString('base64');
}
function verifyPassword(pass, salt, expected) {
  const got = Buffer.from(hashPassword(pass, salt), 'base64');
  const exp = Buffer.from(expected, 'base64');
  return got.length === exp.length && crypto.timingSafeEqual(got, exp);
}
function newSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  db.sessions.push({ tokenHash, userId, created: Date.now() });
  return token;
}
function authUser(req) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) return null;
  const tokenHash = crypto.createHash('sha256').update(h.slice(7)).digest('hex');
  const s = db.sessions.find(x => x.tokenHash === tokenHash);
  if (!s) return null;
  return db.users.find(u => u.id === s.userId) || null;
}

// ---------- فلترة ----------
const BAD = ['سب', 'شتم', 'قذر', 'حقير', 'لعنة', 'كلب', 'حمار'];
function filterError(text) {
  const t = (text || '').trim();
  if (t.length < 3) return 'اكتب همّك بسطر واضح';
  if (t.length > 140) return 'سطر واحد قصير يكفي، 140 حرفاً كحد أقصى';
  if (/https?:\/\/|www\.|\.com|\.net|\.sa/i.test(t)) return 'بدون روابط، همّك بسطر واحد';
  if (/\d{7,}/.test(t.replace(/\s/g, ''))) return 'بدون أرقام تواصل، هويتك تبقى مخفية';
  for (const b of BAD) if (t.includes(b)) return 'خلّ كلامك طيباً، هذا مكان دعاء';
  return null;
}

// ---------- تحديد معدل بسيط لكل IP ----------
const hits = new Map();
function rateLimited(ip, bucket, limit, windowMs) {
  const now = Date.now();
  const key = ip + '|' + bucket;
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now);
  hits.set(key, arr);
  return arr.length > limit;
}

function stats() {
  let prayers = 0, relieved = 0;
  for (const w of db.worries) { prayers += w.prayedBy.length; if (w.relieved) relieved++; }
  return { worries: db.worries.length, prayers, relieved, users: db.users.length };
}
function publicWorry(w, me) {
  return {
    id: w.id, text: w.text, created: w.created, relieved: w.relieved,
    prayers: w.prayedBy.length,
    mine: me ? w.ownerId === me.id : false,
    prayedByMe: me ? w.prayedBy.includes(me.id) : false
  };
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 16384) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const ip = req.socket.remoteAddress || 'unknown';
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (req.method === 'GET' && p === '/health') return send(res, 200, { ok: true, app: 'duaa' });
    if (req.method === 'GET' && p === '/api/stats') return send(res, 200, stats());

    if (req.method === 'POST' && (p === '/api/register' || p === '/api/login')) {
      if (rateLimited(ip, 'auth', 20, 10 * 60 * 1000)) return send(res, 429, { error: 'محاولات كثيرة، انتظر قليلاً' });
      const { name, password } = await readBody(req);
      const n = String(name || '').trim();
      const pass = String(password || '');
      if (n.length < 3) return send(res, 400, { error: 'اسم المستخدم 3 أحرف على الأقل' });
      if (pass.length < 6) return send(res, 400, { error: 'كلمة المرور 6 أحرف على الأقل' });
      let user = db.users.find(u => u.name.toLowerCase() === n.toLowerCase());
      if (p === '/api/register') {
        if (user) return send(res, 409, { error: 'هذا الاسم مسجل، جرّب تسجيل الدخول' });
        const salt = crypto.randomBytes(16).toString('base64');
        user = { id: crypto.randomUUID(), name: n, salt, hash: hashPassword(pass, salt), created: Date.now() };
        db.users.push(user);
      } else {
        if (!user || !verifyPassword(pass, user.salt, user.hash))
          return send(res, 401, { error: 'الاسم أو كلمة المرور غير صحيحة' });
      }
      const token = newSession(user.id);
      saveDb();
      return send(res, 200, { token, name: user.name });
    }

    // كل ما بعد هذا يحتاج دخولاً
    const me = authUser(req);
    if (!me) return send(res, 401, { error: 'سجّل دخولك أولاً' });

    if (req.method === 'POST' && p === '/api/logout') {
      const tokenHash = crypto.createHash('sha256').update((req.headers.authorization || '').slice(7)).digest('hex');
      db.sessions = db.sessions.filter(s => s.tokenHash !== tokenHash);
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (req.method === 'GET' && p === '/api/feed') {
      const worries = [...db.worries].sort((a, b) => b.created - a.created).slice(0, 200)
        .map(w => publicWorry(w, me));
      return send(res, 200, { worries, stats: stats() });
    }

    if (req.method === 'POST' && p === '/api/worries') {
      if (rateLimited(ip, 'post', 30, 60 * 60 * 1000)) return send(res, 429, { error: 'نشرت هموماً كثيرة، انتظر قليلاً' });
      const { text } = await readBody(req);
      const err = filterError(String(text || ''));
      if (err) return send(res, 400, { error: err });
      const w = {
        id: crypto.randomUUID(), ownerId: me.id, text: String(text).trim(),
        created: Date.now(), relieved: false, prayedBy: [], seenPrayers: 0, reliefSeenBy: []
      };
      db.worries.push(w);
      saveDb();
      return send(res, 201, { worry: publicWorry(w, me) });
    }

    const prayMatch = p.match(/^\/api\/worries\/([\w-]+)\/pray$/);
    if (req.method === 'POST' && prayMatch) {
      const w = db.worries.find(x => x.id === prayMatch[1]);
      if (!w) return send(res, 404, { error: 'الهمّ غير موجود' });
      if (w.ownerId === me.id) return send(res, 400, { error: 'هذا همّك أنت' });
      if (w.relieved) return send(res, 400, { error: 'هذا الهمّ انفرج، الحمد لله' });
      if (!w.prayedBy.includes(me.id)) { w.prayedBy.push(me.id); saveDb(); }
      return send(res, 200, { worry: publicWorry(w, me) });
    }

    const reliefMatch = p.match(/^\/api\/worries\/([\w-]+)\/relief$/);
    if (req.method === 'POST' && reliefMatch) {
      const w = db.worries.find(x => x.id === reliefMatch[1]);
      if (!w) return send(res, 404, { error: 'الهمّ غير موجود' });
      if (w.ownerId !== me.id) return send(res, 403, { error: 'صاحب الهمّ فقط يعلن انفراجه' });
      w.relieved = true;
      saveDb();
      return send(res, 200, { worry: publicWorry(w, me) });
    }

    if (req.method === 'GET' && p === '/api/me') {
      const mine = db.worries.filter(w => w.ownerId === me.id)
        .sort((a, b) => b.created - a.created).map(w => publicWorry(w, me));
      let newPrayers = 0;
      for (const w of db.worries)
        if (w.ownerId === me.id) newPrayers += Math.max(0, w.prayedBy.length - (w.seenPrayers || 0));
      const reliefNews = db.worries
        .filter(w => w.relieved && w.prayedBy.includes(me.id) && !(w.reliefSeenBy || []).includes(me.id))
        .map(w => ({ id: w.id, text: w.text }));
      return send(res, 200, { name: me.name, mine, newPrayers, reliefNews, stats: stats() });
    }

    if (req.method === 'POST' && p === '/api/notifications/seen') {
      for (const w of db.worries) {
        if (w.ownerId === me.id) w.seenPrayers = w.prayedBy.length;
        if (w.relieved && w.prayedBy.includes(me.id)) {
          w.reliefSeenBy = w.reliefSeenBy || [];
          if (!w.reliefSeenBy.includes(me.id)) w.reliefSeenBy.push(me.id);
        }
      }
      saveDb();
      return send(res, 200, { ok: true });
    }

    return send(res, 404, { error: 'غير موجود' });
  } catch (e) {
    return send(res, 400, { error: 'طلب غير صالح' });
  }
});

server.listen(PORT, () => console.log('Duaa server listening on :' + PORT));
