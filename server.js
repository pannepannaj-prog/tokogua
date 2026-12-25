'use strict';
/*
 * PUN Cloud Server — backend kontrol AI Agent Coder + PUN Toko (APK Admin/Pembeli).
 * Node.js zero-dependency: cukup `node server.js`.
 *
 * Konfigurasi lewat environment variable (lihat .env.example):
 *   PORT, HOST, ADMIN_USERNAME, ADMIN_PASSWORD, TOKEN_SECRET,
 *   RANGGACODE_API_KEY, RANGGACODE_BASE_URL, DATA_DIR, CORS_ORIGIN
 *
 * Password admin TIDAK ada di kode: hanya dari ADMIN_PASSWORD saat deploy,
 * di-hash dengan scrypt di memori saat server berjalan.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'punnkocak').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const RANGGACODE_API_KEY = process.env.RANGGACODE_API_KEY || '';
const RANGGACODE_BASE_URL =
  process.env.RANGGACODE_BASE_URL || 'https://api.ranggacode.my.id/api/ai/algolia';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const TOKEN_TTL_SECONDS = parseInt(process.env.TOKEN_TTL_SECONDS || String(7 * 24 * 3600), 10);
const MAX_BODY_BYTES = 128 * 1024;
const MAX_PROMPT_CHARS = 12000;
const AI_TIMEOUT_MS = 90000;

let TOKEN_SECRET = process.env.TOKEN_SECRET || '';
if (!TOKEN_SECRET) {
  TOKEN_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('[peringatan] TOKEN_SECRET kosong: memakai secret acak per proses. ' +
    'Token login akan hangus setiap server restart. Isi TOKEN_SECRET di environment untuk produksi.');
}
if (!ADMIN_PASSWORD) {
  console.warn('[peringatan] ADMIN_PASSWORD kosong: login admin DINONAKTIFKAN. ' +
    'Isi ADMIN_PASSWORD di environment server untuk mengaktifkan panel admin.');
}
if (!RANGGACODE_API_KEY) {
  console.warn('[peringatan] RANGGACODE_API_KEY kosong: endpoint /api/ai akan membalas error konfigurasi.');
}

/* ---------------- Database file JSON (penulisan atomik) ---------------- */
const DB_FILE = path.join(DATA_DIR, 'db.json');
const DEFAULT_DB = {
  settings: { freeLimit: { aiPerDay: 10, storageMB: 100, maxProjects: 5 } },
  users: [],
};

function loadDb() {
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const db = JSON.parse(raw);
    if (!db.settings || !db.settings.freeLimit) db.settings = structuredClone(DEFAULT_DB.settings);
    if (!Array.isArray(db.users)) db.users = [];
    return db;
  } catch (e) {
    return structuredClone(DEFAULT_DB);
  }
}

const db = loadDb();

function saveDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

/* ---------------- Util ---------------- */
function jakartaToday() {
  // en-CA menghasilkan format YYYY-MM-DD.
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Jakarta', year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(new Date());
}

function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, 64);
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}

function verifyPassword(password, saltHex, expectedHashHex) {
  try {
    const { hash } = hashPassword(password, saltHex);
    const a = Buffer.from(hash, 'hex');
    const b = Buffer.from(expectedHashHex, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
}

// Hash password admin sekali saat startup (dari env, tidak pernah disimpan ke disk).
const adminCredential = ADMIN_PASSWORD ? hashPassword(ADMIN_PASSWORD) : null;

function base64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function signToken(payload) {
  const now = Math.floor(Date.now() / 1000);
  const body = { ...payload, iat: now, exp: now + TOKEN_TTL_SECONDS };
  const encoded = base64url(JSON.stringify(body));
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest();
  return encoded + '.' + base64url(sig);
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expected = base64url(crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest());
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  } catch (e) {
    return null;
  }
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

function usageToday(user) {
  if (!user.usage || user.usage.date !== jakartaToday()) return 0;
  return user.usage.count || 0;
}

function effectiveAiLimit(user) {
  if (user.limitOverride !== null && user.limitOverride !== undefined) return user.limitOverride;
  if (user.plan === 'premium') return null; // null = tanpa batas harian
  return db.settings.freeLimit.aiPerDay;
}

function publicUser(user) {
  const used = usageToday(user);
  const limit = effectiveAiLimit(user);
  return {
    id: user.id,
    username: user.username,
    plan: user.plan,
    banned: !!user.banned,
    limitOverride: user.limitOverride === undefined ? null : user.limitOverride,
    aiUsedToday: used,
    aiLimitPerDay: limit,
    aiRemainingToday: limit === null ? null : Math.max(0, limit - used),
    freeLimit: db.settings.freeLimit,
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt || null,
  };
}

function findUserByUsername(username) {
  const needle = String(username || '').toLowerCase();
  return db.users.find((u) => u.username.toLowerCase() === needle) || null;
}

function findUserById(id) {
  return db.users.find((u) => u.id === id) || null;
}

/* Rate limit percobaan login: maks 10 gagal per 15 menit per IP+username. */
const loginAttempts = new Map();
function loginRateLimited(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry) return false;
  if (now - entry.firstAt > 15 * 60 * 1000) {
    loginAttempts.delete(key);
    return false;
  }
  return entry.count >= 10;
}
function recordLoginFailure(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry || now - entry.firstAt > 15 * 60 * 1000) {
    loginAttempts.set(key, { count: 1, firstAt: now });
  } else {
    entry.count += 1;
  }
}
function clearLoginFailures(key) {
  loginAttempts.delete(key);
}

/* ---------------- HTTP helpers ---------------- */
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res, status, message) {
  sendJson(res, status, { ok: false, error: message });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Body terlalu besar.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(Object.assign(new Error('Body harus JSON yang valid.'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function authPayload(req) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return null;
  return verifyToken(match[1].trim());
}

function requireAdmin(req, res) {
  const payload = authPayload(req);
  if (!payload || payload.role !== 'admin') {
    sendError(res, 401, 'Token admin tidak valid atau sudah kedaluwarsa. Silakan login admin lagi.');
    return null;
  }
  return payload;
}

function requireUser(req, res) {
  const payload = authPayload(req);
  if (!payload || payload.role !== 'user') {
    sendError(res, 401, 'Silakan login dulu untuk memakai fitur ini.');
    return null;
  }
  const user = findUserById(payload.sub);
  if (!user) {
    sendError(res, 401, 'Akun tidak ditemukan. Silakan login lagi.');
    return null;
  }
  return user;
}

function isIntInRange(v, min, max) {
  return Number.isInteger(v) && v >= min && v <= max;
}

/* ---------------- Route handlers ---------------- */
async function handleRegister(req, res) {
  const body = await readBody(req);
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) {
    return sendError(res, 400, 'Username harus 3-32 karakter: huruf, angka, titik, strip, atau underscore.');
  }
  if (password.length < 6) {
    return sendError(res, 400, 'Password minimal 6 karakter.');
  }
  if (username.toLowerCase() === ADMIN_USERNAME.toLowerCase()) {
    return sendError(res, 409, 'Username itu sudah dipakai.');
  }
  if (findUserByUsername(username)) {
    return sendError(res, 409, 'Username sudah terdaftar. Coba username lain atau login.');
  }
  const { salt, hash } = hashPassword(password);
  const user = {
    id: crypto.randomUUID(),
    username,
    passwordSalt: salt,
    passwordHash: hash,
    plan: 'free',
    banned: false,
    limitOverride: null,
    usage: { date: jakartaToday(), count: 0 },
    createdAt: new Date().toISOString(),
    lastLoginAt: null,
  };
  db.users.push(user);
  saveDb();
  const token = signToken({ sub: user.id, role: 'user', username: user.username });
  sendJson(res, 201, { ok: true, token, user: publicUser(user) });
}

async function handleUserLogin(req, res) {
  const body = await readBody(req);
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  const rateKey = 'user:' + (req.socket.remoteAddress || '') + ':' + username.toLowerCase();
  if (loginRateLimited(rateKey)) {
    return sendError(res, 429, 'Terlalu banyak percobaan login gagal. Tunggu 15 menit lalu coba lagi.');
  }
  const user = findUserByUsername(username);
  if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
    recordLoginFailure(rateKey);
    return sendError(res, 401, 'Username atau password salah.');
  }
  if (user.banned) {
    return sendError(res, 403, 'Akun kamu diblokir oleh admin. Hubungi admin untuk info lebih lanjut.');
  }
  clearLoginFailures(rateKey);
  user.lastLoginAt = new Date().toISOString();
  saveDb();
  const token = signToken({ sub: user.id, role: 'user', username: user.username });
  sendJson(res, 200, { ok: true, token, user: publicUser(user) });
}

async function handleAdminLogin(req, res) {
  const body = await readBody(req);
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  if (!adminCredential) {
    return sendError(res, 503, 'Login admin belum diaktifkan di server ini. Admin server perlu mengisi ADMIN_PASSWORD di environment lalu restart server.');
  }
  const rateKey = 'admin:' + (req.socket.remoteAddress || '') + ':' + username.toLowerCase();
  if (loginRateLimited(rateKey)) {
    return sendError(res, 429, 'Terlalu banyak percobaan login admin gagal. Tunggu 15 menit lalu coba lagi.');
  }
  const usernameOk = username.toLowerCase() === ADMIN_USERNAME.toLowerCase();
  // Tetap verifikasi password walau username salah, agar timing tidak membocorkan info.
  const passwordOk = verifyPassword(password, adminCredential.salt, adminCredential.hash);
  if (!usernameOk || !passwordOk) {
    recordLoginFailure(rateKey);
    return sendError(res, 401, 'Username atau password admin salah.');
  }
  clearLoginFailures(rateKey);
  const token = signToken({ sub: 'admin', role: 'admin', username: ADMIN_USERNAME });
  sendJson(res, 200, { ok: true, token, admin: { username: ADMIN_USERNAME } });
}

async function handleAi(req, res) {
  const user = requireUser(req, res);
  if (!user) return;
  if (user.banned) {
    return sendError(res, 403, 'Akun kamu diblokir oleh admin, jadi AI tidak bisa dipakai.');
  }
  const body = await readBody(req);
  const prompt = String(body.prompt || '').trim();
  if (!prompt) return sendError(res, 400, 'Prompt kosong. Tulis perintah untuk AI dulu.');
  if (prompt.length > MAX_PROMPT_CHARS) {
    return sendError(res, 400, 'Prompt terlalu panjang (maksimal ' + MAX_PROMPT_CHARS + ' karakter). Persingkat perintah atau konteks file-nya.');
  }
  const limit = effectiveAiLimit(user);
  const used = usageToday(user);
  if (limit !== null && used >= limit) {
    return sendJson(res, 429, {
      ok: false,
      error: 'Kuota AI hari ini sudah habis (' + used + '/' + limit + '). Kuota reset besok (Asia/Jakarta), atau upgrade ke premium / hubungi admin.',
      usage: { aiUsedToday: used, aiLimitPerDay: limit, aiRemainingToday: 0 },
    });
  }
  if (!RANGGACODE_API_KEY) {
    return sendError(res, 503, 'Server belum dikonfigurasi untuk AI (API key upstream belum diisi admin server). Coba lagi nanti atau hubungi admin.');
  }

  const upstreamUrl = RANGGACODE_BASE_URL +
    (RANGGACODE_BASE_URL.includes('?') ? '&' : '?') +
    'apikey=' + encodeURIComponent(RANGGACODE_API_KEY) +
    '&prompt=' + encodeURIComponent(prompt);

  let upstream;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), AI_TIMEOUT_MS);
    try {
      upstream = await fetch(upstreamUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: ctrl.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  } catch (e) {
    const msg = e && e.name === 'AbortError'
      ? 'AI terlalu lama merespons (timeout). Kuota kamu tidak berkurang, silakan coba lagi.'
      : 'Tidak bisa menghubungi layanan AI upstream. Kuota kamu tidak berkurang, silakan coba lagi.';
    return sendError(res, 502, msg);
  }

  let data = null;
  try {
    data = await upstream.json();
  } catch (e) {
    return sendError(res, 502, 'Balasan layanan AI tidak bisa dibaca. Kuota kamu tidak berkurang, silakan coba lagi.');
  }
  const answer = data && data.data && typeof data.data.answer === 'string'
    ? data.data.answer
    : (data && typeof data.answer === 'string' ? data.answer : null);
  if (!upstream.ok || (data && data.status === false) || !answer) {
    return sendError(res, 502, 'Layanan AI upstream membalas error (mungkin kuota/API key upstream bermasalah). Kuota kamu tidak berkurang.');
  }

  // Pemakaian hanya naik bila upstream berhasil.
  const today = jakartaToday();
  if (!user.usage || user.usage.date !== today) user.usage = { date: today, count: 0 };
  user.usage.count += 1;
  saveDb();

  const newUsed = user.usage.count;
  sendJson(res, 200, {
    ok: true,
    answer,
    usage: {
      aiUsedToday: newUsed,
      aiLimitPerDay: limit,
      aiRemainingToday: limit === null ? null : Math.max(0, limit - newUsed),
    },
  });
}

function handleAdminStats(req, res) {
  if (!requireAdmin(req, res)) return;
  const today = jakartaToday();
  sendJson(res, 200, {
    ok: true,
    stats: {
      totalUsers: db.users.length,
      freeUsers: db.users.filter((u) => u.plan !== 'premium').length,
      premiumUsers: db.users.filter((u) => u.plan === 'premium').length,
      bannedUsers: db.users.filter((u) => u.banned).length,
      aiUsageToday: db.users.reduce(
        (sum, u) => sum + (u.usage && u.usage.date === today ? u.usage.count || 0 : 0), 0),
      dateJakarta: today,
      freeLimit: db.settings.freeLimit,
      aiConfigured: !!RANGGACODE_API_KEY,
      adminConfigured: !!adminCredential,
    },
  });
}

function handleAdminUsers(req, res, url) {
  if (!requireAdmin(req, res)) return;
  const q = (url.searchParams.get('q') || '').toLowerCase();
  const users = db.users
    .filter((u) => !q || u.username.toLowerCase().includes(q))
    .map(publicUser);
  sendJson(res, 200, { ok: true, users });
}

async function handleAdminFreeLimit(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readBody(req);
  const next = { ...db.settings.freeLimit };
  if (body.aiPerDay !== undefined) {
    if (!isIntInRange(body.aiPerDay, 0, 100000)) {
      return sendError(res, 400, 'aiPerDay harus bilangan bulat 0-100000.');
    }
    next.aiPerDay = body.aiPerDay;
  }
  if (body.storageMB !== undefined) {
    if (!isIntInRange(body.storageMB, 1, 1000000)) {
      return sendError(res, 400, 'storageMB harus bilangan bulat 1-1000000.');
    }
    next.storageMB = body.storageMB;
  }
  if (body.maxProjects !== undefined) {
    if (!isIntInRange(body.maxProjects, 0, 100000)) {
      return sendError(res, 400, 'maxProjects harus bilangan bulat 0-100000.');
    }
    next.maxProjects = body.maxProjects;
  }
  db.settings.freeLimit = next;
  saveDb();
  sendJson(res, 200, { ok: true, freeLimit: db.settings.freeLimit });
}

async function handleAdminPatchUser(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const user = findUserById(id);
  if (!user) return sendError(res, 404, 'User tidak ditemukan.');
  const body = await readBody(req);
  if (body.plan !== undefined) {
    if (body.plan !== 'free' && body.plan !== 'premium') {
      return sendError(res, 400, 'plan harus "free" atau "premium".');
    }
    user.plan = body.plan;
  }
  if (body.banned !== undefined) {
    if (typeof body.banned !== 'boolean') {
      return sendError(res, 400, 'banned harus true atau false.');
    }
    user.banned = body.banned;
  }
  const override = body.limitOverride !== undefined ? body.limitOverride : body.limitOverrideAiPerDay;
  if (override !== undefined) {
    if (override !== null && !isIntInRange(override, 0, 100000)) {
      return sendError(res, 400, 'limitOverride harus null (ikut limit global/premium) atau bilangan bulat 0-100000.');
    }
    user.limitOverride = override;
  }
  saveDb();
  sendJson(res, 200, { ok: true, user: publicUser(user) });
}

function handleAdminResetUsage(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const user = findUserById(id);
  if (!user) return sendError(res, 404, 'User tidak ditemukan.');
  user.usage = { date: jakartaToday(), count: 0 };
  saveDb();
  sendJson(res, 200, { ok: true, user: publicUser(user) });
}


/* ---------------- PUN Toko (APK Admin + APK Pembeli) ----------------
 * Admin menambah barang/jasa + promosi, mengatur maintenance dan
 * dashboard pembeli; pembeli belanja dan bayar via e-wallet
 * (DANA/OVO/GoPay/ShopeePay/LinkAja/QRIS) dengan verifikasi admin.
 * Nomor e-wallet diatur admin di pengaturan toko, bukan di kode.
 */
const EWALLET_KEYS = ['dana', 'ovo', 'gopay', 'shopeepay', 'linkaja', 'qris'];
const EWALLET_LABELS = {
  dana: 'DANA', ovo: 'OVO', gopay: 'GoPay',
  shopeepay: 'ShopeePay', linkaja: 'LinkAja', qris: 'QRIS (semua e-wallet)',
};
const ORDER_STATUSES = ['menunggu_pembayaran', 'dibayar', 'diproses', 'selesai', 'batal'];

function defaultToko() {
  const ewallets = {};
  for (const key of EWALLET_KEYS) {
    ewallets[key] = { label: EWALLET_LABELS[key], number: '', name: '', note: '', enabled: true };
  }
  const now = new Date().toISOString();
  return {
    settings: {
      storeName: 'PUN Toko',
      tagline: 'Barang & jasa pilihan, bayar mudah pakai e-wallet',
      announcement: '',
      bannerTitle: 'Promo hari ini',
      bannerSubtitle: 'Cek barang & jasa yang sedang dipromosikan',
      themeColor: '#2ee6c8',
      layout: 'grid',
      showPromo: true,
      showProducts: true,
      showServices: true,
      maintenance: false,
      maintenanceTitle: 'Toko sedang maintenance',
      maintenanceMessage: 'Kami sedang berbenah sebentar. Coba lagi nanti ya.',
      whatsapp: '',
      ewallets,
    },
    products: [
      {
        id: 'contoh-jasa-animasi', name: '[CONTOH] Jasa Animasi 3D 9:16', type: 'jasa',
        category: 'Jasa', price: 50000, promoPrice: 35000, stock: null, unit: 'video',
        description: 'Contoh jasa: video animasi vertikal 9:16. Ubah atau hapus dari APK Admin.',
        imageUrl: '', emoji: '🎬', badge: 'PROMO', featured: true, active: true, sort: 1,
        sold: 0, createdAt: now, updatedAt: now,
      },
      {
        id: 'contoh-barang', name: '[CONTOH] Barang Digital', type: 'barang',
        category: 'Digital', price: 25000, promoPrice: 0, stock: 10, unit: 'pcs',
        description: 'Contoh barang. Ubah nama, harga, stok, dan foto dari APK Admin.',
        imageUrl: '', emoji: '🛍️', badge: '', featured: false, active: true, sort: 2,
        sold: 0, createdAt: now, updatedAt: now,
      },
    ],
    orders: [],
  };
}

function ensureToko() {
  if (!db.toko || typeof db.toko !== 'object') db.toko = defaultToko();
  const d = defaultToko();
  if (!db.toko.settings || typeof db.toko.settings !== 'object') db.toko.settings = d.settings;
  for (const k of Object.keys(d.settings)) {
    if (db.toko.settings[k] === undefined) db.toko.settings[k] = d.settings[k];
  }
  if (!db.toko.settings.ewallets || typeof db.toko.settings.ewallets !== 'object') {
    db.toko.settings.ewallets = d.settings.ewallets;
  }
  for (const key of EWALLET_KEYS) {
    if (!db.toko.settings.ewallets[key]) db.toko.settings.ewallets[key] = d.settings.ewallets[key];
  }
  if (!Array.isArray(db.toko.products)) db.toko.products = [];
  if (!Array.isArray(db.toko.orders)) db.toko.orders = [];
  return db.toko;
}

function cleanStr(v, max) {
  return String(v === undefined || v === null ? '' : v).trim().slice(0, max);
}
function cleanInt(v, min, max, fallback) {
  const n = Math.round(Number(v));
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}
function publicProduct(p) {
  const price = cleanInt(p.price, 0, 1000000000, 0);
  const promo = cleanInt(p.promoPrice, 0, 1000000000, 0);
  return {
    id: p.id, name: p.name, type: p.type === 'jasa' ? 'jasa' : 'barang',
    category: p.category || 'Umum', price,
    promoPrice: promo > 0 && promo < price ? promo : 0,
    finalPrice: promo > 0 && promo < price ? promo : price,
    stock: p.stock === null || p.stock === undefined ? null : cleanInt(p.stock, 0, 1000000, 0),
    unit: p.unit || 'pcs', description: p.description || '',
    imageUrl: p.imageUrl || '', emoji: p.emoji || '🛍️', badge: p.badge || '',
    featured: !!p.featured, active: p.active !== false,
    sort: cleanInt(p.sort, -100000, 100000, 0), sold: cleanInt(p.sold, 0, 100000000, 0),
    createdAt: p.createdAt || null, updatedAt: p.updatedAt || null,
  };
}
function sortedProducts(list) {
  return list.map(publicProduct).sort((a, b) =>
    (Number(b.featured) - Number(a.featured)) || (a.sort - b.sort) ||
    String(a.name).localeCompare(String(b.name)));
}
function publicOrder(o) {
  return {
    id: o.id, code: o.code, items: o.items, total: o.total,
    uniqueCode: o.uniqueCode, payableTotal: o.payableTotal,
    buyer: o.buyer, payment: o.payment, status: o.status,
    createdAt: o.createdAt, updatedAt: o.updatedAt,
  };
}
function tokoStats(toko) {
  const paid = toko.orders.filter((o) => ['dibayar', 'diproses', 'selesai'].includes(o.status));
  return {
    totalProducts: toko.products.filter((p) => p.type !== 'jasa').length,
    totalServices: toko.products.filter((p) => p.type === 'jasa').length,
    activeItems: toko.products.filter((p) => p.active !== false).length,
    featuredItems: toko.products.filter((p) => p.featured && p.active !== false).length,
    totalOrders: toko.orders.length,
    waitingOrders: toko.orders.filter((o) => o.status === 'menunggu_pembayaran').length,
    revenue: paid.reduce((s, o) => s + (o.payableTotal || o.total || 0), 0),
    maintenance: !!toko.settings.maintenance,
  };
}

function handleTokoStore(req, res) {
  const toko = ensureToko();
  sendJson(res, 200, {
    ok: true,
    settings: toko.settings,
    products: sortedProducts(toko.products.filter((p) => p.active !== false)),
    serverTime: new Date().toISOString(),
  });
}

async function handleTokoCreateOrder(req, res) {
  const toko = ensureToko();
  if (toko.settings.maintenance) {
    return sendError(res, 403, 'Toko sedang maintenance, pesanan belum bisa dibuat. Coba lagi nanti ya.');
  }
  const body = await readBody(req);
  const buyerIn = body.buyer || {};
  const buyer = {
    name: cleanStr(buyerIn.name, 80),
    phone: cleanStr(buyerIn.phone, 30),
    address: cleanStr(buyerIn.address, 300),
    note: cleanStr(buyerIn.note, 300),
  };
  if (!buyer.name) return sendError(res, 400, 'Nama pembeli belum diisi.');
  if (!/^[+0-9][0-9\s-]{7,19}$/.test(buyer.phone)) {
    return sendError(res, 400, 'Nomor WhatsApp/HP pembeli tidak valid.');
  }
  const method = cleanStr(body.paymentMethod, 20).toLowerCase();
  if (!EWALLET_KEYS.includes(method)) {
    return sendError(res, 400, 'Pilih metode pembayaran e-wallet dulu.');
  }
  const wallet = toko.settings.ewallets[method];
  if (!wallet || wallet.enabled === false) {
    return sendError(res, 400, 'Pembayaran ' + EWALLET_LABELS[method] + ' sedang tidak aktif. Pilih e-wallet lain.');
  }
  if (method !== 'qris' && !cleanStr(wallet.number, 40)) {
    return sendError(res, 400, 'Nomor ' + EWALLET_LABELS[method] + ' toko belum diatur admin. Pilih e-wallet lain atau hubungi admin.');
  }
  if (method === 'qris' && !cleanStr(wallet.number, 40) && !cleanStr(wallet.note, 300)) {
    return sendError(res, 400, 'QRIS toko belum diatur admin. Pilih e-wallet lain atau hubungi admin.');
  }
  const itemsIn = Array.isArray(body.items) ? body.items.slice(0, 50) : [];
  if (!itemsIn.length) return sendError(res, 400, 'Keranjang masih kosong.');
  const items = [];
  let total = 0;
  for (const it of itemsIn) {
    const product = toko.products.find((p) => p.id === String(it.productId || ''));
    if (!product || product.active === false) {
      return sendError(res, 400, 'Ada barang/jasa yang sudah tidak tersedia. Muat ulang toko lalu coba lagi.');
    }
    const pub = publicProduct(product);
    const qty = cleanInt(it.qty, 1, 999, 0);
    if (!qty) return sendError(res, 400, 'Jumlah untuk ' + pub.name + ' tidak valid.');
    if (pub.stock !== null && qty > pub.stock) {
      return sendError(res, 400, 'Stok ' + pub.name + ' tinggal ' + pub.stock + '. Kurangi jumlahnya ya.');
    }
    const subtotal = pub.finalPrice * qty;
    total += subtotal;
    items.push({
      productId: pub.id, name: pub.name, type: pub.type,
      price: pub.finalPrice, qty, subtotal,
    });
  }
  if (total <= 0) return sendError(res, 400, 'Total pesanan tidak valid.');
  // Kode unik 3 digit di nominal transfer agar admin mudah mencocokkan pembayaran.
  let uniqueCode = 1 + Math.floor(Math.random() * 999);
  const payableOf = (c) => total + c;
  while (toko.orders.some((o) => o.status === 'menunggu_pembayaran' &&
      o.payableTotal === payableOf(uniqueCode))) {
    uniqueCode = 1 + Math.floor(Math.random() * 999);
  }
  const now = new Date().toISOString();
  const order = {
    id: crypto.randomUUID(),
    code: 'PUN-' + crypto.randomBytes(3).toString('hex').toUpperCase(),
    items, total, uniqueCode, payableTotal: payableOf(uniqueCode),
    buyer,
    payment: {
      method, label: wallet.label || EWALLET_LABELS[method],
      number: cleanStr(wallet.number, 60), name: cleanStr(wallet.name, 80),
      note: cleanStr(wallet.note, 300),
      status: 'belum_bayar', proofNote: '', confirmedAt: null,
    },
    status: 'menunggu_pembayaran', createdAt: now, updatedAt: now,
  };
  // Stok barang berkurang saat pesanan dibuat; batal mengembalikannya.
  for (const it of items) {
    const product = toko.products.find((p) => p.id === it.productId);
    if (product && product.stock !== null && product.stock !== undefined) {
      product.stock = Math.max(0, product.stock - it.qty);
    }
  }
  toko.orders.unshift(order);
  if (toko.orders.length > 2000) toko.orders.length = 2000;
  saveDb();
  sendJson(res, 201, { ok: true, order: publicOrder(order) });
}

function findOrderByCodePhone(toko, code, phone) {
  const c = cleanStr(code, 30).toUpperCase();
  const p = cleanStr(phone, 30).replace(/[^0-9]/g, '');
  return toko.orders.find((o) => o.code === c &&
    String(o.buyer.phone || '').replace(/[^0-9]/g, '') === p) || null;
}

function handleTokoLookupOrder(req, res, url) {
  const toko = ensureToko();
  const order = findOrderByCodePhone(
    toko, url.searchParams.get('code'), url.searchParams.get('phone'));
  if (!order) return sendError(res, 404, 'Pesanan tidak ditemukan. Cek kode pesanan dan nomor HP-nya.');
  sendJson(res, 200, { ok: true, order: publicOrder(order) });
}

async function handleTokoConfirmPayment(req, res, code) {
  const toko = ensureToko();
  const body = await readBody(req);
  const order = findOrderByCodePhone(toko, code, body.phone);
  if (!order) return sendError(res, 404, 'Pesanan tidak ditemukan. Cek kode pesanan dan nomor HP-nya.');
  if (order.status === 'batal') return sendError(res, 400, 'Pesanan ini sudah dibatalkan.');
  if (order.payment.status !== 'terkonfirmasi') {
    order.payment.status = 'menunggu_verifikasi';
    order.payment.proofNote = cleanStr(body.proofNote, 300);
    order.updatedAt = new Date().toISOString();
    saveDb();
  }
  sendJson(res, 200, { ok: true, order: publicOrder(order) });
}

function handleTokoAdminOverview(req, res) {
  if (!requireAdmin(req, res)) return;
  const toko = ensureToko();
  sendJson(res, 200, {
    ok: true, settings: toko.settings,
    products: sortedProducts(toko.products),
    orders: toko.orders.map(publicOrder),
    stats: tokoStats(toko),
  });
}

function sanitizeProductInput(body, existing) {
  const base = existing || {};
  const name = cleanStr(body.name !== undefined ? body.name : base.name, 120);
  if (!name) return { error: 'Nama barang/jasa belum diisi.' };
  const type = body.type !== undefined ? cleanStr(body.type, 10) : (base.type || 'barang');
  if (type !== 'barang' && type !== 'jasa') return { error: 'Tipe harus barang atau jasa.' };
  const price = cleanInt(body.price !== undefined ? body.price : base.price, 0, 1000000000, -1);
  if (price < 0) return { error: 'Harga tidak valid.' };
  const promoPrice = cleanInt(
    body.promoPrice !== undefined ? body.promoPrice : base.promoPrice, 0, 1000000000, 0);
  if (promoPrice > 0 && promoPrice >= price) {
    return { error: 'Harga promo harus lebih murah dari harga normal (atau 0 untuk tanpa promo).' };
  }
  let stock = body.stock !== undefined ? body.stock : base.stock;
  if (stock === '' || stock === undefined) stock = null;
  if (stock !== null) {
    stock = cleanInt(stock, 0, 1000000, -1);
    if (stock < 0) return { error: 'Stok tidak valid. Kosongkan untuk tanpa batas.' };
  }
  const imageUrl = cleanStr(body.imageUrl !== undefined ? body.imageUrl : base.imageUrl, 600);
  if (imageUrl && !/^https?:\/\//i.test(imageUrl)) {
    return { error: 'Link foto harus diawali http:// atau https:// (atau kosongkan).' };
  }
  const now = new Date().toISOString();
  return {
    product: {
      id: base.id || crypto.randomUUID(),
      name, type,
      category: cleanStr(body.category !== undefined ? body.category : base.category, 40) || 'Umum',
      price, promoPrice, stock,
      unit: cleanStr(body.unit !== undefined ? body.unit : base.unit, 20) || 'pcs',
      description: cleanStr(body.description !== undefined ? body.description : base.description, 1000),
      imageUrl,
      emoji: cleanStr(body.emoji !== undefined ? body.emoji : base.emoji, 8) || '🛍️',
      badge: cleanStr(body.badge !== undefined ? body.badge : base.badge, 24),
      featured: body.featured !== undefined ? !!body.featured : !!base.featured,
      active: body.active !== undefined ? !!body.active : base.active !== false,
      sort: cleanInt(body.sort !== undefined ? body.sort : base.sort, -100000, 100000, 0),
      sold: cleanInt(base.sold, 0, 100000000, 0),
      createdAt: base.createdAt || now, updatedAt: now,
    },
  };
}

async function handleTokoAdminCreateProduct(req, res) {
  if (!requireAdmin(req, res)) return;
  const toko = ensureToko();
  const body = await readBody(req);
  const { product, error } = sanitizeProductInput(body, null);
  if (error) return sendError(res, 400, error);
  toko.products.push(product);
  saveDb();
  sendJson(res, 201, { ok: true, product: publicProduct(product), stats: tokoStats(toko) });
}

async function handleTokoAdminPatchProduct(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const toko = ensureToko();
  const idx = toko.products.findIndex((p) => p.id === id);
  if (idx < 0) return sendError(res, 404, 'Barang/jasa tidak ditemukan.');
  const body = await readBody(req);
  const { product, error } = sanitizeProductInput(body, toko.products[idx]);
  if (error) return sendError(res, 400, error);
  toko.products[idx] = product;
  saveDb();
  sendJson(res, 200, { ok: true, product: publicProduct(product), stats: tokoStats(toko) });
}

function handleTokoAdminDeleteProduct(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const toko = ensureToko();
  const before = toko.products.length;
  toko.products = toko.products.filter((p) => p.id !== id);
  if (toko.products.length === before) return sendError(res, 404, 'Barang/jasa tidak ditemukan.');
  saveDb();
  sendJson(res, 200, { ok: true, stats: tokoStats(toko) });
}

async function handleTokoAdminSettings(req, res) {
  if (!requireAdmin(req, res)) return;
  const toko = ensureToko();
  const body = await readBody(req);
  const s = toko.settings;
  const strFields = {
    storeName: 60, tagline: 140, announcement: 200, bannerTitle: 80,
    bannerSubtitle: 160, maintenanceTitle: 80, maintenanceMessage: 300, whatsapp: 30,
  };
  for (const [field, max] of Object.entries(strFields)) {
    if (body[field] !== undefined) s[field] = cleanStr(body[field], max);
  }
  if (!s.storeName) s.storeName = 'PUN Toko';
  if (body.themeColor !== undefined) {
    const c = cleanStr(body.themeColor, 7);
    if (!/^#[0-9a-fA-F]{6}$/.test(c)) return sendError(res, 400, 'Warna tema harus format #rrggbb.');
    s.themeColor = c;
  }
  if (body.layout !== undefined) {
    if (body.layout !== 'grid' && body.layout !== 'list') {
      return sendError(res, 400, 'Layout dashboard harus grid atau list.');
    }
    s.layout = body.layout;
  }
  for (const field of ['showPromo', 'showProducts', 'showServices', 'maintenance']) {
    if (body[field] !== undefined) s[field] = !!body[field];
  }
  if (body.ewallets && typeof body.ewallets === 'object') {
    for (const key of EWALLET_KEYS) {
      const w = body.ewallets[key];
      if (!w || typeof w !== 'object') continue;
      const cur = s.ewallets[key];
      if (w.number !== undefined) cur.number = cleanStr(w.number, 60);
      if (w.name !== undefined) cur.name = cleanStr(w.name, 80);
      if (w.note !== undefined) cur.note = cleanStr(w.note, 300);
      if (w.enabled !== undefined) cur.enabled = !!w.enabled;
      cur.label = EWALLET_LABELS[key];
    }
  }
  saveDb();
  sendJson(res, 200, { ok: true, settings: s, stats: tokoStats(toko) });
}

async function handleTokoAdminPatchOrder(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const toko = ensureToko();
  const order = toko.orders.find((o) => o.id === id || o.code === id);
  if (!order) return sendError(res, 404, 'Pesanan tidak ditemukan.');
  const body = await readBody(req);
  if (body.status !== undefined) {
    if (!ORDER_STATUSES.includes(body.status)) {
      return sendError(res, 400, 'Status pesanan tidak dikenal.');
    }
    const prev = order.status;
    const next = body.status;
    if (prev !== next) {
      // Batal mengembalikan stok; keluar dari batal mengurangi stok lagi.
      const delta = next === 'batal' ? 1 : (prev === 'batal' ? -1 : 0);
      if (delta !== 0) {
        for (const it of order.items) {
          const product = toko.products.find((p) => p.id === it.productId);
          if (product && product.stock !== null && product.stock !== undefined) {
            product.stock = Math.max(0, product.stock + delta * it.qty);
          }
        }
      }
      if (next === 'selesai' && prev !== 'selesai') {
        for (const it of order.items) {
          const product = toko.products.find((p) => p.id === it.productId);
          if (product) product.sold = (product.sold || 0) + it.qty;
        }
      }
      order.status = next;
      if (['dibayar', 'diproses', 'selesai'].includes(next)) {
        order.payment.status = 'terkonfirmasi';
        if (!order.payment.confirmedAt) order.payment.confirmedAt = new Date().toISOString();
      }
      if (next === 'menunggu_pembayaran') order.payment.status = 'menunggu_verifikasi';
    }
  }
  order.updatedAt = new Date().toISOString();
  saveDb();
  sendJson(res, 200, { ok: true, order: publicOrder(order), stats: tokoStats(toko) });
}


/* ---------------- Server ---------------- */
const PANEL_FILE = path.join(__dirname, 'public', 'index.html');

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Access-Control-Allow-Origin', CORS_ORIGIN);
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-HTTP-Method-Override');
  res.setHeader('Access-Control-Max-Age', '86400');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  // APK Android mengirim PATCH/DELETE sebagai POST + header override
  // karena HttpURLConnection lama tidak mendukung PATCH.
  const override = String(req.headers['x-http-method-override'] || '').toUpperCase();
  if (req.method === 'POST' && (override === 'PATCH' || override === 'DELETE')) {
    req.method = override;
  }

  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return sendError(res, 400, 'URL tidak valid.');
  }
  const pathname = url.pathname.replace(/\/+$/, '') || '/';

  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const html = fs.readFileSync(PANEL_FILE);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': html.length,
        'Cache-Control': 'no-store',
        'Content-Security-Policy':
          "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
          "img-src 'self' data:; connect-src 'self' http: https:; base-uri 'none'; form-action 'none'",
      });
      return res.end(html);
    }
    if (req.method === 'GET' && pathname === '/favicon.ico') {
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'pun-cloud',
        time: new Date().toISOString(),
        dateJakarta: jakartaToday(),
        adminConfigured: !!adminCredential,
        aiConfigured: !!RANGGACODE_API_KEY,
        toko: true,
      });
    }
    if (req.method === 'POST' && pathname === '/api/auth/register') return await handleRegister(req, res);
    if (req.method === 'POST' && pathname === '/api/auth/login') return await handleUserLogin(req, res);
    if (req.method === 'GET' && pathname === '/api/me') {
      const user = requireUser(req, res);
      if (!user) return;
      if (user.banned) return sendError(res, 403, 'Akun kamu diblokir oleh admin.');
      return sendJson(res, 200, { ok: true, user: publicUser(user) });
    }
    if (req.method === 'POST' && pathname === '/api/ai') return await handleAi(req, res);
    if (req.method === 'POST' && pathname === '/api/admin/login') return await handleAdminLogin(req, res);
    if (req.method === 'GET' && pathname === '/api/admin/stats') return handleAdminStats(req, res);
    if (req.method === 'GET' && pathname === '/api/admin/users') return handleAdminUsers(req, res, url);
    if (req.method === 'PATCH' && pathname === '/api/admin/settings/free-limit') {
      return await handleAdminFreeLimit(req, res);
    }
    const userMatch = /^\/api\/admin\/users\/([^/]+)$/.exec(pathname);
    if (req.method === 'PATCH' && userMatch) {
      return await handleAdminPatchUser(req, res, decodeURIComponent(userMatch[1]));
    }
    const resetMatch = /^\/api\/admin\/users\/([^/]+)\/reset-usage$/.exec(pathname);
    if (req.method === 'POST' && resetMatch) {
      // Body boleh kosong; abaikan isinya.
      req.resume();
      return handleAdminResetUsage(req, res, decodeURIComponent(resetMatch[1]));
    }
    if (req.method === 'GET' && pathname === '/api/toko/store') return handleTokoStore(req, res);
    if (req.method === 'POST' && pathname === '/api/toko/orders') return await handleTokoCreateOrder(req, res);
    if (req.method === 'GET' && pathname === '/api/toko/orders/lookup') return handleTokoLookupOrder(req, res, url);
    const confirmMatch = /^\/api\/toko\/orders\/([^/]+)\/confirm-payment$/.exec(pathname);
    if (req.method === 'POST' && confirmMatch) {
      return await handleTokoConfirmPayment(req, res, decodeURIComponent(confirmMatch[1]));
    }
    if (req.method === 'GET' && pathname === '/api/toko/admin/overview') return handleTokoAdminOverview(req, res);
    if (req.method === 'POST' && pathname === '/api/toko/admin/products') return await handleTokoAdminCreateProduct(req, res);
    const tokoProductMatch = /^\/api\/toko\/admin\/products\/([^/]+)$/.exec(pathname);
    if (req.method === 'PATCH' && tokoProductMatch) {
      return await handleTokoAdminPatchProduct(req, res, decodeURIComponent(tokoProductMatch[1]));
    }
    if (req.method === 'DELETE' && tokoProductMatch) {
      req.resume();
      return handleTokoAdminDeleteProduct(req, res, decodeURIComponent(tokoProductMatch[1]));
    }
    if (req.method === 'PATCH' && pathname === '/api/toko/admin/settings') return await handleTokoAdminSettings(req, res);
    const tokoOrderMatch = /^\/api\/toko\/admin\/orders\/([^/]+)$/.exec(pathname);
    if (req.method === 'PATCH' && tokoOrderMatch) {
      return await handleTokoAdminPatchOrder(req, res, decodeURIComponent(tokoOrderMatch[1]));
    }
    return sendError(res, 404, 'Endpoint tidak ditemukan: ' + req.method + ' ' + pathname);
  } catch (e) {
    const status = e && e.status ? e.status : 500;
    if (status >= 500) console.error('[error]', e && e.message);
    if (!res.headersSent) {
      return sendError(res, status, status >= 500
        ? 'Terjadi kesalahan di server. Coba lagi sebentar lagi.'
        : e.message);
    }
    res.end();
  }
});

server.listen(PORT, HOST, () => {
  console.log('PUN Cloud Server jalan di http://' + HOST + ':' + PORT);
  console.log('Panel admin: buka URL server di browser, atau isi URL ini di APK PUN Cloud Admin.');
  console.log('Data dir: ' + DATA_DIR);
});
