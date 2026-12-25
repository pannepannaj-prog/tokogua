'use strict';
/*
 * PUN Toko Server — backend khusus aplikasi toko (APK Admin + APK Pembeli).
 * Node.js zero-dependency: cukup `node server.js`.
 *
 * Server ini FOKUS TOKO SAJA. Fitur AI Agent lama (akun user, limit
 * free/premium, proxy AI) sudah dihapus: endpoint /api/ai, /api/auth/*,
 * /api/me, dan /api/admin/users|stats tidak ada lagi. Data lama
 * (users/settings limit) di db.json dibuang saat server versi ini
 * pertama jalan; data toko dipertahankan.
 *
 * Konfigurasi lewat environment variable:
 *   PORT, HOST, ADMIN_USERNAME, ADMIN_PASSWORD, TOKEN_SECRET,
 *   DATA_DIR, CORS_ORIGIN
 * Password admin TIDAK ada di kode: hanya dari ADMIN_PASSWORD saat
 * deploy, di-hash dengan scrypt di memori saat server berjalan.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'punnkocak').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const TOKEN_TTL_SECONDS = parseInt(process.env.TOKEN_TTL_SECONDS || String(7 * 24 * 3600), 10);
const MAX_BODY_BYTES = 128 * 1024;

let TOKEN_SECRET = process.env.TOKEN_SECRET || '';
if (!TOKEN_SECRET) {
  TOKEN_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('[peringatan] TOKEN_SECRET kosong: memakai secret acak per proses. ' +
    'Token login admin akan hangus setiap server restart. Isi TOKEN_SECRET di environment untuk produksi.');
}
if (!ADMIN_PASSWORD) {
  console.warn('[peringatan] ADMIN_PASSWORD kosong: login admin DINONAKTIFKAN. ' +
    'Isi ADMIN_PASSWORD di environment server untuk mengaktifkan APK Admin.');
}

/* ---------------- Database file JSON (penulisan atomik) ----------------
 * Isi db.json hanya { toko: {...} }. Bila file lama masih memuat data
 * AI Agent (users/settings), data itu dibuang (hadLegacyData) dan file
 * ditulis ulang bersih saat startup. */
const DB_FILE = path.join(DATA_DIR, 'db.json');
let hadLegacyData = false;

function loadDb() {
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object') {
      if (parsed.users !== undefined || parsed.settings !== undefined) {
        hadLegacyData = true;
      }
      return { toko: parsed.toko && typeof parsed.toko === 'object' ? parsed.toko : undefined };
    }
  } catch (e) { /* file belum ada / rusak: mulai dari toko kosong */ }
  return {};
}

const db = loadDb();

function saveDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

/* ---------------- Util ---------------- */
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
const ROOT_PAGE = '<!doctype html><html lang="id"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width, initial-scale=1">' +
  '<title>PUN Toko Server</title></head>' +
  '<body style="font-family:system-ui;background:#070b16;color:#eef3ff;' +
  'display:grid;place-items:center;min-height:100vh;margin:0;text-align:center">' +
  '<div><div style="font-size:64px">\u{1F6CD}\uFE0F</div>' +
  '<h1>PUN Toko Server</h1><p>Server toko berjalan. Kelola toko dari APK PUN Toko Admin,' +
  '<br>belanja dari APK PUN Toko (Pembeli).</p></div></body></html>';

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
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(ROOT_PAGE),
        'Cache-Control': 'no-store',
        'Content-Security-Policy':
          "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
      });
      return res.end(ROOT_PAGE);
    }
    if (req.method === 'GET' && pathname === '/favicon.ico') {
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && pathname === '/health') {
      const toko = ensureToko();
      return sendJson(res, 200, {
        ok: true,
        service: 'pun-toko',
        toko: true,
        maintenance: !!toko.settings.maintenance,
        time: new Date().toISOString(),
        adminConfigured: !!adminCredential,
      });
    }
    if (req.method === 'POST' && pathname === '/api/admin/login') return await handleAdminLogin(req, res);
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

// Buang data AI Agent lama dari db.json (sekali, saat versi ini jalan).
if (hadLegacyData) {
  ensureToko();
  saveDb();
  console.log('[migrasi] Data AI Agent lama (users/settings) dihapus dari db.json; data toko dipertahankan.');
}

server.listen(PORT, HOST, () => {
  console.log('PUN Toko Server jalan di http://' + HOST + ':' + PORT);
  console.log('Kelola toko dari APK PUN Toko Admin; pembeli memakai APK PUN Toko.');
  console.log('Data dir: ' + DATA_DIR);
});
