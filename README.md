# PUN Toko Server

Backend khusus **PUN Toko** (APK Admin + APK Pembeli): barang/jasa,
promosi, maintenance, dashboard pembeli, dan pesanan pembayaran
e-wallet (DANA/OVO/GoPay/ShopeePay/LinkAja/QRIS, verifikasi manual
admin).

**Fokus toko saja.** Fitur AI Agent lama sudah dihapus dari server:
tidak ada lagi akun user, limit free/premium, proxy AI, maupun panel
admin web AI. Endpoint lama (`/api/ai`, `/api/auth/*`, `/api/me`,
`/api/admin/users`, `/api/admin/stats`) membalas 404. Saat server
versi ini pertama jalan, data lama (`users`/`settings`) di `db.json`
dibuang; data toko dipertahankan.

Node.js zero-dependency (tidak perlu `npm install`), database file
JSON dengan penulisan atomik di folder `DATA_DIR` (isi hanya `toko`).

## Endpoint

- `GET /health` — status server (`service: "pun-toko"`, `toko: true`,
  `maintenance`, `adminConfigured`).
- `POST /api/admin/login` — login admin toko (rate limit percobaan).
- `GET /api/toko/store` — katalog + pengaturan dashboard pembeli.
- `POST /api/toko/orders` — pembeli membuat pesanan (nominal =
  total + kode unik 3 digit).
- `GET /api/toko/orders/lookup?code=&phone=` — cek status pesanan.
- `POST /api/toko/orders/:code/confirm-payment` — pembeli konfirmasi
  sudah bayar.
- Admin (Bearer token login admin):
  `GET /api/toko/admin/overview`,
  `POST/PATCH/DELETE /api/toko/admin/products[/:id]`,
  `PATCH /api/toko/admin/settings` (dashboard pembeli, maintenance,
  nomor e-wallet), `PATCH /api/toko/admin/orders/:id`.

APK Android mengirim PATCH/DELETE sebagai POST +
`X-HTTP-Method-Override` (HttpURLConnection lama tidak mendukung
PATCH); server menghormati header itu.

## Environment variable

Lihat `.env.example`: `ADMIN_USERNAME`, `ADMIN_PASSWORD` (wajib),
`TOKEN_SECRET`, `DATA_DIR`, `PORT`, `CORS_ORIGIN`. Variable lama
`RANGGACODE_API_KEY` tidak dipakai lagi dan boleh dihapus di Railway.

## Update server yang sudah jalan di Railway

1. Ganti file di repo GitHub `pun-cloud-server` dengan isi paket
   server versi ini (file `public/` lama boleh dihapus), lalu commit.
2. Railway redeploy otomatis. Variables admin/token/data tidak perlu
   diubah; `RANGGACODE_API_KEY` boleh dihapus.
3. Buka `https://<domain>/health` — pastikan `"service":"pun-toko"`
   dan `"toko":true`.
4. Buka APK **PUN Toko Admin**, login, isi nomor e-wallet di menu
   **Toko**, tambah barang/jasa, lalu cek APK **PUN Toko** (pembeli).

## Jalan lokal

Butuh Node.js 18+.

```bash
ADMIN_PASSWORD=password-kamu TOKEN_SECRET=secret-acak node server.js
```
