# CryptoVault — Password Vault Berarsitektur Zero-Knowledge

**Password Vault: Pengelola Kredensial Pribadi Berarsitektur Zero-Knowledge dengan Derivasi Kunci PBKDF2-HMAC-SHA256 dan Enkripsi Terautentikasi AES-256-GCM**

Proyek Akhir Semester Mata Kuliah **Kriptografi** — Program Studi Teknik Komputer (Kelas JDF A), Jurusan Teknik Informatika dan Komputer, Fakultas Teknik, Universitas Negeri Makassar (2026).

---

## Deskripsi Proyek

**CryptoVault** adalah aplikasi web lokal pengelola kredensial pribadi berbasis Python (`Flask`), `SQLite`, dan `PyCryptodome` yang menerapkan prinsip arsitektural **zero-knowledge**. *Master password* pengguna tidak pernah disimpan ke penyimpanan persisten (bahkan dalam bentuk *hash*). Kunci enkripsi 256-bit diturunkan secara dinamis di memori volatil (RAM) menggunakan **PBKDF2-HMAC-SHA256**, sementara setiap kata sandi kredensial diamankan menggunakan enkripsi terautentikasi **AES-256-GCM** untuk menjamin kerahasiaan sekaligus mendeteksi manipulasi data.

> **Catatan Keamanan (Trade-off Zero-Knowledge):** Karena tidak ada penyimpanan *master password* maupun kunci cadangan, kehilangan *master password* berarti seluruh data di dalam *vault* tidak dapat dipulihkan. Aplikasi ini merupakan prototipe edukatif yang dijalankan secara lokal (`localhost`).

---

## Spesifikasi & Arsitektur Kriptografi

* **Derivasi Kunci (KDF):** `PBKDF2-HMAC-SHA256` dengan *salt* acak 16-byte (128-bit) dari CSPRNG, **600.000 iterasi**, dan keluaran kunci `dkLen = 32 byte` (256-bit).
* **Autentikasi Pemilik (Metode Canary):** Verifikasi *master password* dilakukan dengan mendekripsi rekaman uji (*canary*) menggunakan AES-256-GCM tanpa menyimpan *verifier* kata sandi.
* **Enkripsi Terautentikasi (AEAD):** `AES-256-GCM` dengan *nonce* acak unik pada setiap operasi enkripsi/pembaruan entri serta *authentication tag* 128-bit (16-byte) untuk integritas data (`IND-CPA` & `INT-CTXT`).
* **Manajemen Siklus Hidup Kunci:** Kunci turunan hanya berada di RAM selama sesi *vault* terbuka dan langsung dihapus saat fitur **Lock** manual ditekan atau ketika batas waktu tidak aktif (**Auto-lock**) tercapai.
* **Penyimpanan Lokal (SQLite):**
  * Tabel `vault_config`: menyimpan `salt`, `iterations`, `canary_ct`, `canary_nonce`, dan `canary_tag`.
  * Tabel `credentials`: menyimpan `site`, `username`, `ciphertext`, `nonce`, dan `tag`.

---

## Fitur Utama (MVP)

1. **Pembuatan Vault (`/setup`):** Inisialisasi *vault* baru dengan *master password* dan pembangkitan *salt* serta rekaman *canary* acak.
2. **Pembukaan Vault (`/login`):** Derivasi kunci dari *master password* dan validasi *tag* GCM *canary* (menolak akses secara generik jika salah).
3. **Manajemen Kredensial CRUD (`/dashboard`, `/edit`):** Tambah, lihat, ubah (dengan pembangkitan *nonce* baru), dan hapus entri akun.
4. **Indikator Kesehatan Password:** Pemantauan jumlah kredensial tersimpan, kata sandi lemah, dan kata sandi duplikat, dilengkapi generator kata sandi acak.
5. **Lock & Auto-lock:** Penguncian manual dan otomatis berdasarkan *idle timeout* untuk menghapus kunci dari memori.

---

## Struktur Proyek

```text
password-vault-kripto/
├── templates/
│   ├── setup.html          # Halaman pembuatan vault baru
│   ├── login.html          # Halaman pembukaan vault (unlock)
│   ├── dashboard.html      # Halaman utama daftar kredensial & indikator
│   └── edit.html           # Halaman ubah entri kredensial
├── app.py                  # Aplikasi utama Flask, routing, dan manajemen sesi/auto-lock
├── crypto_utils.py         # Modul kriptografi (PBKDF2-HMAC-SHA256, AES-256-GCM, Canary)
├── database.py             # Inisialisasi dan operasi kueri basis data SQLite
├── requirements.txt        # Daftar dependensi pustaka Python
├── .gitignore              # Aturan pengecualian file sensitif/lokal (*.db, venv/, dll.)
└── README.md               # Dokumentasi proyek

Cara Instalasi & Menjalankan Aplikasi
1. Prasyarat
- Python 3.11 atau versi lebih baru
- pip (Python package manager)

2. Langkah Instalasi
Clone repositori ini
git clone [https://github.com/USERNAME_KAMU/NAMA_REPO.git](https://github.com/USERNAME_KAMU/NAMA_REPO.git)
cd password-vault-kripto

3. Buat dan aktifkan Virtual Environment (venv)

- Windows:
python -m venv venv
venv\Scripts\activate

- Linux / macOS:
python3 -m venv venv
source venv/bin/activate

3. Instal dependensi
pip install -r requirements.txt

4. Jalankan server lokal
python app.py

5. Akses aplikasi
Buka peramban (browser) dan kunjungi alamat http://127.0.0.1:5000.

Skenario Pengujian Keamanan
Aplikasi ini diuji mencakup fungsionalitas normal maupun uji ketahanan keamanan:

- Autentikasi: Pembukaan vault dengan master password benar vs. penolakan pada kata sandi salah.

- Deteksi Manipulasi Integritas: Pengubahan byte secara langsung pada ciphertext, nonce, tag, maupun rekaman canary di berkas SQLite menghasilkan kegagalan verifikasi tag dan penolakan dekripsi.

- Keunikan Kriptografis: Pengujian keunikan salt antar-vault serta keunikan nonce pada setiap enkripsi/pembaruan entri.

- Inspeksi Penyimpanan: Pemeriksaan berkas .db memastikan tidak ada master password, hash, kunci enkripsi, maupun kata sandi plaintext yang tersimpan.

## Tim Penyusun — Kelompok 6

| No. | Nama Lengkap | NIM | Peran dalam Proyek |
| :-: | :--- | :--- | :--- |
| 1 | **Muhammad Luthfi Sam** | 240210500025 | Pengembang (*Core Crypto, Backend, Database, UI*) |
| 2 | **Khusnul Khatimah** | 240210502051 | Pencatatan, Dokumentasi, dan Laporan |
| 3 | **Reva Febrianti** | 240210500044 | Analisis Data, Desain Alur & Skema Basis Data |
| 4 | **Muh Fadel** | 240210502068 | Penguji Sistem & Validasi Keamanan |