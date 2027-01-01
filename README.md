# T-SecureDoc (Revisi & Evaluasi - Tugas 6)

Aplikasi web enkripsi & dekripsi dokumen multi-user berbasis Flask dan SQLite menggunakan **AES-256-GCM** dan **PBKDF2-HMAC-SHA256**, dilengkapi kontrol akses berbasis peran (`user`/`admin`), pencatatan `activity_logs`, dan pengikatan `download_tokens` per pengguna.

## Kebutuhan & Dependensi
- Python 3.10+ (teruji pada Python 3.13 di Windows)
- `pip install -r requirements.txt`

## Cara Menjalankan (Windows / PowerShell)
1. Buat dan aktifkan *virtual environment* (opsional):
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1