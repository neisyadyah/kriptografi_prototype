# T-SecureDoc (Implementasi Awal - Tugas 5)

Aplikasi web enkripsi & dekripsi dokumen multi-user menggunakan **AES-256-GCM** dan **PBKDF2-HMAC-SHA256**.

## Kebutuhan & Dependensi
- Python 3.10+
- `pip install -r requirements.txt`

## Cara Menjalankan
1. `python -m venv .venv` lalu aktifkan.
2. `pip install -r requirements.txt`
3. `python app.py` -> buka `http://127.0.0.1:5000`
4. Evaluasi CLI: `python evaluate_crypto.py`

## Catatan Keamanan
- File terenkripsi disimpan di `storage/` (di luar folder publik).
- Password akun di-hash; password enkripsi file tidak disimpan ke database/log.