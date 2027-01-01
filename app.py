import hashlib
import os
import sqlite3
import uuid
from functools import wraps
from pathlib import Path
from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_file,
    session,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from crypto_service import decrypt_bytes, encrypt_bytes

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
STORAGE_DIR = BASE_DIR / "storage"
DB_PATH = DATA_DIR / "tsecuredoc.db"

DATA_DIR.mkdir(parents=True, exist_ok=True)
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {".txt", ".pdf", ".jpg", ".jpeg", ".png", ".mp3", ".wav"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("TSD_SECRET_KEY", "dev-local-secret-change-me")
app.config["MAX_CONTENT_LENGTH"] = 60 * 1024 * 1024  # batas uji hingga ~50MB+


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def log_activity(user_id, username, role, action, target_file, status, detail=""):
    conn = get_db()
    conn.execute(
        """
        INSERT INTO activity_logs (user_id, username, role, action, target_file, status, detail)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, username, role, action, target_file, status, detail),
    )
    conn.commit()
    conn.close()


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'admin')),
            status TEXT NOT NULL DEFAULT 'Aktif',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT UNIQUE NOT NULL,
            file_ext TEXT NOT NULL,
            original_size INTEGER NOT NULL,
            encrypted_size INTEGER NOT NULL,
            sha256_original TEXT NOT NULL,
            encrypt_ms REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'Terenkripsi',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS download_tokens (
            token_name TEXT PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            target_file TEXT,
            status TEXT NOT NULL,
            detail TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        """
    )

    seed_users = [
        ("Neisya Dyah", "neisya", "DemoUser!2026", "user"),
        ("Maraleta Naila", "maraleta", "DemoUser!2026", "user"),
        ("Admin T-SecureDoc", "admin", "DemoAdmin!2026", "admin"),
    ]
    for full_name, username, raw_pw, role in seed_users:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if not exists:
            conn.execute(
                "INSERT INTO users (full_name, username, password_hash, role) VALUES (?, ?, ?, ?)",
                (full_name, username, generate_password_hash(raw_pw), role),
            )
    conn.commit()
    conn.close()


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = session.get("user")
            if not user:
                log_activity(
                    None,
                    "anonymous",
                    "-",
                    request.endpoint or "AUTH",
                    "-",
                    "Ditolak",
                    "Belum login",
                )
                return jsonify({"error": "Silakan login terlebih dahulu."}), 401
            if role and user.get("role") != role:
                log_activity(
                    user["id"],
                    user["username"],
                    user["role"],
                    request.endpoint or "AUTH",
                    "-",
                    "Ditolak",
                    f"Butuh role {role}",
                )
                return jsonify({"error": "Akses ditolak untuk peran Anda."}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(_e):
    return jsonify({"error": "Ukuran file melebihi batas maksimum (60 MB)."}), 413


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    requested_role = (data.get("role") or "").strip().lower()

    if not requested_role:
        return jsonify({"error": "Pilih peran login terlebih dahulu."}), 400

    conn = get_db()
    user = conn.execute(
        "SELECT id, full_name, username, password_hash, role, status FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        log_activity(None, username or "unknown", requested_role, "LOGIN", "-", "Gagal", "Kredensial salah")
        return jsonify({"error": "Username atau password salah."}), 401

    if user["role"] != requested_role:
        log_activity(user["id"], user["username"], user["role"], "LOGIN", "-", "Ditolak", "Role tidak sesuai")
        return jsonify({"error": "Role yang dipilih tidak sesuai dengan akun."}), 403

    session["user"] = {
        "id": user["id"],
        "full_name": user["full_name"],
        "username": user["username"],
        "role": user["role"],
    }
    log_activity(user["id"], user["username"], user["role"], "LOGIN", "-", "Berhasil")
    return jsonify({"user": session["user"]})


@app.post("/api/logout")
def api_logout():
    user = session.pop("user", None)
    if user:
        log_activity(user["id"], user["username"], user["role"], "LOGOUT", "-", "Berhasil")
    return jsonify({"message": "Logout berhasil."})


@app.get("/api/me")
def api_me():
    return jsonify({"user": session.get("user")})


@app.post("/api/encrypt")
@login_required(role="user")
def api_encrypt():
    user = session["user"]
    uploaded = request.files.get("file")
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Pilih dokumen terlebih dahulu."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password enkripsi minimal 6 karakter."}), 400
    if password != confirm:
        return jsonify({"error": "Konfirmasi password tidak cocok."}), 400

    original_name = Path(uploaded.filename).name
    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify({"error": f"Tipe file {ext} belum didukung."}), 400

    plaintext = uploaded.read()
    sha256_orig = hashlib.sha256(plaintext).hexdigest()

    try:
        packet, meta = encrypt_bytes(plaintext, password)
    except Exception as exc:
        log_activity(user["id"], user["username"], user["role"], "ENCRYPT", original_name, "Gagal", str(exc))
        return jsonify({"error": f"Gagal mengenkripsi: {exc}"}), 400

    stored_name = f"{uuid.uuid4().hex}.tsdenc"
    out_path = STORAGE_DIR / stored_name
    out_path.write_bytes(packet)

    conn = get_db()
    cur = conn.execute(
        """
        INSERT INTO files (
            owner_id, original_name, stored_name, file_ext,
            original_size, encrypted_size, sha256_original, encrypt_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            original_name,
            stored_name,
            ext,
            len(plaintext),
            len(packet),
            sha256_orig,
            meta["elapsed_ms"],
        ),
    )
    file_id = cur.lastrowid
    conn.commit()
    conn.close()

    log_activity(
        user["id"],
        user["username"],
        user["role"],
        "ENCRYPT",
        original_name,
        "Berhasil",
        f"id={file_id}, {meta['elapsed_ms']} ms",
    )

    return jsonify(
        {
            "file_id": file_id,
            "original_name": original_name,
            "stored_name": stored_name,
            "sha256_original": sha256_orig,
            "meta": meta,
        }
    )


@app.get("/api/files")
@login_required(role="user")
def api_files():
    user = session["user"]
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, original_name, stored_name, file_ext, original_size,
               encrypted_size, sha256_original, encrypt_ms, status, created_at
        FROM files
        WHERE owner_id = ?
        ORDER BY id DESC
        """,
        (user["id"],),
    ).fetchall()
    conn.close()
    return jsonify({"files": [dict(r) for r in rows]})


@app.post("/api/decrypt/<int:file_id>")
@login_required(role="user")
def api_decrypt(file_id):
    user = session["user"]
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""

    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "File tidak ditemukan."}), 404
    if row["owner_id"] != user["id"]:
        log_activity(
            user["id"],
            user["username"],
            user["role"],
            "DECRYPT",
            row["original_name"],
            "Ditolak",
            "Bukan pemilik file",
        )
        return jsonify({"error": "Anda tidak berhak mendekripsi file milik pengguna lain."}), 403

    enc_path = STORAGE_DIR / row["stored_name"]
    if not enc_path.exists():
        return jsonify({"error": "File terenkripsi tidak ditemukan di storage."}), 404

    try:
        plaintext, elapsed_ms = decrypt_bytes(enc_path.read_bytes(), password)
    except Exception:
        log_activity(
            user["id"],
            user["username"],
            user["role"],
            "DECRYPT",
            row["original_name"],
            "Gagal",
            "Password salah atau integritas GCM gagal",
        )
        return jsonify({"error": "Dekripsi gagal: password salah atau ciphertext telah dimodifikasi."}), 400

    sha256_dec = hashlib.sha256(plaintext).hexdigest()
    match = sha256_dec == row["sha256_original"]

    dec_dir = DATA_DIR / "decrypted_tmp"
    dec_dir.mkdir(parents=True, exist_ok=True)
    safe_original_name = Path(row["original_name"]).name
    token_name = f"{uuid.uuid4().hex}_{safe_original_name}"
    dec_path = dec_dir / token_name
    dec_path.write_bytes(plaintext)

    conn = get_db()
    conn.execute(
        """
        INSERT INTO download_tokens (token_name, owner_id, original_name)
        VALUES (?, ?, ?)
        """,
        (token_name, user["id"], safe_original_name),
    )
    conn.commit()
    conn.close()

    log_activity(
        user["id"],
        user["username"],
        user["role"],
        "DECRYPT",
        safe_original_name,
        "Berhasil",
        f"match={match}, {elapsed_ms} ms",
    )

    return jsonify(
        {
            "download_token": token_name,
            "original_name": safe_original_name,
            "sha256_original": row["sha256_original"],
            "sha256_decrypted": sha256_dec,
            "hash_match": match,
            "decrypt_ms": elapsed_ms,
        }
    )


@app.get("/api/download-decrypted/<token_name>")
@login_required(role="user")
def api_download_decrypted(token_name):
    user = session["user"]
    safe_name = Path(token_name).name

    conn = get_db()
    token_row = conn.execute(
        "SELECT token_name, owner_id, original_name FROM download_tokens WHERE token_name = ?",
        (safe_name,),
    ).fetchone()
    conn.close()

    if not token_row:
        return jsonify({"error": "File hasil dekripsi tidak tersedia."}), 404

    if token_row["owner_id"] != user["id"]:
        log_activity(
            user["id"],
            user["username"],
            user["role"],
            "DOWNLOAD_DECRYPTED",
            token_row["original_name"],
            "Ditolak",
            "Bukan pemilik token unduhan",
        )
        return jsonify({"error": "Anda tidak berhak mengunduh file milik pengguna lain."}), 403

    dec_dir = (DATA_DIR / "decrypted_tmp").resolve()
    dec_path = (dec_dir / safe_name).resolve()
    if dec_dir not in dec_path.parents or not dec_path.exists():
        return jsonify({"error": "File hasil dekripsi tidak tersedia."}), 404

    response = send_file(dec_path, as_attachment=True, download_name=token_row["original_name"])

    conn = get_db()
    conn.execute("DELETE FROM download_tokens WHERE token_name = ?", (safe_name,))
    conn.commit()
    conn.close()
    try:
        dec_path.unlink(missing_ok=True)
    except OSError:
        pass

    return response


@app.get("/api/admin/overview")
@login_required(role="admin")
def api_admin_overview():
    conn = get_db()
    users = conn.execute(
        "SELECT id, full_name, username, role, status, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    logs = conn.execute(
        """
        SELECT id, username, role, action, target_file, status, detail, created_at
        FROM activity_logs
        ORDER BY id DESC
        LIMIT 50
        """
    ).fetchall()
    total_encrypt = conn.execute(
        "SELECT COUNT(*) AS c FROM activity_logs WHERE action='ENCRYPT' AND status='Berhasil'"
    ).fetchone()["c"]
    total_decrypt = conn.execute(
        "SELECT COUNT(*) AS c FROM activity_logs WHERE action='DECRYPT' AND status='Berhasil'"
    ).fetchone()["c"]
    conn.close()

    return jsonify(
        {
            "stats": {
                "total_users": len(users),
                "encrypt_count": total_encrypt,
                "decrypt_count": total_decrypt,
            },
            "users": [dict(u) for u in users],
            "logs": [dict(l) for l in logs],
        }
    )


if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)