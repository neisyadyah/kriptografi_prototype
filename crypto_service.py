import os
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"TSD1"
SALT_LEN = 16
NONCE_LEN = 12
PBKDF2_ITERATIONS = 200_000


def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password enkripsi/dekripsi tidak boleh kosong.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit untuk AES-256
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, password: str) -> tuple[bytes, dict]:
    start = time.perf_counter()
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data=MAGIC)
    packet = MAGIC + salt + nonce + ciphertext_with_tag

    elapsed_ms = (time.perf_counter() - start) * 1000
    meta = {
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "plaintext_size": len(plaintext),
        "encrypted_size": len(packet),
        "elapsed_ms": round(elapsed_ms, 2),
    }
    return packet, meta


def decrypt_bytes(packet: bytes, password: str) -> tuple[bytes, float]:
    start = time.perf_counter()
    min_len = len(MAGIC) + SALT_LEN + NONCE_LEN + 16
    if len(packet) < min_len or packet[: len(MAGIC)] != MAGIC:
        raise ValueError("Format file terenkripsi tidak valid atau rusak.")

    offset = len(MAGIC)
    salt = packet[offset : offset + SALT_LEN]
    offset += SALT_LEN
    nonce = packet[offset : offset + NONCE_LEN]
    offset += NONCE_LEN
    ciphertext_with_tag = packet[offset:]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data=MAGIC)

    elapsed_ms = (time.perf_counter() - start) * 1000
    return plaintext, round(elapsed_ms, 2)