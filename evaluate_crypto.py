import hashlib
import os
import time
from crypto_service import decrypt_bytes, encrypt_bytes


def bit_error_rate(a: bytes, b: bytes) -> float:
    if len(a) != len(b) or len(a) == 0:
        return 1.0
    diff_bits = sum((x ^ y).bit_count() for x, y in zip(a, b))
    return diff_bits / (len(a) * 8)


def run_eval():
    sizes_kb = [100, 1024]  # tambah 5120, 10240 jika laptop kuat
    pw = "UjiCoba!2026"

    print("Ukuran | Enc(ms) | Dec(ms) | EncSize(B) | SHA256_Match | BER")
    for kb in sizes_kb:
        data = os.urandom(kb * 1024)
        sha_orig = hashlib.sha256(data).hexdigest()

        t0 = time.perf_counter()
        packet, _ = encrypt_bytes(data, pw)
        enc_ms = (time.perf_counter() - t0) * 1000

        t0 = time.perf_counter()
        restored, _ = decrypt_bytes(packet, pw)
        dec_ms = (time.perf_counter() - t0) * 1000

        sha_dec = hashlib.sha256(restored).hexdigest()
        ber = bit_error_rate(data, restored)
        print(f"{kb} KB | {enc_ms:.2f} | {dec_ms:.2f} | {len(packet)} | {sha_orig == sha_dec} | {ber:.6f}")

    # Skenario gagal 2: password salah
    pkt, _ = encrypt_bytes(b"dokumen rahasia uji", pw)
    try:
        decrypt_bytes(pkt, "PasswordSalah!")
        print("FAIL: password salah seharusnya gagal")
    except Exception:
        print("PASS Skenario 2: password salah ditolak")

    # Skenario gagal 3: manipulasi ciphertext
    tampered = bytearray(pkt)
    tampered[-1] ^= 0xFF
    try:
        decrypt_bytes(bytes(tampered), pw)
        print("FAIL: tampering seharusnya gagal")
    except Exception:
        print("PASS Skenario 3: manipulasi ciphertext ditolak")


if __name__ == "__main__":
    run_eval()