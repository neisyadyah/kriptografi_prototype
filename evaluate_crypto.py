import csv
import hashlib
import os
import time
from pathlib import Path
from crypto_service import decrypt_bytes, encrypt_bytes


def bit_error_rate(a: bytes, b: bytes) -> float:
    if len(a) != len(b) or len(a) == 0:
        return 1.0
    diff_bits = sum((x ^ y).bit_count() for x, y in zip(a, b))
    return diff_bits / (len(a) * 8)


def run_eval(out_dir: str = "eval_results"):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    sizes_kb = [100, 1024, 5120]  # sesuaikan dengan kapasitas laptop
    repeats = 3
    pw = "UjiCoba!2026"

    # Warm-up singkat agar pengukuran tidak bias
    warm = os.urandom(16 * 1024)
    pkt_w, _ = encrypt_bytes(warm, pw)
    decrypt_bytes(pkt_w, pw)

    rows = []
    print("Ukuran | Run | Enc(ms) | Dec(ms) | Plain(B) | EncSize(B) | SHA256_Match | BER")
    for kb in sizes_kb:
        data = os.urandom(kb * 1024)
        sha_orig = hashlib.sha256(data).hexdigest()

        for r in range(1, repeats + 1):
            t0 = time.perf_counter()
            packet, _ = encrypt_bytes(data, pw)
            enc_ms = (time.perf_counter() - t0) * 1000

            t0 = time.perf_counter()
            restored, _ = decrypt_bytes(packet, pw)
            dec_ms = (time.perf_counter() - t0) * 1000

            sha_dec = hashlib.sha256(restored).hexdigest()
            match = sha_orig == sha_dec
            ber = bit_error_rate(data, restored)

            print(
                f"{kb} KB | {r} | {enc_ms:.2f} | {dec_ms:.2f} | "
                f"{len(data)} | {len(packet)} | {match} | {ber:.6f}"
            )
            rows.append({
                "size_kb": kb,
                "run": r,
                "enc_ms": round(enc_ms, 2),
                "dec_ms": round(dec_ms, 2),
                "plain_bytes": len(data),
                "enc_bytes": len(packet),
                "sha256_match": match,
                "ber": f"{ber:.6f}",
            })

    csv_path = Path(out_dir) / "eval_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # Skenario gagal 1: password salah
    pkt, _ = encrypt_bytes(b"dokumen rahasia uji integritas", pw)
    try:
        decrypt_bytes(pkt, "PasswordSalah!")
        print("FAIL Skenario 1: password salah seharusnya gagal")
    except Exception as e:
        print(f"PASS Skenario 1 (password salah): {type(e).__name__}: {e}")

    # Skenario gagal 2: manipulasi byte terakhir (tag/ekor)
    tampered_tail = bytearray(pkt)
    tampered_tail[-1] ^= 0xFF
    try:
        decrypt_bytes(bytes(tampered_tail), pw)
        print("FAIL Skenario 2: tampering tail seharusnya gagal")
    except Exception as e:
        print(f"PASS Skenario 2 (tampering tail): {type(e).__name__}: {e}")

    # Skenario gagal 3: manipulasi byte tengah (payload/ciphertext)
    tampered_mid = bytearray(pkt)
    mid = len(tampered_mid) // 2
    tampered_mid[mid] ^= 0x01
    try:
        decrypt_bytes(bytes(tampered_mid), pw)
        print("FAIL Skenario 3: tampering mid seharusnya gagal")
    except Exception as e:
        print(f"PASS Skenario 3 (tampering mid): {type(e).__name__}: {e}")

    print(f"Saved metrics to: {csv_path}")


if __name__ == "__main__":
    run_eval()