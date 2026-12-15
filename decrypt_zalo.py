#!/usr/bin/env python3
"""Decrypt Zalo PC backup (.zl.zip) into a standard .tar archive."""

import argparse
import getpass
import hashlib
import os
import sys
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def derive_key_iv(password: str) -> tuple[bytes, bytes]:
    if len(password) < 13:
        raise ValueError("Password (dkey/UIN) must be at least 13 characters.")
    key = hashlib.sha256(password.encode("utf-8")).digest()
    iv = ("zie" + password[:13]).encode("utf-8")
    if len(iv) != 16:
        raise ValueError(f"IV must be 16 bytes, got {len(iv)} bytes.")
    return key, iv


def verify_tar_header(input_path: str, password: str) -> bool:
    key, iv = derive_key_iv(password)
    with open(input_path, "rb") as fin:
        first_block = fin.read(512)
    if len(first_block) < 512:
        raise ValueError("Input file is smaller than 512 bytes.")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    header = decryptor.update(first_block)
    # POSIX / GNU tar magic at offset 257: b"ustar\x00" or b"ustar "
    if header[257:263].startswith(b"ustar"):
        return True
    # Also check V1 key derivation (EVP_BytesToKey MD5 over sha256(password))
    d = b""
    prev = b""
    while len(d) < 48:
        prev = hashlib.md5(prev + key).digest()
        d += prev
    v1_dec = Cipher(algorithms.AES(d[:32]), modes.CBC(d[32:48])).decryptor().update(first_block)
    if v1_dec[257:263].startswith(b"ustar"):
        print("Detected V1 backup cipher!")
        return True
    return False


def decrypt_backup(input_path: str, output_tar: str, password: str, chunk_size: int = 4 * 1024 * 1024) -> None:
    key, iv = derive_key_iv(password)
    total_size = os.path.getsize(input_path)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(128).unpadder()

    processed = 0
    last_pct = -1

    with open(input_path, "rb") as fin, open(output_tar, "wb") as fout:
        first = True
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            dec = decryptor.update(chunk)
            if first and len(dec) >= 263:
                first = False
                if not dec[257:263].startswith(b"ustar"):
                    raise ValueError("Decrypted header is not a valid tar archive (wrong dkey/UIN or V1 format).")
            if dec:
                fout.write(unpadder.update(dec))
            processed += len(chunk)
            pct = int(processed * 100 / total_size) if total_size else 100
            if pct >= last_pct + 5 or processed == total_size:
                last_pct = pct
                print(f"\rDecrypting: {pct}% ({processed / (1024**3):.2f} / {total_size / (1024**3):.2f} GiB)", end="", flush=True)

        final_dec = decryptor.finalize()
        fout.write(unpadder.update(final_dec) + unpadder.finalize())
    print("\nDone:", output_tar)


def main() -> int:
    parser = argparse.ArgumentParser(description="Decrypt Zalo .zl.zip backup to .tar")
    parser.add_argument("input", help="Path to backup_zalo_*.zl.zip")
    parser.add_argument("output", nargs="?", help="Output .tar path")
    parser.add_argument("--key", help="dkey / UIN string (if omitted, prompts securely)")
    parser.add_argument("--verify-only", action="store_true", help="Only verify the first 512-byte tar header")
    args = parser.parse_args()

    raw_password = args.key if args.key is not None else getpass.getpass("Enter dkey (UIN): ")
    password = raw_password.strip().strip('"').strip("'")
    print(f"Key length: {len(password)} chars")
    if args.verify_only:
        ok = verify_tar_header(args.input, password)
        print("Tar header valid:" if ok else "Tar header INVALID (wrong key or different format):", ok)
        return 0 if ok else 2

    output = args.output or (os.path.splitext(os.path.splitext(args.input)[0])[0] + ".tar")
    decrypt_backup(args.input, output, password)
    return 0


if __name__ == "__main__":
    sys.exit(main())
