#!/usr/bin/env python3
"""Decrypt Zalo /api/login/getLoginInfo response captured via HTTP Toolkit and extract dkey (UIN)."""

import argparse
import base64
import hashlib
import json
import sys
import urllib.parse
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def derive_enk(zcid: str, zcid_ext: str) -> bytes:
    md5_upper = hashlib.md5(zcid_ext.encode("utf-8")).hexdigest().upper()
    even_md5 = md5_upper[0::2]
    even_zcid = zcid[0::2]
    odd_zcid_rev = zcid[1::2][::-1]
    key_str = even_md5[:8] + even_zcid[:12] + odd_zcid_rev[:12]
    key_bytes = key_str.encode("utf-8")
    if len(key_bytes) != 32:
        raise ValueError(f"Expected 32-byte AES key, got {len(key_bytes)} bytes (check zcid/zcid_ext).")
    return key_bytes


def decrypt_login_data(zcid: str, zcid_ext: str, encrypted_b64: str) -> dict:
    key = derive_enk(zcid, zcid_ext)
    iv = b"\x00" * 16
    raw = base64.b64decode(urllib.parse.unquote(encrypted_b64.strip()))
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(raw) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
    return json.loads(plaintext)


def main() -> int:
    parser = argparse.ArgumentParser(description="Decrypt Zalo getLoginInfo response from HTTP Toolkit")
    parser.add_argument("--url", help="Full request URL containing zcid and zcid_ext")
    parser.add_argument("--zcid", help="zcid query param (if --url is omitted)")
    parser.add_argument("--zcid-ext", help="zcid_ext query param (if --url is omitted)")
    parser.add_argument("--data", help="Base64 response data string (or full JSON response)")
    parser.add_argument("--verify-backup", help="Optional path to .zl.zip to verify tar header using extracted dkey")
    args = parser.parse_args()

    zcid = args.zcid
    zcid_ext = args.zcid_ext
    if args.url:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(args.url).query)
        zcid = zcid or qs.get("zcid", [None])[0]
        zcid_ext = zcid_ext or qs.get("zcid_ext", [None])[0]

    if not zcid:
        zcid = input("Paste zcid: ").strip()
    if not zcid_ext:
        zcid_ext = input("Paste zcid_ext: ").strip()

    raw_data = args.data or input("Paste response JSON or data string: ").strip()
    if raw_data.startswith("{"):
        obj = json.loads(raw_data)
        raw_data = obj.get("data", "")

    info = decrypt_login_data(zcid, zcid_ext, raw_data)
    payload = info.get("data") if isinstance(info.get("data"), dict) else info
    dkey = payload.get("dkey")
    uid = payload.get("uid")
    print(f"uid: {uid}")
    print(f"dkey found: {bool(dkey)} (length: {len(dkey) if dkey else 0})")
    if dkey and not args.verify_backup:
        print(f"dkey: {dkey}")

    if dkey and args.verify_backup:
        from decrypt_zalo import verify_tar_header
        ok = verify_tar_header(args.verify_backup, dkey)
        print("Tar header valid:" if ok else "Tar header INVALID:", ok)
        if ok:
            print("Run decrypt_zalo.py with this dkey:")
            print(f"dkey: {dkey}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
