#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import sqlite3
from ctypes import wintypes
from pathlib import Path

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def make_blob(data: bytes | None):
    if data is None:
        return None
    buf = ctypes.create_string_buffer(data)
    blob = DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob._buf = buf
    return blob


def crypt_unprotect(data: bytes, entropy: bytes | None = None):
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    in_blob = make_blob(data)
    ent_blob = make_blob(entropy) if entropy is not None else None
    out_blob = DataBlob()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob) if ent_blob else None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        return None, ctypes.get_last_error()

    try:
        plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return plain, 0
    finally:
        kernel32.LocalFree(out_blob.pbData)


def parse_key_info_rows(key_info_db: Path):
    conn = sqlite3.connect(f"file:{key_info_db}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT user_name_md5, key_md5, key_info_md5, key_info_data FROM LoginKeyInfoTable"
        ).fetchall()
    finally:
        conn.close()

    parsed = []
    for user_name_md5, key_md5, key_info_md5, blob in rows:
        payload_len = blob[1] if len(blob) > 2 else 0
        payload = blob[2 : 2 + payload_len] if payload_len else b""
        const32 = payload[33:65] if len(payload) >= 65 else b""
        item = {
            "user_name_md5": user_name_md5,
            "key_md5": key_md5,
            "key_info_md5": key_info_md5,
            "blob_len": len(blob),
            "blob_md5": hashlib.md5(blob).hexdigest(),
            "payload_len": len(payload),
            "payload_head_hex": payload[:24].hex(),
            "payload_tail_hex": payload[-24:].hex() if payload else "",
            "var14_hex": payload[15:29].hex() if len(payload) >= 29 else "",
            "const32_hex": const32.hex(),
        }
        parsed.append(item)
    return parsed


def payload_position_stats(rows):
    payloads = []
    for row in rows:
        if row["payload_len"] > 0:
            payloads.append(bytes.fromhex(row["payload_head_hex"] + row["payload_tail_hex"]))

    # Rebuild exact payloads from db again because head/tail is truncated in report rows.
    return {}


def read_key_payloads(key_info_db: Path):
    conn = sqlite3.connect(f"file:{key_info_db}?mode=ro", uri=True)
    try:
        blobs = [r[0] for r in conn.execute("SELECT key_info_data FROM LoginKeyInfoTable").fetchall()]
    finally:
        conn.close()
    payloads = []
    for blob in blobs:
        payload_len = blob[1] if len(blob) > 2 else 0
        payloads.append(blob[2 : 2 + payload_len] if payload_len else b"")
    return payloads


def analyze_payload_layout(payloads):
    if not payloads:
        return {}
    min_len = min(len(p) for p in payloads)
    same_positions = []
    diff_positions = []
    for i in range(min_len):
        values = {p[i] for p in payloads}
        if len(values) == 1:
            same_positions.append(i)
        else:
            diff_positions.append(i)
    return {
        "payload_count": len(payloads),
        "payload_min_len": min_len,
        "same_count": len(same_positions),
        "diff_count": len(diff_positions),
        "same_head": same_positions[:64],
        "diff_head": diff_positions[:64],
    }


def probe_dpapi(payload: bytes):
    tests = {
        "all_payload": payload,
        "var14": payload[15:29] if len(payload) >= 29 else b"",
        "const32": payload[33:65] if len(payload) >= 65 else b"",
        "tail103": payload[65:] if len(payload) >= 65 else b"",
    }
    entropy = {
        "none": None,
        "const32": tests["const32"] if tests["const32"] else None,
        "var14": tests["var14"] if tests["var14"] else None,
    }

    result = []
    for tname, data in tests.items():
        if not data:
            continue
        for ename, ent in entropy.items():
            plain, err = crypt_unprotect(data, ent)
            row = {
                "data": tname,
                "entropy": ename,
                "ok": plain is not None,
                "error": err,
                "plain_len": len(plain) if plain else 0,
                "plain_head_hex": plain[:24].hex() if plain else "",
            }
            result.append(row)
    return result


def plausible_sqlite_header_part(block: bytes) -> bool:
    if len(block) != 16:
        return False
    page_size = (block[0] << 8) | block[1]
    page_ok = page_size == 1 or (512 <= page_size <= 65536 and (page_size & (page_size - 1)) == 0)
    return page_ok and block[2] in (1, 2) and block[3] in (1, 2) and block[5] == 64 and block[6] == 32 and block[7] == 32


def sqlcipher_probe(sns_db: Path, payload: bytes, user_name_md5: str, key_info_md5: str):
    page = sns_db.read_bytes()[:4096]
    if len(page) < 4096:
        return {"error": "sns.db smaller than 4096 bytes"}

    salt = page[:16]
    cblock = page[16:32]
    reserves = [48, 80]

    candidates = [
        ("const32", payload[33:65] if len(payload) >= 65 else b""),
        ("var14", payload[15:29] if len(payload) >= 29 else b""),
        ("tail32", payload[-32:] if len(payload) >= 32 else b""),
        ("user_name_md5_ascii", user_name_md5.encode("ascii", errors="ignore")),
        ("key_info_md5_ascii", key_info_md5.encode("ascii", errors="ignore")),
    ]

    expanded = []
    for name, raw in candidates:
        if not raw:
            continue
        variants = [
            (f"{name}:raw", raw),
            (f"{name}:md5", hashlib.md5(raw).digest()),
            (f"{name}:sha256", hashlib.sha256(raw).digest()),
        ]
        for vname, key in variants:
            if len(key) in (16, 24, 32):
                expanded.append((vname, key))

        for algo_name, algo in (("sha1", hashes.SHA1()), ("sha512", hashes.SHA512())):
            for it in (64000, 256000):
                for out_len in (16, 32):
                    kdf = PBKDF2HMAC(
                        algorithm=algo,
                        length=out_len,
                        salt=salt,
                        iterations=it,
                        backend=default_backend(),
                    )
                    key = kdf.derive(raw)
                    expanded.append((f"{name}:pbkdf-{algo_name}-{it}-{out_len}", key))

    hits = []
    for key_name, key in expanded:
        for reserve in reserves:
            iv_off = 4096 - reserve
            iv = page[iv_off : iv_off + 16]
            try:
                cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
                dec = cipher.decryptor()
                block = dec.update(cblock) + dec.finalize()
            except Exception:
                continue
            if plausible_sqlite_header_part(block):
                hits.append(
                    {
                        "key_name": key_name,
                        "reserve": reserve,
                        "block_hex": block.hex(),
                    }
                )

    return {
        "candidate_count": len(expanded),
        "hit_count": len(hits),
        "hits": hits,
    }


def main():
    parser = argparse.ArgumentParser(description="Probe WeChat sns.db encryption clues")
    parser.add_argument("--sns-db", required=True, help="Path to sns.db")
    parser.add_argument("--key-info-db", required=True, help="Path to key_info.db")
    parser.add_argument("--out", default="workspace/reports/sns_crypto_probe.json", help="Output JSON path")
    args = parser.parse_args()

    sns_db = Path(args.sns_db)
    key_info_db = Path(args.key_info_db)
    out_path = Path(args.out)

    if not sns_db.exists():
        raise RuntimeError(f"sns.db not found: {sns_db}")
    if not key_info_db.exists():
        raise RuntimeError(f"key_info.db not found: {key_info_db}")

    header = sns_db.read_bytes()[:16]
    rows = parse_key_info_rows(key_info_db)
    payloads = read_key_payloads(key_info_db)

    first_payload = payloads[0] if payloads else b""
    dpapi_result = probe_dpapi(first_payload) if first_payload else []

    first_row = rows[0] if rows else {}
    sqlcipher_result = (
        sqlcipher_probe(
            sns_db,
            first_payload,
            first_row.get("user_name_md5", ""),
            first_row.get("key_info_md5", ""),
        )
        if first_payload and rows
        else {}
    )

    report = {
        "sns_db": str(sns_db),
        "sns_header_hex": header.hex(),
        "is_plain_sqlite": header.startswith(b"SQLite format 3"),
        "key_info_db": str(key_info_db),
        "key_info_rows": rows,
        "payload_layout": analyze_payload_layout(payloads),
        "dpapi_probe": dpapi_result,
        "sqlcipher_probe": sqlcipher_result,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("[done] sns crypto probe finished")
    print(f"- report: {out_path}")
    print(f"- key_info rows: {len(rows)}")
    print(f"- sqlcipher hits: {report.get('sqlcipher_probe', {}).get('hit_count', 0)}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(1)
