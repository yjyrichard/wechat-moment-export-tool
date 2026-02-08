#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ctypes
import json
import re
import sqlite3
import subprocess
from ctypes import wintypes
from pathlib import Path

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01

HEX96_RE = re.compile(rb"x'([0-9a-f]{96})'", re.IGNORECASE)


class MemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def run_cmd(args: list[str]) -> str:
    cp = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="ignore")
    return cp.stdout


def find_main_weixin_pid() -> int:
    out = run_cmd([
        "wmic",
        "process",
        "where",
        "name='Weixin.exe'",
        "get",
        "ProcessId,CommandLine",
        "/format:list",
    ])
    blocks = [b.strip() for b in out.split("\n\n") if b.strip()]
    candidates = []
    for block in blocks:
        cmd = ""
        pid = 0
        for line in block.splitlines():
            line = line.strip()
            if line.startswith("CommandLine="):
                cmd = line.split("=", 1)[1]
            elif line.startswith("ProcessId="):
                try:
                    pid = int(line.split("=", 1)[1])
                except Exception:
                    pid = 0
        if pid <= 0:
            continue
        if "--type=" in cmd:
            continue
        candidates.append((pid, cmd))

    if not candidates:
        raise RuntimeError("No main Weixin.exe process found, please keep WeChat logged in")

    return candidates[0][0]


def read_process_for_hex96(pid: int, limit: int = 300) -> list[str]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise RuntimeError(f"OpenProcess failed, pid={pid}, err={ctypes.get_last_error()}")

    hits: list[str] = []
    seen = set()
    addr = 0
    mbi = MemoryBasicInformation()

    try:
        while kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            if mbi.State == MEM_COMMIT and not (mbi.Protect & PAGE_GUARD) and not (mbi.Protect & PAGE_NOACCESS):
                size = min(mbi.RegionSize, 4 * 1024 * 1024)
                if size > 0:
                    buf = ctypes.create_string_buffer(size)
                    read = ctypes.c_size_t(0)
                    ok = kernel32.ReadProcessMemory(
                        handle,
                        ctypes.c_void_p(addr),
                        buf,
                        size,
                        ctypes.byref(read),
                    )
                    if ok:
                        data = buf.raw[: read.value]
                        for m in HEX96_RE.finditer(data):
                            hex96 = m.group(1).decode("ascii").lower()
                            if hex96 in seen:
                                continue
                            seen.add(hex96)
                            hits.append(hex96)
                            if len(hits) >= limit:
                                return hits
            addr += mbi.RegionSize
            if addr > 0x7FFFFFFFFFFF:
                break
    finally:
        kernel32.CloseHandle(handle)

    return hits


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    return dec.update(data) + dec.finalize()


def parse_page_size(b0: int, b1: int) -> int:
    v = (b0 << 8) | b1
    if v == 1:
        return 65536
    return v


def looks_like_sqlite_header_part(block: bytes) -> tuple[bool, int]:
    if len(block) != 16:
        return False, 0
    page_size = parse_page_size(block[0], block[1])
    page_ok = 512 <= page_size <= 65536 and (page_size & (page_size - 1)) == 0
    if not page_ok:
        return False, 0
    ok = block[2] in (1, 2) and block[3] in (1, 2) and block[5] == 64 and block[6] == 32 and block[7] == 32
    return ok, page_size


def pick_key_for_db(hex96_list: list[str], db_path: Path) -> dict:
    page0 = db_path.read_bytes()[:4096]
    if len(page0) < 4096:
        raise RuntimeError("sns.db size is too small")

    salt_hex = page0[:16].hex()
    matched = [h for h in hex96_list if h.endswith(salt_hex)]

    candidates = []
    for h in matched:
        key = bytes.fromhex(h[:64])
        for reserve in (80, 48, 64, 96):
            iv = page0[4096 - reserve : 4096 - reserve + 16]
            cblock = page0[16:32]
            try:
                plain_block = aes_cbc_decrypt(key, iv, cblock)
            except Exception:
                continue
            ok, page_size = looks_like_sqlite_header_part(plain_block)
            if ok:
                candidates.append(
                    {
                        "hex96": h,
                        "key_hex": h[:64],
                        "reserve": reserve,
                        "page_size": page_size,
                        "header_part_hex": plain_block.hex(),
                    }
                )
    if not candidates:
        raise RuntimeError("No valid runtime key candidate matched current sns.db salt")

    return {
        "salt_hex": salt_hex,
        "matched_count": len(matched),
        "candidates": candidates,
        "selected": candidates[0],
    }


def decrypt_db(src_db: Path, dst_db: Path, key_hex: str, reserve: int, page_size: int) -> dict:
    src = src_db.read_bytes()
    if len(src) % page_size != 0:
        raise RuntimeError(f"db size {len(src)} is not multiple of page_size {page_size}")

    key = bytes.fromhex(key_hex)
    total_pages = len(src) // page_size
    out = bytearray(len(src))

    for i in range(total_pages):
        start = i * page_size
        page = src[start : start + page_size]
        iv = page[page_size - reserve : page_size - reserve + 16]

        if i == 0:
            enc = page[16 : page_size - reserve]
            dec = aes_cbc_decrypt(key, iv, enc)
            out_page = bytearray(page_size)
            out_page[:16] = b"SQLite format 3\x00"
            out_page[16 : 16 + len(dec)] = dec
            out_page[page_size - reserve :] = b"\x00" * reserve
        else:
            enc = page[: page_size - reserve]
            dec = aes_cbc_decrypt(key, iv, enc)
            out_page = bytearray(page_size)
            out_page[: len(dec)] = dec
            out_page[page_size - reserve :] = b"\x00" * reserve

        out[start : start + page_size] = out_page

    dst_db.parent.mkdir(parents=True, exist_ok=True)
    dst_db.write_bytes(out)

    conn = sqlite3.connect(dst_db)
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()]
        sns_rows = None
        if "SnsTimeLine" in tables:
            sns_rows = conn.execute("SELECT COUNT(1) FROM SnsTimeLine").fetchone()[0]
    finally:
        conn.close()

    return {
        "out_db": str(dst_db),
        "table_count": len(tables),
        "tables_preview": tables[:20],
        "sns_timeline_rows": sns_rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract runtime key from Weixin process and decrypt sns.db")
    parser.add_argument("--db", required=True, help="Path to encrypted sns.db")
    parser.add_argument("--out-db", default="workspace/decrypted/sns_plain.db", help="Path to output plain sqlite db")
    parser.add_argument("--pid", type=int, default=0, help="Main Weixin.exe pid (optional)")
    parser.add_argument("--report", default="workspace/reports/runtime_decrypt_report.json", help="Output report path")
    args = parser.parse_args()

    db_path = Path(args.db)
    out_db = Path(args.out_db)
    report_path = Path(args.report)

    if not db_path.exists():
        raise RuntimeError(f"sns.db not found: {db_path}")

    pid = args.pid if args.pid > 0 else find_main_weixin_pid()
    hex96_list = read_process_for_hex96(pid)
    key_pick = pick_key_for_db(hex96_list, db_path)

    selected = key_pick["selected"]
    decrypt_result = decrypt_db(
        src_db=db_path,
        dst_db=out_db,
        key_hex=selected["key_hex"],
        reserve=selected["reserve"],
        page_size=selected["page_size"],
    )

    report = {
        "pid": pid,
        "db": str(db_path),
        "runtime_hex96_count": len(hex96_list),
        "key_pick": key_pick,
        "decrypt_result": decrypt_result,
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("[done] runtime decrypt finished")
    print(f"- pid: {pid}")
    print(f"- out db: {out_db}")
    print(f"- table count: {decrypt_result['table_count']}")
    print(f"- SnsTimeLine rows: {decrypt_result['sns_timeline_rows']}")
    print(f"- report: {report_path}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(1)
