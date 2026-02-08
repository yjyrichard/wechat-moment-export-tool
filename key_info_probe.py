#!/usr/bin/env python3
from __future__ import annotations

import argparse
import datetime as dt
import json
import sqlite3
from pathlib import Path


def read_varint(data: bytes, offset: int):
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        b = data[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return value, offset
        shift += 7
    raise ValueError("invalid varint")


def parse_top_level(blob: bytes) -> dict:
    offset = 0
    fields = []

    while offset < len(blob) and len(fields) < 20:
        key, offset = read_varint(blob, offset)
        if key == 0:
            break

        field_no = key >> 3
        wire = key & 0x07
        item = {"field": field_no, "wire": wire}

        if wire == 0:
            value, offset = read_varint(blob, offset)
            item["value"] = value
        elif wire == 1:
            if offset + 8 > len(blob):
                break
            chunk = blob[offset : offset + 8]
            offset += 8
            item["value_hex"] = chunk.hex()
        elif wire == 2:
            size, offset = read_varint(blob, offset)
            if offset + size > len(blob):
                break
            chunk = blob[offset : offset + size]
            offset += size
            item["size"] = size
            item["value_hex_head"] = chunk[:24].hex()
            item["value_hex_tail"] = chunk[-24:].hex() if len(chunk) >= 24 else chunk.hex()
        elif wire == 5:
            if offset + 4 > len(blob):
                break
            chunk = blob[offset : offset + 4]
            offset += 4
            item["value_hex"] = chunk.hex()
        else:
            break

        fields.append(item)

    return {"fields": fields, "consumed": offset, "size": len(blob)}


def to_iso(ts: int | None):
    if not ts:
        return None
    try:
        return dt.datetime.fromtimestamp(ts).isoformat(timespec="seconds")
    except Exception:
        return None


def probe_key_info(db_path: Path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT user_name_md5, key_md5, key_info_md5, key_info_data FROM LoginKeyInfoTable"
        ).fetchall()
    finally:
        conn.close()

    result = []
    for user_name_md5, key_md5, key_info_md5, blob in rows:
        parsed = parse_top_level(blob)

        version = None
        ts = None
        payload_len = None
        payload_head = None

        for field in parsed["fields"]:
            if field["field"] == 1 and field["wire"] == 2:
                payload_len = field.get("size")
                payload_head = field.get("value_hex_head")
            if field["field"] == 2 and field["wire"] == 0:
                version = field.get("value")
            if field["field"] == 3 and field["wire"] == 0:
                ts = field.get("value")

        result.append(
            {
                "user_name_md5": user_name_md5,
                "key_md5": key_md5,
                "key_info_md5": key_info_md5,
                "blob_size": len(blob),
                "version": version,
                "timestamp": ts,
                "timestamp_iso": to_iso(ts),
                "payload_len": payload_len,
                "payload_head_hex": payload_head,
                "top_level": parsed,
            }
        )

    return result


def main():
    parser = argparse.ArgumentParser(description="Probe WeChat key_info.db structure")
    parser.add_argument("--db", required=True, help="Path to key_info.db")
    parser.add_argument("--out", default="workspace/reports/key_info_probe.json", help="Output JSON path")
    args = parser.parse_args()

    db_path = Path(args.db)
    out_path = Path(args.out)

    if not db_path.exists():
        raise RuntimeError(f"key_info.db not found: {db_path}")

    result = probe_key_info(db_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    print("[done] key_info probe finished")
    print(f"- rows: {len(result)}")
    print(f"- out: {out_path}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(1)
