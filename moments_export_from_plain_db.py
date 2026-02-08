#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import csv
import json
import sqlite3
from pathlib import Path


def get_tables(conn: sqlite3.Connection) -> list[str]:
    cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    return [row[0] for row in cur.fetchall()]


def write_table_stats(conn: sqlite3.Connection, tables: list[str], out_path: Path) -> None:
    stats = []
    for table in tables:
        try:
            count = conn.execute(f'SELECT COUNT(1) FROM "{table}"').fetchone()[0]
        except Exception as exc:
            count = f"error: {exc}"
        stats.append({"table": table, "rows": count})
    out_path.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")


def normalize_field(value):
    if isinstance(value, bytes):
        return {
            "type": "blob_base64",
            "value": base64.b64encode(value).decode("ascii"),
        }
    return {"type": "text", "value": value}


def export_sns_timeline(conn: sqlite3.Connection, out_dir: Path, limit: int | None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)

    sql = "SELECT tid, user_name, content, pack_info_buf FROM SnsTimeLine ORDER BY tid DESC"
    if limit is not None and limit > 0:
        sql += f" LIMIT {int(limit)}"

    rows = conn.execute(sql).fetchall()

    csv_path = out_dir / "moments_raw.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["tid", "user_name", "content_type", "content", "pack_info_type", "pack_info_buf"])
        for tid, user_name, content, pack_info in rows:
            c = normalize_field(content)
            p = normalize_field(pack_info)
            writer.writerow([tid, user_name, c["type"], c["value"], p["type"], p["value"]])

    json_path = out_dir / "moments_raw.json"
    data = []
    for tid, user_name, content, pack_info in rows:
        c = normalize_field(content)
        p = normalize_field(pack_info)
        data.append(
            {
                "tid": tid,
                "user_name": user_name,
                "content_type": c["type"],
                "content": c["value"],
                "pack_info_type": p["type"],
                "pack_info_buf": p["value"],
            }
        )
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    return {
        "rows": len(rows),
        "csv": str(csv_path),
        "json": str(json_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export SnsTimeLine from a readable sns.db")
    parser.add_argument("--db", required=True, help="Path to readable sns.db")
    parser.add_argument("--out-dir", default="workspace/export", help="Output directory")
    parser.add_argument("--limit", type=int, default=None, help="Optional row limit")
    args = parser.parse_args()

    db_path = Path(args.db)
    out_dir = Path(args.out_dir)

    if not db_path.exists():
        raise RuntimeError(f"Database file not found: {db_path}")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        try:
            tables = get_tables(conn)
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"Database is not readable as plain SQLite: {exc}") from exc

        out_dir.mkdir(parents=True, exist_ok=True)
        write_table_stats(conn, tables, out_dir / "table_stats.json")

        if "SnsTimeLine" not in tables:
            print("[done] db opened, but SnsTimeLine table not found")
            print(f"- table stats: {out_dir / 'table_stats.json'}")
            return

        result = export_sns_timeline(conn, out_dir, args.limit)
        print("[done] export finished")
        print(f"- rows: {result['rows']}")
        print(f"- csv: {result['csv']}")
        print(f"- json: {result['json']}")
        print(f"- table stats: {out_dir / 'table_stats.json'}")
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(1)
    except Exception as exc:
        print(f"[error] unexpected failure: {type(exc).__name__}: {exc}")
        raise SystemExit(1)
