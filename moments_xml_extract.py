#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
from pathlib import Path


TAG_RE = re.compile(r"<(?P<tag>createTime|contentDesc|id|username|type)>(?P<val>.*?)</(?P=tag)>", re.DOTALL)
URL_RE = re.compile(r"<url[^>]*>(.*?)</url>", re.DOTALL)
THUMB_RE = re.compile(r"<thumb[^>]*>(.*?)</thumb>", re.DOTALL)
MD5_RE = re.compile(r'md5="([a-fA-F0-9]{32})"')
MEDIA_BLOCK_RE = re.compile(r"<media>(.*?)</media>", re.DOTALL)


def clean_text(s: str) -> str:
    return " ".join((s or "").replace("\r", " ").replace("\n", " ").split())


def to_iso(ts: int | None) -> str | None:
    if not ts:
        return None
    try:
        return dt.datetime.fromtimestamp(ts).isoformat(timespec="seconds")
    except Exception:
        return None


def parse_xml_content(xml_text: str) -> dict:
    result = {
        "post_id": None,
        "username": None,
        "create_time": None,
        "create_time_iso": None,
        "content_desc": "",
        "content_object_type": None,
        "media_count": 0,
        "media_urls": [],
        "thumb_urls": [],
        "media_md5": [],
    }

    values = {}
    for m in TAG_RE.finditer(xml_text):
        tag = m.group("tag")
        val = m.group("val")
        values.setdefault(tag, []).append(val)

    if values.get("id"):
        result["post_id"] = values["id"][0]
    if values.get("username"):
        result["username"] = values["username"][0]
    if values.get("createTime"):
        try:
            ts = int(values["createTime"][0])
            result["create_time"] = ts
            result["create_time_iso"] = to_iso(ts)
        except Exception:
            pass
    if values.get("contentDesc"):
        result["content_desc"] = clean_text(values["contentDesc"][0])
    if values.get("type"):
        try:
            result["content_object_type"] = int(values["type"][0])
        except Exception:
            result["content_object_type"] = values["type"][0]

    media_blocks = MEDIA_BLOCK_RE.findall(xml_text)
    result["media_count"] = len(media_blocks)

    result["media_urls"] = [clean_text(x) for x in URL_RE.findall(xml_text) if clean_text(x)]
    result["thumb_urls"] = [clean_text(x) for x in THUMB_RE.findall(xml_text) if clean_text(x)]
    result["media_md5"] = sorted(set(MD5_RE.findall(xml_text)))

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract moments fields from moments_raw.json")
    parser.add_argument("--input", required=True, help="Path to moments_raw.json")
    parser.add_argument("--out-dir", default="workspace/final", help="Output directory")
    parser.add_argument("--limit", type=int, default=0, help="Max rows to parse, 0 for all")
    args = parser.parse_args()

    input_path = Path(args.input)
    out_dir = Path(args.out_dir)

    if not input_path.exists():
        raise RuntimeError(f"Input file not found: {input_path}")

    rows = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise RuntimeError("Input JSON must be a list")

    if args.limit > 0:
        rows = rows[: args.limit]

    extracted = []
    for item in rows:
        content = item.get("content")
        parsed = {
            "tid": item.get("tid"),
            "user_name": item.get("user_name"),
            "source_content_type": item.get("content_type"),
            "pack_info_type": item.get("pack_info_type"),
        }

        if isinstance(content, str) and "<SnsDataItem>" in content:
            parsed.update(parse_xml_content(content))
            parsed["is_xml"] = True
        else:
            parsed["is_xml"] = False
            parsed["post_id"] = None
            parsed["username"] = None
            parsed["create_time"] = None
            parsed["create_time_iso"] = None
            parsed["content_desc"] = ""
            parsed["content_object_type"] = None
            parsed["media_count"] = 0
            parsed["media_urls"] = []
            parsed["thumb_urls"] = []
            parsed["media_md5"] = []

        extracted.append(parsed)

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "moments_extracted.json"
    json_path.write_text(json.dumps(extracted, ensure_ascii=False, indent=2), encoding="utf-8")

    csv_path = out_dir / "moments_extracted_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "tid",
            "user_name",
            "create_time",
            "create_time_iso",
            "content_object_type",
            "media_count",
            "media_md5_count",
            "content_desc",
        ])
        for x in extracted:
            writer.writerow([
                x.get("tid"),
                x.get("user_name"),
                x.get("create_time"),
                x.get("create_time_iso"),
                x.get("content_object_type"),
                x.get("media_count"),
                len(x.get("media_md5", [])),
                x.get("content_desc", ""),
            ])

    print("[done] moments xml extraction finished")
    print(f"- rows: {len(extracted)}")
    print(f"- json: {json_path}")
    print(f"- csv: {csv_path}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(1)
