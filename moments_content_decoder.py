#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import csv
import gzip
import json
import re
import zlib
from pathlib import Path


URL_RE = re.compile(r"https?://[^\s\"'<>]+")
MEDIA_RE = re.compile(r"[A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|gif|webp|mp4|mov|m4v|aac|amr)", re.IGNORECASE)
MD5_RE = re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE)


def safe_preview(text: str, limit: int = 240) -> str:
    normalized = " ".join(text.split())
    if len(normalized) <= limit:
        return normalized
    return normalized[:limit] + "..."


def printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / len(text)


def try_decode_text(data: bytes):
    candidates = []
    encodings = ["utf-8", "gb18030"]
    if b"\x00" in data:
        encodings.extend(["utf-16le", "utf-16be"])

    for enc in encodings:
        try:
            text = data.decode(enc)
        except Exception:
            continue
        ratio = printable_ratio(text)
        if ratio >= 0.85:
            score = ratio - (text.count("\\x00") / max(len(text), 1))
            candidates.append((score, enc, text))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    _, enc, text = candidates[0]
    return {"encoding": enc, "text": text}


def try_decompress(data: bytes):
    outputs = []
    if data.startswith(b"\x1f\x8b"):
        try:
            outputs.append(("gzip", gzip.decompress(data)))
        except Exception:
            pass
    try:
        outputs.append(("zlib", zlib.decompress(data)))
    except Exception:
        pass
    return outputs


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


def parse_protobuf_message(data: bytes, depth: int = 0, max_depth: int = 3, max_fields: int = 200):
    offset = 0
    fields = []

    while offset < len(data) and len(fields) < max_fields:
        key, offset = read_varint(data, offset)
        if key == 0:
            raise ValueError("invalid field key 0")

        field_no = key >> 3
        wire = key & 0x07
        item = {"field": field_no, "wire": wire}

        if wire == 0:
            value, offset = read_varint(data, offset)
            item["value"] = value
        elif wire == 1:
            if offset + 8 > len(data):
                raise ValueError("truncated fixed64")
            chunk = data[offset : offset + 8]
            offset += 8
            item["value_hex"] = chunk.hex()
        elif wire == 2:
            size, offset = read_varint(data, offset)
            if offset + size > len(data):
                raise ValueError("truncated length_delimited")
            chunk = data[offset : offset + size]
            offset += size
            item["size"] = size

            text_info = try_decode_text(chunk)
            if text_info:
                item["text"] = safe_preview(text_info["text"], 400)
                item["encoding"] = text_info["encoding"]

            if depth < max_depth and size > 2:
                try:
                    nested = parse_protobuf_message(chunk, depth + 1, max_depth, max_fields // 2)
                    if nested["ok"] and nested["consumed"] == size and nested["fields"]:
                        item["message"] = nested["fields"]
                except Exception:
                    pass

            if "text" not in item and "message" not in item:
                item["value_hex_preview"] = chunk[:24].hex()
        elif wire == 5:
            if offset + 4 > len(data):
                raise ValueError("truncated fixed32")
            chunk = data[offset : offset + 4]
            offset += 4
            item["value_hex"] = chunk.hex()
        else:
            raise ValueError(f"unsupported wire type {wire}")

        fields.append(item)

    return {
        "ok": True,
        "fields": fields,
        "consumed": offset,
        "truncated": offset < len(data),
    }


def collect_proto_strings(fields):
    results = []

    def walk(items):
        for item in items:
            if "text" in item:
                results.append(item["text"])
            if "message" in item:
                walk(item["message"])

    walk(fields)
    return results


def summarize_text(text: str):
    urls = sorted(set(URL_RE.findall(text)))
    media = sorted(set(MEDIA_RE.findall(text)))
    md5_values = sorted(set(MD5_RE.findall(text)))
    return {
        "preview": safe_preview(text, 260),
        "urls": urls[:20],
        "md5": md5_values[:20],
        "media_tokens": media[:20],
    }


def analyze_binary(data: bytes):
    analysis = {
        "byte_size": len(data),
        "detected_format": "binary",
        "text_preview": "",
        "urls": [],
        "md5": [],
        "media_tokens": [],
        "proto_field_count": 0,
    }

    text_info = try_decode_text(data)
    if text_info:
        summary = summarize_text(text_info["text"])
        analysis["detected_format"] = "text"
        analysis["encoding"] = text_info["encoding"]
        analysis["text_preview"] = summary["preview"]
        analysis["urls"] = summary["urls"]
        analysis["md5"] = summary["md5"]
        analysis["media_tokens"] = summary["media_tokens"]

    for ctype, raw in try_decompress(data):
        text_info = try_decode_text(raw)
        if not text_info:
            continue
        summary = summarize_text(text_info["text"])
        analysis["detected_format"] = f"compressed_{ctype}_text"
        analysis["encoding"] = text_info["encoding"]
        analysis["text_preview"] = summary["preview"]
        analysis["urls"] = summary["urls"]
        analysis["md5"] = summary["md5"]
        analysis["media_tokens"] = summary["media_tokens"]
        break

    try:
        parsed = parse_protobuf_message(data)
        if parsed["fields"] and parsed["consumed"] == len(data):
            proto_strings = collect_proto_strings(parsed["fields"])
            merged_text = " ".join(proto_strings)
            summary = summarize_text(merged_text)
            analysis["detected_format"] = "protobuf"
            analysis["proto_field_count"] = len(parsed["fields"])
            analysis["proto_strings_preview"] = [safe_preview(x, 160) for x in proto_strings[:20]]
            analysis["text_preview"] = summary["preview"]
            analysis["urls"] = sorted(set(analysis["urls"] + summary["urls"]))[:20]
            analysis["md5"] = sorted(set(analysis["md5"] + summary["md5"]))[:20]
            analysis["media_tokens"] = sorted(set(analysis["media_tokens"] + summary["media_tokens"]))[:20]
    except Exception:
        pass

    return analysis


def load_input(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise RuntimeError("input JSON must be an array")
    return data


def decode_record(record: dict):
    content_type = record.get("content_type")
    raw_content = record.get("content")

    if content_type == "blob_base64":
        try:
            data = base64.b64decode(raw_content or "", validate=False)
        except Exception:
            data = b""
    else:
        if raw_content is None:
            raw_content = ""
        data = str(raw_content).encode("utf-8", errors="replace")

    analysis = analyze_binary(data)

    return {
        "tid": record.get("tid"),
        "user_name": record.get("user_name"),
        "source_content_type": content_type,
        "analysis": analysis,
    }


def write_outputs(decoded_rows, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "moments_decoded.json"
    json_path.write_text(json.dumps(decoded_rows, ensure_ascii=False, indent=2), encoding="utf-8")

    csv_path = out_dir / "moments_decoded_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "tid",
                "user_name",
                "detected_format",
                "byte_size",
                "text_preview",
                "url_count",
                "md5_count",
                "media_token_count",
                "proto_field_count",
            ]
        )
        for row in decoded_rows:
            analysis = row["analysis"]
            writer.writerow(
                [
                    row.get("tid"),
                    row.get("user_name"),
                    analysis.get("detected_format"),
                    analysis.get("byte_size"),
                    analysis.get("text_preview", ""),
                    len(analysis.get("urls", [])),
                    len(analysis.get("md5", [])),
                    len(analysis.get("media_tokens", [])),
                    analysis.get("proto_field_count", 0),
                ]
            )

    return json_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="Decode moments raw content JSON")
    parser.add_argument("--input", required=True, help="Path to moments_raw.json")
    parser.add_argument("--out-dir", default="workspace/decoded", help="Output directory")
    parser.add_argument("--limit", type=int, default=0, help="Max rows to decode, 0 means all")
    args = parser.parse_args()

    input_path = Path(args.input)
    out_dir = Path(args.out_dir)

    if not input_path.exists():
        raise RuntimeError(f"input file not found: {input_path}")

    rows = load_input(input_path)
    if args.limit > 0:
        rows = rows[: args.limit]

    decoded = [decode_record(row) for row in rows]
    json_path, csv_path = write_outputs(decoded, out_dir)

    print("[done] moments content decode finished")
    print(f"- input rows: {len(rows)}")
    print(f"- decoded json: {json_path}")
    print(f"- summary csv: {csv_path}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(1)
