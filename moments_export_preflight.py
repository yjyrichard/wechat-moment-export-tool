#!/usr/bin/env python3
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path


def iso_time(timestamp: float) -> str:
    return dt.datetime.fromtimestamp(timestamp).isoformat(timespec="seconds")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_accounts(source_root: Path) -> list[dict]:
    accounts: list[dict] = []
    for item in sorted(source_root.iterdir(), key=lambda p: p.name):
        if not item.is_dir() or not item.name.startswith("wxid_"):
            continue
        sns_db = item / "db_storage" / "sns" / "sns.db"
        msg_attach = item / "msg" / "attach"
        info = {
            "account": item.name,
            "path": str(item),
            "has_sns_db": sns_db.exists(),
            "has_msg_attach": msg_attach.exists(),
            "sns_db_size": sns_db.stat().st_size if sns_db.exists() else 0,
            "sns_db_mtime": iso_time(sns_db.stat().st_mtime) if sns_db.exists() else None,
        }
        accounts.append(info)
    return accounts


def pick_account(accounts: list[dict], account: str | None) -> dict:
    if not accounts:
        raise RuntimeError("No wxid_ account directories found")
    if account:
        for item in accounts:
            if item["account"] == account:
                return item
        raise RuntimeError(f"Specified account not found: {account}")

    with_sns = [a for a in accounts if a["has_sns_db"]]
    if not with_sns:
        raise RuntimeError("Accounts found, but no sns.db detected")

    with_sns.sort(key=lambda x: x["sns_db_mtime"] or "", reverse=True)
    return with_sns[0]


def snapshot_sns(source_account_dir: Path, snapshot_root: Path, account: str) -> dict:
    sns_dir = source_account_dir / "db_storage" / "sns"
    if not sns_dir.exists():
        raise RuntimeError(f"sns directory not found: {sns_dir}")

    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    target_dir = snapshot_root / account / f"sns_{ts}"
    target_dir.mkdir(parents=True, exist_ok=False)

    copied: list[dict] = []
    for name in ("sns.db", "sns.db-wal", "sns.db-shm"):
        src = sns_dir / name
        if not src.exists():
            continue
        dst = target_dir / name
        shutil.copy2(src, dst)
        copied.append(
            {
                "name": name,
                "size": dst.stat().st_size,
                "mtime": iso_time(dst.stat().st_mtime),
                "sha256": file_sha256(dst),
            }
        )

    if not copied:
        raise RuntimeError("sns directory exists, but no files were copied")

    return {"dir": str(target_dir), "files": copied}


def probe_db(snapshot_dir: Path) -> dict:
    db_path = snapshot_dir / "sns.db"
    if not db_path.exists():
        raise RuntimeError(f"sns.db not found in snapshot: {db_path}")

    with db_path.open("rb") as f:
        header = f.read(16)

    result = {
        "db_path": str(db_path),
        "header_hex": header.hex(),
        "header_ascii": "".join(chr(c) if 32 <= c <= 126 else "." for c in header),
        "is_plain_sqlite": header.startswith(b"SQLite format 3"),
    }

    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT 20")
        tables = [row[0] for row in cursor.fetchall()]
        result["sqlite_open_ok"] = True
        result["table_preview"] = tables
        conn.close()
    except Exception as exc:
        result["sqlite_open_ok"] = False
        result["sqlite_error"] = str(exc)

    return result


def save_report(report: dict, report_root: Path) -> Path:
    report_root.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = report_root / f"moments_preflight_{ts}.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report_path


def main() -> None:
    parser = argparse.ArgumentParser(description="WeChat moments preflight: account scan, sns snapshot, db probe")
    parser.add_argument("--source-root", default=r"D:\Cache\xwechat_files", help="WeChat data root")
    parser.add_argument("--workspace", default="workspace", help="Workspace directory")
    parser.add_argument("--account", default=None, help="Specific account directory, e.g. wxid_xxx")
    args = parser.parse_args()

    source_root = Path(args.source_root)
    workspace = Path(args.workspace)

    if not source_root.exists():
        raise RuntimeError(f"Source directory does not exist: {source_root}")

    accounts = collect_accounts(source_root)
    picked = pick_account(accounts, args.account)

    account_dir = Path(picked["path"])
    snapshot = snapshot_sns(account_dir, workspace / "snapshot", picked["account"])
    probe = probe_db(Path(snapshot["dir"]))

    report = {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "source_root": str(source_root),
        "workspace": str(workspace),
        "accounts": accounts,
        "selected_account": picked,
        "snapshot": snapshot,
        "probe": probe,
    }

    report_path = save_report(report, workspace / "reports")

    print("[done] moments preflight finished")
    print(f"- selected account: {picked['account']}")
    print(f"- snapshot dir: {snapshot['dir']}")
    print(f"- report file: {report_path}")
    print(f"- sqlite openable: {probe['sqlite_open_ok']}")
    if not probe["sqlite_open_ok"]:
        print(f"- sqlite error: {probe.get('sqlite_error', 'unknown')}")


if __name__ == "__main__":
    main()
