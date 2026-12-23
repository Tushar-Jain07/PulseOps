"""Online backup, integrity check, and recovery script for PulseOps SQLite databases.

For PostgreSQL in production:
    pg_dump "$DATABASE_URL" -Fc -f pulseops.dump
    pg_restore -d "$DATABASE_URL" --clean pulseops.dump

Usage:
    python scripts/backup_restore.py backup  --db pulseops.db --out backups/pulseops_backup.db
    python scripts/backup_restore.py verify  --db backups/pulseops_backup.db
    python scripts/backup_restore.py restore --from backups/pulseops_backup.db --db pulseops.db
"""

import argparse
import sqlite3
import sys
from pathlib import Path


def verify_sqlite(db_path: Path) -> bool:
    if not db_path.exists():
        print(f"ERROR: Database file not found: {db_path}", file=sys.stderr)
        return False
    conn = sqlite3.connect(str(db_path))
    try:
        result = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        print(f"Integrity check ({db_path}): {result}")
        return result == "ok"
    finally:
        conn.close()


def backup_sqlite(src: Path, dest: Path) -> None:
    if not src.exists():
        raise FileNotFoundError(f"Source database not found: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    # SQLite online backup API is WAL-safe even while uvicorn is serving traffic
    src_conn = sqlite3.connect(str(src))
    dest_conn = sqlite3.connect(str(dest))
    try:
        src_conn.backup(dest_conn)
    finally:
        dest_conn.close()
        src_conn.close()
    if not verify_sqlite(dest):
        raise RuntimeError(f"Backup integrity check failed for {dest}")
    print(f"Backup completed safely -> {dest} ({dest.stat().st_size:,} bytes)")


def restore_sqlite(src_backup: Path, target_db: Path) -> None:
    if not verify_sqlite(src_backup):
        raise RuntimeError("Refusing to restore from corrupted or missing backup.")
    backup_sqlite(src_backup, target_db)
    print(f"Restore completed -> {target_db}")


def main() -> None:
    parser = argparse.ArgumentParser(description="PulseOps SQLite backup & recovery utility")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bak = sub.add_parser("backup")
    p_bak.add_argument("--db", type=Path, default=Path("pulseops.db"))
    p_bak.add_argument("--out", type=Path, default=Path("backups/pulseops_backup.db"))

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--db", type=Path, required=True)

    p_res = sub.add_parser("restore")
    p_res.add_argument("--from", dest="src", type=Path, required=True)
    p_res.add_argument("--db", type=Path, default=Path("pulseops.db"))

    args = parser.parse_args()
    if args.cmd == "backup":
        backup_sqlite(args.db, args.out)
    elif args.cmd == "verify":
        sys.exit(0 if verify_sqlite(args.db) else 1)
    elif args.cmd == "restore":
        restore_sqlite(args.src, args.db)


if __name__ == "__main__":
    main()
