#!/usr/bin/env python3
"""Backup / restore Mithaq Verify SQLite DB (online-safe via sqlite3 backup API).

  python3 scripts/backup.py backup  [db_path] [out_dir]
  python3 scripts/backup.py restore <backup_file> [db_path]
  python3 scripts/backup.py list    [out_dir]
Env: MITHAQ_VERIFY_DB, MITHAQ_BACKUP_DIR (default ./backups)
"""
import os, sqlite3, sys, hashlib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = Path(os.environ.get("MITHAQ_VERIFY_DB", ROOT / "mithaq_verify.db"))
OUT = Path(os.environ.get("MITHAQ_BACKUP_DIR", ROOT / "backups"))

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def backup(db=DB, out=OUT):
    if not Path(db).exists(): raise SystemExit(f"DB not found: {db}")
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = out / f"mithaq_verify-{stamp}.db"
    src = sqlite3.connect(db); dst = sqlite3.connect(dest)
    with dst: src.backup(dst)
    dst.close(); src.close()
    print(f"backup: {dest} ({dest.stat().st_size} bytes) sha256={sha(dest)}")
    return dest

def restore(backup_file, db=DB):
    bf = Path(backup_file)
    if not bf.exists(): raise SystemExit(f"backup not found: {bf}")
    # integrity check before touching live DB
    c = sqlite3.connect(f"file:{bf}?mode=ro", uri=True)
    ok = c.execute("PRAGMA integrity_check").fetchone()[0]; c.close()
    if ok != "ok": raise SystemExit(f"backup integrity_check failed: {ok}")
    if Path(db).exists():
        safety = backup(db, OUT)  # never destroy current state silently
        print(f"current DB preserved at {safety}")
    src = sqlite3.connect(bf); dst = sqlite3.connect(db)
    with dst: src.backup(dst)
    dst.close(); src.close()
    print(f"restored {bf} -> {db} sha256={sha(db)}")

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "backup"
    if cmd == "backup":
        backup(Path(sys.argv[2]) if len(sys.argv) > 2 else DB,
               Path(sys.argv[3]) if len(sys.argv) > 3 else OUT)
    elif cmd == "restore":
        if len(sys.argv) < 3: raise SystemExit("usage: restore <backup_file> [db_path]")
        restore(sys.argv[2], Path(sys.argv[3]) if len(sys.argv) > 3 else DB)
    elif cmd == "list":
        d = Path(sys.argv[2]) if len(sys.argv) > 2 else OUT
        for f in sorted(d.glob("*.db")) if d.exists() else []:
            print(f, f.stat().st_size)
    else:
        raise SystemExit(__doc__)
