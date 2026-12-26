#!/usr/bin/env python3
"""Administration commands. Run `python3 manage.py --help`."""
import argparse
import getpass
import glob
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime

from tracker import db, security, vault


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text + "\n")


def _create_admin(username, full_name, perms):
    conn = db.connect()
    if not conn.execute("SELECT 1 FROM users WHERE role='super_admin'").fetchone():
        created = security.generate_password()
        conn.execute("INSERT INTO users(username,full_name,role,pw_hash,perm_vendors,perm_contacts,perm_audit,created_at) VALUES(?,?,'super_admin',?,?,?,?,?)",
                     (username, full_name, security.hash_password(created), perms, perms, perms, db.now()))
        conn.commit()
        path = os.path.join(os.path.dirname(db.db_path()), "INITIAL_ADMIN_PASSWORD.txt")
        _write_private(path, created)
        print("Created user '{}'. Temporary password saved to:\n  {}".format(username, path))
    conn.close()


def cmd_init(args):
    db.init_db()
    db.use_platform()
    _create_admin("owner", "Platform owner", 0)
    if args.workbook:
        from tracker import importer
        slug = args.brand or "creditmantra"
        if not db.get_brand(slug):
            db.create_brand_storage(slug, args.brand_name or slug.title())
        db.use_brand(slug)
        print("Imported:", importer.run_import(args.workbook))
        _create_admin("admin", "Administrator", 1)
    print("Ready. Platform console: /platform/  Brands: {}".format(", ".join(b["slug"] for b in db.list_brands()) or "none yet"))


def cmd_serve(args):
    from tracker import web
    loopback = args.host in ("127.0.0.1", "::1", "localhost")
    if not loopback and not args.cert and not args.insecure_http:
        sys.exit("Refusing to serve on the network without HTTPS: passwords would cross the LAN in clear text.\n"
                 "Run `python3 manage.py gen-cert --host <server-ip>`, then pass --cert and --key.")
    if args.platform_host not in ("127.0.0.1", "::1", "localhost") and not args.cert and not args.insecure_http:
        sys.exit("Refusing to serve the owner console on the network without HTTPS.")
    web.serve(args.host, args.port, args.cert, args.key, args.platform_host, args.platform_port, args.domain)


def cmd_gen_cert(args):
    out = os.path.join(db.DATA_DIR, "tls")
    os.makedirs(out, exist_ok=True)
    os.chmod(out, 0o700)
    cert, key = os.path.join(out, "cert.pem"), os.path.join(out, "key.pem")
    san = "subjectAltName=" + ",".join(("IP:" if h.replace(".", "").isdigit() else "DNS:") + h for h in args.host + ["localhost"])
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "825", "-nodes",
                    "-keyout", key, "-out", cert, "-subj", "/CN=Tracker", "-addext", san],
                   check=True, stderr=subprocess.DEVNULL)
    os.chmod(key, 0o600)
    print("Certificate:", cert)
    print("Key:", key)
    print("Self-signed: browsers warn until cert.pem is trusted on each computer or replaced by your company CA's certificate.")


def _databases():
    """Yields (name inside the backup, live path) for every database."""
    yield "platform.db", os.path.join(db.DATA_DIR, "platform.db")
    for b in db.list_brands():
        yield os.path.join("brands", b["slug"], "tracker.db"), os.path.join(db.brand_dir(b["slug"]), "tracker.db")


def cmd_backup(args):
    db.init_db()
    os.makedirs(args.dir, exist_ok=True)
    os.chmod(args.dir, 0o700)
    target = os.path.join(args.dir, "tracker-{}.tar.gz".format(datetime.now().strftime("%Y%m%d-%H%M%S")))
    with tempfile.TemporaryDirectory() as tmp:
        old = os.umask(0o077)
        try:
            with tarfile.open(target, "w:gz") as tar:
                for name, live in _databases():
                    copy = os.path.join(tmp, name.replace(os.sep, "_"))
                    src, dst = sqlite3.connect(live), sqlite3.connect(copy)
                    with dst:
                        src.backup(dst)
                    src.close()
                    dst.close()
                    tar.add(copy, name)
                for b in db.list_brands():
                    folder = db.brand_dir(b["slug"])
                    tar.add(os.path.join(folder, "attachments"), os.path.join("brands", b["slug"], "attachments"))
                    if os.path.exists(os.path.join(folder, "logo")):
                        tar.add(os.path.join(folder, "logo"), os.path.join("brands", b["slug"], "logo"))
        finally:
            os.umask(old)
    print("Backup written:", target)
    print(check_backup(target))
    for stale in sorted(glob.glob(os.path.join(args.dir, "tracker-*.tar.gz")))[:-args.keep]:
        os.remove(stale)


def _safe_extract(archive, dest):
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            path = os.path.normpath(m.name)
            if path.startswith("..") or os.path.isabs(path) or not (m.isfile() or m.isdir()):
                sys.exit("Backup contains an unsafe entry: " + m.name)
        tar.extractall(dest)


def check_backup(archive):
    """Restores into a temporary folder and reads every brand back, proving the backup is usable."""
    with tempfile.TemporaryDirectory() as tmp:
        _safe_extract(archive, tmp)
        platform = sqlite3.connect(os.path.join(tmp, "platform.db"))
        if platform.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            sys.exit("The platform database failed its integrity check.")
        slugs = [r[0] for r in platform.execute("SELECT slug FROM brands")]
        platform.close()
        lines = []
        for slug in slugs:
            folder = os.path.join(tmp, "brands", slug)
            conn = sqlite3.connect(os.path.join(folder, "tracker.db"))
            status = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if status != "ok":
                sys.exit("{} failed the integrity check: {}".format(slug, status))
            stored = [r[0] for r in conn.execute("SELECT stored_name FROM attachments UNION SELECT stored_name FROM vm_docs")]
            missing = [s for s in stored if not os.path.exists(os.path.join(folder, "attachments", s))]
            if missing:
                sys.exit("{} is missing {} files.".format(slug, len(missing)))
            lines.append("{}: {} tasks, {} users, {} vendors, {} files".format(slug, conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], conn.execute("SELECT COUNT(*) FROM vm_vendors").fetchone()[0], len(stored)))
            conn.close()
    return "Verified: integrity ok. " + "; ".join(lines)


def cmd_verify(args):
    print(check_backup(args.archive))


def cmd_restore(args):
    print(check_backup(args.archive))
    if input("Replace ALL brands with this backup? Stop the server first. Type RESTORE to continue: ") != "RESTORE":
        sys.exit("Cancelled.")
    safety = db.DATA_DIR.rstrip("/") + ".before-restore-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    shutil.copytree(db.DATA_DIR, safety)
    os.chmod(safety, 0o700)
    with tempfile.TemporaryDirectory() as tmp:
        _safe_extract(args.archive, tmp)
        for name in ("platform.db", "platform.db-wal", "platform.db-shm"):
            path = os.path.join(db.DATA_DIR, name)
            if os.path.exists(path):
                os.remove(path)
        shutil.rmtree(os.path.join(db.DATA_DIR, "brands"), ignore_errors=True)
        shutil.copy2(os.path.join(tmp, "platform.db"), os.path.join(db.DATA_DIR, "platform.db"))
        shutil.copytree(os.path.join(tmp, "brands"), os.path.join(db.DATA_DIR, "brands"))
    db.init_db()
    print("Restored. The previous data was kept at:", safety)


def _each_brand():
    for b in db.list_brands():
        db.use_brand(b["slug"])
        yield b["slug"]


def cmd_vault_init(args):
    db.init_db()
    path = vault.key_path()
    if os.path.exists(path):
        sys.exit("A master key already exists at {}. It was left unchanged.".format(path))
    stored = 0
    for _ in _each_brand():
        conn = db.connect()
        stored += conn.execute("SELECT COUNT(*) FROM secrets").fetchone()[0]
        conn.close()
    if stored:
        sys.exit("{} keys are encrypted with a master key that is missing. Restore that key file; a new one could not read them.".format(stored))
    vault.write_new_key(path)
    print("Master key created:", path)
    print("Copy it somewhere safe, apart from your backups. Without it, stored keys cannot be recovered.")


def cmd_vault_rotate(args):
    """Stop the server first. Re-encrypts every stored key in every brand under a new master key."""
    db.init_db()
    path = vault.key_path()
    new_path = path + ".new"
    if os.path.exists(new_path):
        sys.exit("{} exists from an interrupted rotation. Check which key decrypts your data before retrying.".format(new_path))
    vault.write_new_key(new_path)
    total, conns = 0, []
    for _ in _each_brand():
        conn = db.connect()
        conns.append(conn)
        rows = conn.execute("SELECT * FROM secrets").fetchall()
        for r in rows:
            value = vault.decrypt(r["entity"], r["entity_id"], r["env"], r["name"], r["nonce"], r["ciphertext"])
            nonce, cipher = vault.encrypt(r["entity"], r["entity_id"], r["env"], r["name"], value, new_path)
            conn.execute("UPDATE secrets SET nonce=?, ciphertext=? WHERE id=?", (nonce, cipher, r["id"]))
        db.audit(conn, None, "local", "vault.rotated", detail="{} keys".format(len(rows)))
        total += len(rows)
    for conn in conns:
        conn.commit()
        conn.close()
    old = path + ".old-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    os.rename(path, old)
    os.rename(new_path, path)
    print("Re-encrypted {} keys. Old master key kept at {}. Keep it until older backups expire.".format(total, old))


def cmd_reset_admin(args):
    db.init_db()
    if args.brand:
        if not db.get_brand(args.brand):
            sys.exit("No such brand.")
        db.use_brand(args.brand)
        username = args.username or "admin"
    else:
        db.use_platform()
        username = args.username or "owner"
    password = getpass.getpass("New password for {}: ".format(username))
    problem = security.password_problem(password, username)
    if problem:
        sys.exit(problem)
    conn = db.connect()
    cur = conn.execute("UPDATE users SET pw_hash=?, is_active=1, failed_logins=0, locked_until=NULL, must_change_password=1 WHERE username=? AND role='super_admin'",
                       (security.hash_password(password), username))
    if not cur.rowcount:
        sys.exit("No Super Administrator with that username.")
    conn.execute("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)", (username,))
    db.audit(conn, None, "local", "user.password_reset_cli", detail=username)
    conn.commit()
    print("Password reset. It must be changed at next sign-in.")


def main():
    p = argparse.ArgumentParser(description="Tracker administration")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="create the database and first admin; optionally import the Excel tracker")
    s.add_argument("--workbook")
    s.add_argument("--brand", help="brand web address name to import into")
    s.add_argument("--brand-name")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("serve", help="run the server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--cert")
    s.add_argument("--key")
    s.add_argument("--domain", default=os.environ.get("TRACKER_DOMAIN", "localhost"), help="organisations open at <name>.<domain>; empty uses /b/<name>")
    s.add_argument("--platform-port", type=int, default=9000)
    s.add_argument("--platform-host", default="127.0.0.1", help="the owner console stays on this computer by default")
    s.add_argument("--insecure-http", action="store_true", help="allow plain HTTP beyond this computer (not recommended)")
    s.set_defaults(fn=cmd_serve)
    s = sub.add_parser("gen-cert", help="create a self-signed HTTPS certificate")
    s.add_argument("--host", nargs="+", required=True)
    s.set_defaults(fn=cmd_gen_cert)
    s = sub.add_parser("backup", help="back up the database and attachments, then verify the result")
    s.add_argument("--dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups"))
    s.add_argument("--keep", type=int, default=30)
    s.set_defaults(fn=cmd_backup)
    s = sub.add_parser("verify-backup", help="test-restore a backup into a temporary folder")
    s.add_argument("archive")
    s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("restore", help="replace current data with a backup")
    s.add_argument("archive")
    s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("vault-init", help="create the master key for encrypted API keys")
    s.set_defaults(fn=cmd_vault_init)
    s = sub.add_parser("vault-rotate", help="re-encrypt stored keys under a new master key (stop the server first)")
    s.set_defaults(fn=cmd_vault_rotate)
    s = sub.add_parser("reset-admin", help="recover a platform owner or brand administrator account")
    s.add_argument("--username")
    s.add_argument("--brand", help="brand web address name; leave out for the platform owner")
    s.set_defaults(fn=cmd_reset_admin)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
