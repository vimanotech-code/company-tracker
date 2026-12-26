"""SQLite schema and connection handling. All progress and status values are
derived in the task_v view, so they cannot drift from the underlying steps."""
import os
import re
import shutil
import sqlite3
import threading
from datetime import datetime

DATA_DIR = os.environ.get(
    "TRACKER_DATA_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS departments(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, is_active INTEGER NOT NULL DEFAULT 1);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  full_name TEXT NOT NULL,
  email TEXT,
  role TEXT NOT NULL CHECK(role IN ('super_admin','pm','dept_head','team_lead','employee')),
  department_id INTEGER REFERENCES departments(id),
  capacity_hours REAL NOT NULL DEFAULT 40,
  is_active INTEGER NOT NULL DEFAULT 1,
  must_change_password INTEGER NOT NULL DEFAULT 1,
  pw_hash TEXT,
  perm_vendors INTEGER NOT NULL DEFAULT 0,
  perm_contacts INTEGER NOT NULL DEFAULT 0,
  perm_audit INTEGER NOT NULL DEFAULT 0,
  perm_vault INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  last_login TEXT,
  created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, flash TEXT, project_id INTEGER,
  created_at TEXT NOT NULL, last_seen TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  project_id INTEGER,
  kind TEXT NOT NULL DEFAULT 'general',
  description TEXT,
  category TEXT NOT NULL DEFAULT 'General',
  department_id INTEGER NOT NULL REFERENCES departments(id),
  assignee_id INTEGER REFERENCES users(id),
  priority TEXT NOT NULL DEFAULT 'Medium' CHECK(priority IN ('Critical','High','Medium','Low')),
  environment TEXT,
  start_date TEXT, due_date TEXT,
  actual_start TEXT,
  target_hours REAL, target_days REAL, target_set_by INTEGER REFERENCES users(id), target_set_at TEXT, target_note TEXT,
  evidence_required INTEGER NOT NULL DEFAULT 0,
  confidential INTEGER NOT NULL DEFAULT 0,
  source TEXT, notes TEXT,
  submitted_at TEXT, submitted_by INTEGER REFERENCES users(id),
  approved_at TEXT, approved_by INTEGER REFERENCES users(id),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_tasks_dept ON tasks(department_id);
CREATE INDEX IF NOT EXISTS ix_tasks_assignee ON tasks(assignee_id);

CREATE TABLE IF NOT EXISTS steps(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL, title TEXT NOT NULL,
  assignee_id INTEGER REFERENCES users(id),
  est_hours REAL,
  done_at TEXT, done_by INTEGER REFERENCES users(id));
CREATE INDEX IF NOT EXISTS ix_steps_task ON steps(task_id);

CREATE TABLE IF NOT EXISTS time_logs(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  step_id INTEGER REFERENCES steps(id) ON DELETE SET NULL,
  user_id INTEGER NOT NULL REFERENCES users(id),
  log_date TEXT NOT NULL,
  hours REAL NOT NULL CHECK(hours > 0 AND hours <= 24),
  note TEXT, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_time_task ON time_logs(task_id);

CREATE TABLE IF NOT EXISTS pendencies(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  pending_dept_id INTEGER NOT NULL REFERENCES departments(id),
  pending_user_id INTEGER REFERENCES users(id),
  pending_vendor_id INTEGER,
  reason TEXT NOT NULL,
  is_blocking INTEGER NOT NULL DEFAULT 1,
  due_date TEXT,
  raised_by INTEGER NOT NULL REFERENCES users(id),
  raised_at TEXT NOT NULL,
  resolved_at TEXT, resolved_by INTEGER REFERENCES users(id), resolution TEXT);
CREATE INDEX IF NOT EXISTS ix_pend_task ON pendencies(task_id, resolved_at);

CREATE TABLE IF NOT EXISTS task_deps(
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  depends_on_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  PRIMARY KEY(task_id, depends_on_id));

CREATE TABLE IF NOT EXISTS comments(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT NOT NULL, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS attachments(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  orig_name TEXT NOT NULL, stored_name TEXT NOT NULL UNIQUE,
  size INTEGER NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS hiring(
  id INTEGER PRIMARY KEY,
  department_id INTEGER NOT NULL REFERENCES departments(id),
  function_label TEXT, position TEXT,
  required INTEGER NOT NULL DEFAULT 0, filled INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS apis(
  id INTEGER PRIMARY KEY,
  module TEXT NOT NULL, vendor TEXT NOT NULL, api_type TEXT,
  stage TEXT NOT NULL DEFAULT 'Not Started'
    CHECK(stage IN ('Not Started','Agreement','UAT','Pre-Prod','Live')),
  remarks TEXT, source TEXT,
  vendor_id INTEGER, vendor_role TEXT NOT NULL DEFAULT 'Available',
  UNIQUE(module, vendor));

CREATE TABLE IF NOT EXISTS risks(
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('Risk','Issue')),
  title TEXT NOT NULL, description TEXT,
  department_id INTEGER NOT NULL REFERENCES departments(id),
  owner_id INTEGER REFERENCES users(id),
  severity TEXT NOT NULL DEFAULT 'Medium' CHECK(severity IN ('Critical','High','Medium','Low')),
  mitigation TEXT, target_date TEXT,
  status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open','Mitigating','Closed')),
  created_by INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL, closed_at TEXT);

CREATE TABLE IF NOT EXISTS changes(
  id INTEGER PRIMARY KEY,
  title TEXT NOT NULL, description TEXT, justification TEXT,
  department_id INTEGER NOT NULL REFERENCES departments(id),
  effort_days REAL, schedule_impact_days REAL,
  status TEXT NOT NULL DEFAULT 'Proposed' CHECK(status IN ('Proposed','Approved','Rejected')),
  requested_by INTEGER NOT NULL REFERENCES users(id),
  decided_by INTEGER REFERENCES users(id),
  decided_at TEXT, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS details(
  entity TEXT NOT NULL CHECK(entity IN ('task','api')),
  entity_id INTEGER NOT NULL,
  field TEXT NOT NULL,
  value TEXT NOT NULL,
  updated_by INTEGER REFERENCES users(id),
  updated_at TEXT NOT NULL,
  PRIMARY KEY(entity, entity_id, field));

CREATE TABLE IF NOT EXISTS secrets(
  id INTEGER PRIMARY KEY,
  entity TEXT NOT NULL CHECK(entity IN ('task','api')),
  entity_id INTEGER NOT NULL,
  env TEXT NOT NULL,
  name TEXT NOT NULL,
  nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  updated_by INTEGER NOT NULL REFERENCES users(id),
  updated_at TEXT NOT NULL,
  UNIQUE(entity, entity_id, env, name));

CREATE TABLE IF NOT EXISTS time_standards(
  department_id INTEGER NOT NULL REFERENCES departments(id),
  kind TEXT NOT NULL,
  hours REAL NOT NULL, days REAL NOT NULL,
  set_by INTEGER REFERENCES users(id), set_at TEXT NOT NULL,
  PRIMARY KEY(department_id, kind));

CREATE TABLE IF NOT EXISTS vm_vendors(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  legal_name TEXT, category TEXT,
  status TEXT NOT NULL DEFAULT 'Onboarding',
  criticality TEXT NOT NULL DEFAULT 'Medium',
  owner_id INTEGER REFERENCES users(id),
  department_id INTEGER REFERENCES departments(id),
  website TEXT, gstin TEXT, address TEXT,
  data_access TEXT, security_review TEXT, security_review_date TEXT,
  exit_plan TEXT, notes TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS vm_agreements(
  id INTEGER PRIMARY KEY,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  agreement_type TEXT NOT NULL DEFAULT 'Service agreement',
  status TEXT NOT NULL DEFAULT 'Not Started',
  owner_id INTEGER REFERENCES users(id),
  effective_date TEXT, expiry_date TEXT,
  notice_days INTEGER, auto_renew INTEGER NOT NULL DEFAULT 0,
  value_amount REAL, billing_cycle TEXT, payment_terms TEXT, paid_by TEXT,
  sla TEXT, signatory TEXT, api_onboarded INTEGER NOT NULL DEFAULT 0,
  remarks TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_vm_agr ON vm_agreements(vendor_id);

CREATE TABLE IF NOT EXISTS vm_contacts(
  id INTEGER PRIMARY KEY,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  agreement_id INTEGER REFERENCES vm_agreements(id) ON DELETE SET NULL,
  name TEXT NOT NULL, designation TEXT, contact_type TEXT NOT NULL DEFAULT 'General',
  phone TEXT, email TEXT, timezone TEXT, is_primary INTEGER NOT NULL DEFAULT 0, remarks TEXT,
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_vm_con ON vm_contacts(vendor_id);

CREATE TABLE IF NOT EXISTS vm_payments(
  id INTEGER PRIMARY KEY,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  agreement_id INTEGER REFERENCES vm_agreements(id) ON DELETE SET NULL,
  reference TEXT NOT NULL, amount REAL, due_date TEXT, paid_on TEXT,
  created_by INTEGER REFERENCES users(id), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS vm_activity(
  id INTEGER PRIMARY KEY,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, summary TEXT NOT NULL, activity_date TEXT NOT NULL,
  follow_up_date TEXT, follow_up_done INTEGER NOT NULL DEFAULT 0,
  user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS vm_reviews(
  id INTEGER PRIMARY KEY,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  period TEXT NOT NULL, quality INTEGER NOT NULL, timeliness INTEGER NOT NULL, support INTEGER NOT NULL,
  comments TEXT, user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS vm_docs(
  id INTEGER PRIMARY KEY,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  agreement_id INTEGER REFERENCES vm_agreements(id) ON DELETE SET NULL,
  doc_type TEXT NOT NULL, orig_name TEXT NOT NULL, stored_name TEXT NOT NULL UNIQUE,
  size INTEGER NOT NULL, sha256 TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS task_vendors(
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  vendor_id INTEGER NOT NULL REFERENCES vm_vendors(id) ON DELETE CASCADE,
  PRIMARY KEY(task_id, vendor_id));

CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','On Hold','Completed','Archived')),
  owner_id INTEGER REFERENCES users(id),
  start_date TEXT, target_date TEXT,
  created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS handoffs(
  code_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL, user_id INTEGER, username TEXT, ip TEXT,
  action TEXT NOT NULL, entity TEXT, entity_id INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_audit_entity ON audit_log(entity, entity_id);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

DROP VIEW IF EXISTS task_v;
CREATE VIEW task_v AS
SELECT t.*, x.total_steps, x.done_steps, x.est_hours, x.unestimated_steps, x.actual_hours, x.open_pend, x.blocking_pend,
  d.name AS department, u.full_name AS assignee, pj.name AS project,
  CASE WHEN x.total_steps = 0 THEN 0
       ELSE CAST(100.0 * x.done_steps / x.total_steps AS INTEGER) END AS progress,
  CASE WHEN t.approved_at IS NOT NULL THEN 'Completed'
       WHEN x.blocking_pend > 0 THEN 'Blocked'
       WHEN t.submitted_at IS NOT NULL THEN 'Awaiting Approval'
       WHEN x.done_steps > 0 OR x.actual_hours > 0 THEN 'In Progress'
       ELSE 'Not Started' END AS status,
  CASE WHEN t.approved_at IS NULL AND t.due_date IS NOT NULL
        AND t.due_date < date('now','localtime') THEN 1 ELSE 0 END AS overdue
FROM tasks t
JOIN departments d ON d.id = t.department_id
LEFT JOIN users u ON u.id = t.assignee_id
LEFT JOIN projects pj ON pj.id = t.project_id
JOIN (
  SELECT tt.id AS tid,
    (SELECT COUNT(*) FROM steps s WHERE s.task_id = tt.id) AS total_steps,
    (SELECT COUNT(*) FROM steps s WHERE s.task_id = tt.id AND s.done_at IS NOT NULL) AS done_steps,
    (SELECT COALESCE(SUM(s.est_hours),0) FROM steps s WHERE s.task_id = tt.id) AS est_hours,
    (SELECT COUNT(*) FROM steps s WHERE s.task_id = tt.id AND s.est_hours IS NULL) AS unestimated_steps,
    (SELECT COALESCE(SUM(l.hours),0) FROM time_logs l WHERE l.task_id = tt.id) AS actual_hours,
    (SELECT COUNT(*) FROM pendencies p WHERE p.task_id = tt.id AND p.resolved_at IS NULL) AS open_pend,
    (SELECT COUNT(*) FROM pendencies p WHERE p.task_id = tt.id AND p.resolved_at IS NULL AND p.is_blocking = 1) AS blocking_pend
  FROM tasks tt
) x ON x.tid = t.id;
"""


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


_local = threading.local()
PLATFORM = "__platform__"
SUPPORT_USER = "platform.support"
SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,38}[a-z0-9]")
RESERVED_SLUGS = {"platform", "static", "login", "admin", "api", "www"}

PLATFORM_SCHEMA = """
CREATE TABLE IF NOT EXISTS brands(
  id INTEGER PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','Suspended')),
  plan TEXT, user_limit INTEGER NOT NULL DEFAULT 0,
  domain TEXT UNIQUE,
  contact_name TEXT, contact_email TEXT, notes TEXT,
  created_at TEXT NOT NULL);
"""


def use_brand(slug):
    """All database and file access on this thread now goes to that brand's own storage."""
    if not SLUG_RE.fullmatch(slug):
        raise ValueError("invalid brand")
    _local.target = slug


def use_platform():
    _local.target = PLATFORM


def use_none():
    _local.target = None


def current_brand():
    target = getattr(_local, "target", None)
    return None if target == PLATFORM else target


def brand_dir(slug):
    return os.path.join(DATA_DIR, "brands", slug)


def db_path():
    target = getattr(_local, "target", None)
    if target is None:
        raise RuntimeError("no brand selected")
    if target == PLATFORM:
        return os.path.join(DATA_DIR, "platform.db")
    return os.path.join(brand_dir(target), "tracker.db")


def attachments_dir():
    target = getattr(_local, "target", None)
    if target in (None, PLATFORM):
        raise RuntimeError("no brand selected")
    return os.path.join(brand_dir(target), "attachments")


def connect():
    conn = sqlite3.connect(db_path(), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def _secure_files():
    for suffix in ("", "-wal", "-shm"):
        path = db_path() + suffix
        if os.path.exists(path):
            os.chmod(path, 0o600)


def platform_conn():
    conn = sqlite3.connect(os.path.join(DATA_DIR, "platform.db"), timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def get_brand(slug):
    conn = platform_conn()
    try:
        return conn.execute("SELECT * FROM brands WHERE slug=?", (slug,)).fetchone()
    finally:
        conn.close()


def get_brand_by_domain(host):
    conn = platform_conn()
    try:
        return conn.execute("SELECT * FROM brands WHERE domain=? COLLATE NOCASE", (host.split(":")[0],)).fetchone()
    finally:
        conn.close()


def list_brands():
    conn = platform_conn()
    try:
        return conn.execute("SELECT * FROM brands ORDER BY name").fetchall()
    finally:
        conn.close()


def _init_current_brand():
    os.makedirs(attachments_dir(), exist_ok=True)
    os.chmod(os.path.dirname(attachments_dir()), 0o700)
    os.chmod(attachments_dir(), 0o700)
    conn = connect()
    conn.execute("PRAGMA journal_mode=WAL")
    _migrate_columns(conn)
    conn.executescript(SCHEMA)
    conn.execute("INSERT OR IGNORE INTO settings VALUES('employee_visibility','assigned')")
    _migrate(conn)
    conn.commit()
    conn.close()
    _secure_files()


def _move_legacy_database():
    """The first single-company database becomes the CreditMantra brand."""
    legacy = os.path.join(DATA_DIR, "tracker.db")
    if not os.path.exists(legacy):
        return
    conn = sqlite3.connect(legacy)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    slug = "creditmantra"
    target = brand_dir(slug)
    os.makedirs(target, mode=0o700)
    for name in ("tracker.db", "tracker.db-wal", "tracker.db-shm", "attachments", "INITIAL_ADMIN_PASSWORD.txt"):
        path = os.path.join(DATA_DIR, name)
        if os.path.exists(path):
            shutil.move(path, os.path.join(target, name))
    add_brand_row(slug, "CreditMantra")
    use_brand(slug)
    _init_current_brand()
    apply_branding(slug, "CreditMantra", "CM")


def add_brand_row(slug, name, **fields):
    conn = platform_conn()
    cols = ["slug", "name", "created_at"] + list(fields)
    conn.execute("INSERT INTO brands({}) VALUES({})".format(",".join(cols), ",".join("?" * len(cols))),
                 [slug, name, now()] + list(fields.values()))
    conn.commit()
    conn.close()


def apply_branding(slug, name, prefix):
    use_brand(slug)
    conn = connect()
    for key, value in (("brand_name", name), ("task_prefix", prefix)):
        conn.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (key, value))
    conn.commit()
    conn.close()


def create_brand_storage(slug, name, prefix=None, **fields):
    """Creates a brand's separate database and file folder, with its default departments."""
    from .importer import DEPARTMENTS
    add_brand_row(slug, name, **fields)
    use_brand(slug)
    _init_current_brand()
    conn = connect()
    for dept in DEPARTMENTS:
        conn.execute("INSERT OR IGNORE INTO departments(name) VALUES(?)", (dept,))
    conn.commit()
    conn.close()
    apply_branding(slug, name, prefix or re.sub(r"[^A-Z]", "", name.upper())[:4] or "T")


def init_db():
    """Prepares the platform database, upgrades older data, and upgrades every brand."""
    previous = getattr(_local, "target", None)
    os.makedirs(os.path.join(DATA_DIR, "brands"), exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    os.chmod(os.path.join(DATA_DIR, "brands"), 0o700)
    use_platform()
    conn = connect()
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    conn.executescript(PLATFORM_SCHEMA)
    conn.commit()
    conn.close()
    _secure_files()
    _move_legacy_database()
    for brand in list_brands():
        use_brand(brand["slug"])
        _init_current_brand()
    _local.target = previous


VENDOR_ALIASES = {"crifhighmark": "crif", "novel": "novelpattern"}


def vendor_id_for(conn, name):
    """Finds a vendor by normalised name, so Smart Ping and Smartping are one vendor, or creates it."""
    def norm(value):
        k = re.sub(r"[^a-z0-9]", "", value.lower())
        return VENDOR_ALIASES.get(k, k)
    wanted = norm(name)
    for row in conn.execute("SELECT id,name FROM vm_vendors"):
        if norm(row["name"]) == wanted:
            return row["id"]
    ts = now()
    return conn.execute("INSERT INTO vm_vendors(name,created_at,updated_at) VALUES(?,?,?)", (name, ts, ts)).lastrowid


def _table_exists(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _migrate_columns(conn):
    """Columns the schema's views and indexes rely on, added to older databases first."""
    def add(table, column, ddl):
        if _table_exists(conn, table) and not any(r["name"] == column for r in conn.execute("PRAGMA table_info({})".format(table))):
            conn.execute("ALTER TABLE {} ADD COLUMN {} {}".format(table, column, ddl))
    add("users", "perm_vault", "INTEGER NOT NULL DEFAULT 0")
    add("tasks", "project_id", "INTEGER")
    add("sessions", "project_id", "INTEGER")
    for column, ddl in (("target_hours", "REAL"), ("target_days", "REAL"), ("target_set_by", "INTEGER"), ("target_set_at", "TEXT"), ("target_note", "TEXT")):
        add("tasks", column, ddl)
    add("pendencies", "pending_vendor_id", "INTEGER")
    add("apis", "vendor_id", "INTEGER")
    add("apis", "vendor_role", "TEXT NOT NULL DEFAULT 'Available'")


def _migrate(conn):
    """Upgrades older databases. Task types are worked out from each task's standard steps."""
    if not any(r["name"] == "kind" for r in conn.execute("PRAGMA table_info(tasks)")):
        from .importer import TEMPLATES
        conn.execute("ALTER TABLE tasks ADD COLUMN kind TEXT NOT NULL DEFAULT 'general'")
        by_steps = {tuple(steps): kind for kind, steps in TEMPLATES.items()}
        for t in conn.execute("SELECT id FROM tasks").fetchall():
            titles = tuple(r["title"] for r in conn.execute("SELECT title FROM steps WHERE task_id=? ORDER BY seq", (t["id"],)))
            conn.execute("UPDATE tasks SET kind=? WHERE id=?", (by_steps.get(titles, "general"), t["id"]))
    if _table_exists(conn, "vendors"):
        _migrate_vendors(conn)
    if not conn.execute("SELECT 1 FROM projects").fetchone():
        brand = get_brand(current_brand())
        name = "{} Implementation".format(brand["name"]) if brand else "Main project"
        pid = conn.execute("INSERT INTO projects(name,created_at) VALUES(?,?)", (name, now())).lastrowid
        conn.execute("UPDATE tasks SET project_id=? WHERE project_id IS NULL", (pid,))
    for api in conn.execute("SELECT id,vendor FROM apis WHERE vendor_id IS NULL").fetchall():
        if api["vendor"] and api["vendor"] != "—":
            conn.execute("UPDATE apis SET vendor_id=? WHERE id=?", (vendor_id_for(conn, api["vendor"]), api["id"]))


def _migrate_vendors(conn):
    """One row per vendor service becomes a vendor with many agreements and contacts."""
    ts = now()
    for r in conn.execute("SELECT * FROM vendors ORDER BY id").fetchall():
        vid = vendor_id_for(conn, r["name"])
        status = ("Countersigned" if r["countersigned"] else "Signed" if r["signed"] else "Draft" if r["draft"] else "Not Started")
        conn.execute("INSERT INTO vm_agreements(vendor_id,title,status,payment_terms,paid_by,api_onboarded,remarks,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                     (vid, r["service"] or "General services", status, r["payment_due"], r["paid_by"], r["onboarded"], r["remarks"], ts, ts))
    if _table_exists(conn, "vendor_contacts"):
        for c in conn.execute("SELECT * FROM vendor_contacts ORDER BY id").fetchall():
            vid = vendor_id_for(conn, c["vendor"])
            first = not conn.execute("SELECT 1 FROM vm_contacts WHERE vendor_id=?", (vid,)).fetchone()
            conn.execute("INSERT INTO vm_contacts(vendor_id,name,designation,phone,email,is_primary,created_at) VALUES(?,?,?,?,?,?,?)",
                         (vid, c["name"], c["designation"], c["phone"], c["email"], 1 if first else 0, ts))
        conn.execute("DROP TABLE vendor_contacts")
    conn.execute("DROP TABLE vendors")


def audit(conn, user, ip, action, entity=None, entity_id=None, detail=None):
    conn.execute(
        "INSERT INTO audit_log(at,user_id,username,ip,action,entity,entity_id,detail) VALUES(?,?,?,?,?,?,?,?)",
        (now(), user["id"] if user else None, user["username"] if user else None, ip,
         action, entity, entity_id, detail),
    )
