"""All pages and actions. Permission rules live in security.py; each handler calls them before acting."""
import csv
import hashlib
import io
import os
import re
import secrets
from datetime import date, datetime, timedelta
from urllib.parse import urlencode

from . import db, kinds, security as sec, vault, web as webserver
from .importer import TEMPLATES
from .web import H, HttpError, J, Response, Safe, esc, redirect, route

STATUSES = ["Not Started", "In Progress", "Awaiting Approval", "Blocked", "Completed"]
STATUS_STYLE = {
    "Not Started": ("new", "○"),
    "In Progress": ("prog", "◐"),
    "Awaiting Approval": ("wait", "⧗"),
    "Blocked": ("block", "■"),
    "Completed": ("done", "✓"),
}
PRIORITIES = ["Critical", "High", "Medium", "Low"]
UPLOAD_LIMIT = 15 * 1024 * 1024
UPLOAD_MAGIC = {
    "pdf": [b"%PDF-"], "png": [b"\x89PNG"], "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"],
    "xlsx": [b"PK\x03\x04"], "docx": [b"PK\x03\x04"], "csv": None, "txt": None,
}
IT_DEPTS = ("IT Development", "IT Deployment", "IT Implementations")


# ---------- small helpers ----------

def page(req, title, body, active=""):
    return Response(_layout(req, title, body, active))


def _layout(req, title, body, active=""):
    u = req.user
    settings = brand_settings(req)
    flash = Safe("")
    if req.session and req.session["flash"]:
        kind, _, msg = req.session["flash"].partition("|")
        flash = H('<div class="flash flash-{}" role="status">{}</div>', kind, msg)
        req.conn.execute("UPDATE sessions SET flash=NULL WHERE token_hash=?", (req.session["token_hash"],))
    nav = Safe("")
    if u and req.platform:
        if not u["must_change_password"]:
            nav = H('<nav class="nav" aria-label="Main">{}</nav>', J(H('<a href="{}"{}>{}</a>', h, Safe(' class="cur"') if k == active else Safe(""), l)
                                                                      for h, l, k in (("/platform/", "Organisations", "brands"), ("/platform/audit", "Audit log", "paudit"))))
    elif u and not u["must_change_password"]:
        approvals = len(_approval_queue(req))
        waiting = _my_pending_count(req)
        items = [("/", "Dashboard", "dash", 0), ("/my", "My work", "my", waiting), ("/projects", "Projects", "projects", 0), ("/tasks", "Tasks", "tasks", 0), ("/team", "Team", "team", 0),
                 ("/departments", "Departments", "depts", 0), ("/pendency", "Pendency", "pend", 0)]
        if sec.is_manager(u) or u["role"] == "dept_head":
            items.append(("/time-standards", "Time standards", "stds", 0))
        if approvals or sec.is_manager(u) or u["role"] == "dept_head":
            items.append(("/approvals", "Approvals", "appr", approvals))
        items += [("/resources", "Resources", "res", 0), ("/timeline", "Timeline", "time", 0)]
        if _can_vendors(u) or _can_apis(req):
            items.append(("/apis" if not _can_vendors(u) else "/vendors", "Vendors & APIs", "vend", 0))
        if sec.is_manager(u) or sec.is_dept_manager(u):
            items += [("/risks", "Risks", "risk", 0), ("/changes", "Changes", "chg", 0)]
        if u["role"] == "super_admin":
            items += [("/admin/users", "Users", "users", 0), ("/brand-settings", "Brand", "brandset", 0)]
        if _can_audit(u):
            items.append(("/audit", "Audit log", "audit", 0))
        links = J(H('<a href="{href}"{cur}>{label}{badge}</a>', href=h, label=l,
                    cur=Safe(' class="cur" aria-current="page"') if k == active else Safe(""),
                    badge=H('<span class="count">{}</span>', n) if n else Safe(""))
                  for h, l, k, n in items)
        nav = H('<nav class="nav" aria-label="Main">{}</nav>', links)
    switcher = Safe("")
    if u and req.brand is not None and not u["must_change_password"]:
        names = req.conn.execute("SELECT id,name FROM projects WHERE status<>'Archived' ORDER BY name").fetchall()
        switcher = H('<form method="post" action="/project/select" class="switcher" data-autosubmit>{}<label>Project<select name="project_id">{}</select></label><noscript><button class="btn btn-sm">Go</button></noscript></form>',
                     csrf(req), opts([("", "All projects")] + [(n["id"], n["name"]) for n in names], req.session["project_id"] or ""))
    who = Safe("")
    if u:
        who = H('<div class="who"><a href="{pw}">{name}</a><span class="muted">{role}</span>'
                '<form method="post" action="{logout}">{csrf}<button class="btn btn-ghost btn-sm">Sign out</button></form></div>',
                name=u["full_name"], role="Product owner" if req.platform else sec.ROLES[u["role"]], csrf=csrf(req),
                pw="/platform/password" if req.platform else "/password", logout="/platform/logout" if req.platform else "/logout")
    support = Safe("")
    if u and u["username"] == db.SUPPORT_USER:
        support = H('<div class="flash flash-warn">You are in {} as Platform support. Your actions are recorded in its audit log.</div>', settings["brand_name"])
    return H('<!doctype html><html lang="en"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width,initial-scale=1">'
             '<title>{title} · {brand}</title>'
             '<link rel="stylesheet" href="/static/app.css?v=fix1">{css}<script src="/static/app.js?v=fix1" defer></script></head>'
             '<body class="app"><aside class="side"><a class="brand" href="{home}">{mark}</a>{switcher}{nav}</aside>'
             '<div class="content"><header class="top">{who}</header><main class="main">{support}{flash}<h1>{title}</h1>{body}</main>{footer}</div></body></html>',
             title=title, brand=settings["brand_name"], css=brand_css_link(req), home="/platform/" if req.platform else "/", mark=brand_mark(req, settings), who=who, nav=nav,
             support=support, flash=flash, body=body, footer=brand_footer(settings), switcher=switcher)


def error_page(req, status, message):
    if req.session is None:
        req.user = None
    body = H('<div class="card"><p>{}</p><p class="muted">Use your browser\'s Back button to return. '
             'Anything you typed is usually still in the form.</p></div>', message or "Not found.")
    names = {400: "Check your entry", 401: "Signed out", 403: "Not allowed", 404: "Not found",
             413: "File too large", 422: "Not saved", 500: "Error", 503: "Vault unavailable"}
    return _layout(req, names.get(status, "Error"), body)


def csrf(req):
    return H('<input type="hidden" name="csrf" value="{}">', req.session["csrf"]) if req.session else Safe("")


def opts(pairs, selected=None):
    sel = "" if selected is None else str(selected)
    return J(H('<option value="{v}"{s}>{l}</option>', v=v, l=l,
               s=Safe(" selected") if str(v) == sel else Safe("")) for v, l in pairs)


def badge(status):
    cls, icon = STATUS_STYLE[status]
    return H('<span class="badge st-{}"><span aria-hidden="true">{}</span> {}</span>', cls, icon, status)


def bar(progress, status=None):
    cls = STATUS_STYLE[status][0] if status else ("done" if progress >= 100 else "prog")
    p = max(0, min(100, int(progress)))
    return H('<div class="meter"><div class="bar" role="img" aria-label="{p} percent"><span class="w{p} st-fill-{c}"></span></div>'
             '<span class="pct">{p}%</span></div>', p=p, c=cls)


def hrs(v):
    if v is None:
        return "—"
    return "{:g} h".format(round(v, 1))


def fmt_date(v):
    if not v:
        return "TBD"
    try:
        return datetime.strptime(v[:10], "%Y-%m-%d").strftime("%d %b %Y")
    except ValueError:
        return v


def parse_date(v, label="Date"):
    if not v:
        return None
    try:
        return datetime.strptime(v, "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        raise HttpError(400, "{} is not a valid date.".format(label))


def parse_hours(v, label="Hours", maximum=24.0, required=False):
    if v in (None, ""):
        if required:
            raise HttpError(400, "{} is required.".format(label))
        return None
    try:
        h = float(v)
    except ValueError:
        raise HttpError(400, "{} must be a number.".format(label))
    if not 0 < h <= maximum or h != h:
        raise HttpError(400, "{} must be between 0 and {:g}.".format(label, maximum))
    return h


def _is_id(v):
    return bool(v) and re.fullmatch(r"[0-9]{1,9}", v) is not None


def opt_int(v):
    if not v:
        return None
    if not _is_id(v):
        raise HttpError(400, "Invalid selection.")
    return int(v)


def required(req, field, label, limit=500):
    v = req.form.get(field, "")
    if not v:
        raise HttpError(400, "{} is required.".format(label))
    if len(v) > limit:
        raise HttpError(400, "{} is too long (limit {} characters).".format(label, limit))
    return v


def optional(req, field, limit=4000):
    v = req.form.get(field, "")
    if len(v) > limit:
        raise HttpError(400, "Text is too long (limit {} characters).".format(limit))
    return v or None


def departments(req):
    return req.conn.execute("SELECT id,name FROM departments WHERE is_active=1 ORDER BY name").fetchall()


def dept_pairs(req, blank=None):
    pairs = [(d["id"], d["name"]) for d in departments(req)]
    return ([("", blank)] if blank else []) + pairs


def check_dept(req, dept_id):
    if dept_id is None or not req.conn.execute("SELECT 1 FROM departments WHERE id=? AND is_active=1", (dept_id,)).fetchone():
        raise HttpError(400, "Choose a valid department.")
    return dept_id


def assignable(req, dept_id=None):
    """Heads and leads assign within their department; managers assign anyone."""
    u = req.user
    if sec.is_manager(u):
        return req.conn.execute("SELECT id,full_name FROM users WHERE is_active=1 ORDER BY full_name").fetchall()
    return req.conn.execute("SELECT id,full_name FROM users WHERE is_active=1 AND department_id=? ORDER BY full_name",
                            (u["department_id"],)).fetchall()


def check_assignee(req, uid, existing=None):
    if uid is None or uid == existing:
        return uid
    if uid not in [r["id"] for r in assignable(req)]:
        raise HttpError(403, "You cannot assign work to that person.")
    return uid


def user_pairs(rows, blank="Unassigned"):
    return [("", blank)] + [(r["id"], r["full_name"]) for r in rows]


def _project_scope(req, all_projects=False):
    """Limits a task query to the project chosen in the sidebar."""
    current = req.session["project_id"] if req.session else None
    if current and not all_projects:
        return " AND t.project_id=?", [current]
    return "", []


def visible_tasks(req, where="1=1", params=(), order="t.due_date IS NULL, t.due_date, t.code", all_projects=False):
    clause, vp = sec.visible_clause(req.conn, req.user)
    scope, sp = _project_scope(req, all_projects)
    return req.conn.execute("SELECT t.* FROM task_v t WHERE {} AND {}{} ORDER BY {}".format(clause, where, scope, order),
                            vp + list(params) + sp).fetchall()


def load_task(req, task_id):
    task = req.conn.execute("SELECT * FROM task_v WHERE id=?", (task_id,)).fetchone()
    # 404 rather than 403, so a restricted user cannot probe which task ids exist.
    if task is None or not sec.can_view_task(req.conn, req.user, task_id):
        raise HttpError(404, "Task not found.")
    return task


def require_unlocked(task):
    if task["approved_at"]:
        raise HttpError(400, "This task is approved and locked. A manager must reopen it first.")


def _touch(req, task_id):
    req.conn.execute("UPDATE tasks SET updated_at=? WHERE id=?", (db.now(), task_id))


def _mark_started(req, task):
    if not task["actual_start"]:
        req.conn.execute("UPDATE tasks SET actual_start=? WHERE id=?", (date.today().isoformat(), task["id"]))


TASK_PAGE_SIZE = 100
DEFAULT_ORDER = "t.due_date IS NULL, t.due_date, t.code"


def _approval_queue(req):
    rows = visible_tasks(req, "t.submitted_at IS NOT NULL AND t.approved_at IS NULL", order="t.submitted_at", all_projects=True)
    return [t for t in rows if sec.can_approve_task(req.user, t)]


def _pending_on_me_where(user):
    if sec.is_dept_manager(user):
        return "(p.pending_user_id=? OR (p.pending_user_id IS NULL AND p.pending_dept_id=?))", [user["id"], user["department_id"]]
    return "p.pending_user_id=?", [user["id"]]


def _my_pending_count(req):
    where, params = _pending_on_me_where(req.user)
    return req.conn.execute("SELECT COUNT(*) c FROM pendencies p WHERE p.resolved_at IS NULL AND " + where, params).fetchone()["c"]


def _can_vendors(u):
    return sec.is_manager(u) or bool(u["perm_vendors"])


def _can_edit_vendors(u):
    return sec.is_manager(u) or (bool(u["perm_vendors"]) and sec.is_dept_manager(u))


def _user_dept_name(req):
    if not req.user["department_id"]:
        return None
    return req.conn.execute("SELECT name FROM departments WHERE id=?", (req.user["department_id"],)).fetchone()["name"]


def _can_apis(req):
    return _can_vendors(req.user) or _user_dept_name(req) in IT_DEPTS


def _can_edit_apis(req):
    return sec.is_manager(req.user) or (sec.is_dept_manager(req.user) and _user_dept_name(req) in IT_DEPTS)


def _can_audit(u):
    return u["role"] == "super_admin" or bool(u["perm_audit"])


def require(cond, message="You do not have access to this page."):
    if not cond:
        raise HttpError(403, message)


def _owner_cell(req, t, people, back):
    """Lets anyone who manages the task assign it to a person from its department, right from the list."""
    label = t["assignee"] or Safe('<span class="warn-text">Unassigned</span>')
    if req is None or t["approved_at"] or not sec.can_manage_task(req.user, t):
        return label
    names = people.setdefault(t["department_id"], req.conn.execute(
        "SELECT id,full_name FROM users WHERE is_active=1 AND department_id=? ORDER BY full_name", (t["department_id"],)).fetchall())
    if names:
        pairs = user_pairs(names)
        if t["assignee_id"] and t["assignee_id"] not in [n["id"] for n in names]:
            pairs.append((t["assignee_id"], t["assignee"]))
        form = H('<form method="post" action="/tasks/{id}/assign" class="assign-form">{c}<input type="hidden" name="next" value="{b}">'
                 '<select name="assignee_id" aria-label="Owner from {d}">{o}</select><button class="btn btn-primary btn-sm">Save</button></form>',
                 id=t["id"], c=csrf(req), b=back, d=t["department"], o=opts(pairs, t["assignee_id"] or ""))
    else:
        add = H(' <a href="/admin/users/new">Add a person</a>') if req.user["role"] == "super_admin" else Safe("")
        form = H('<p class="small muted">No active people in {}.{}</p>', t["department"], add)
    return H('<details class="assign"><summary title="Change owner">{}</summary>{}</details>', label, form)


def task_table(rows, empty="No tasks to show.", req=None):
    if not rows:
        return H('<p class="empty">{}</p>', empty)
    people = {}
    back = req.path + ("?" + urlencode(req.query) if req.query else "") if req is not None else ""
    trs = J(H('<tr class="{rowcls}"><td class="nowrap"><a href="/tasks/{id}">{code}</a></td>'
              '<td class="tl"><a href="/tasks/{id}">{title}</a>{conf}<div class="muted small">{cat}</div></td>'
              '<td>{dept}</td><td>{who}</td><td>{status}</td><td class="mcell">{bar}</td>'
              '<td class="nowrap{late}">{due}{latelabel}</td><td class="num">{est} / {act}</td></tr>',
              rowcls="row-done" if t["status"] == "Completed" else "", id=t["id"], code=t["code"], title=t["title"],
              conf=Safe(' <span class="tag">Confidential</span>') if t["confidential"] else Safe(""),
              cat=t["category"], dept=t["department"],
              who=_owner_cell(req, t, people, back),
              status=badge(t["status"]), bar=bar(t["progress"], t["status"]),
              late=" late" if t["overdue"] else "", due=fmt_date(t["due_date"]),
              latelabel=Safe(" · overdue") if t["overdue"] else Safe(""),
              est=hrs(t["target_hours"]) if t["target_hours"] else (hrs(t["est_hours"]) if t["unestimated_steps"] < t["total_steps"] else "—"), act=hrs(t["actual_hours"]))
            for t in rows)
    return H('<div class="table-wrap"><table><thead><tr><th>ID</th><th>Task</th><th>Department</th><th>Owner</th>'
             '<th>Status</th><th>Progress</th><th>Deadline</th><th class="num">Est / actual</th></tr></thead>'
             '<tbody>{}</tbody></table></div>', trs)


def tile(label, value, sub="", href=None, cls=""):
    inner = H('<div class="tile-v">{}</div><div class="tile-l">{}</div><div class="muted small">{}</div>', value, label, sub)
    if href:
        return H('<a class="tile {}" href="{}">{}</a>', cls, href, inner)
    return H('<div class="tile {}">{}</div>', cls, inner)


# ---------- auth ----------

def _login_form(req, error=None, username=""):
    err = H('<div class="flash flash-err" role="alert">{}</div>', error) if error else Safe("")
    settings = brand_settings(req)
    action = "/platform/login" if req.platform else ("/login" if req.host_brand else "/b/{}/login".format(req.brand["slug"]))
    html = H('<!doctype html><html lang="en"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · {name}</title>'
             '<link rel="stylesheet" href="/static/app.css?v=fix1">{css}</head><body class="login-body"><main class="login card">'
             '<div class="brand">{mark}</div>{tag}<h1>Sign in</h1>{err}'
             '<form method="post" action="{action}" class="form">'
             '<label>Username<input name="username" value="{u}" autocomplete="username" required autofocus></label>'
             '<label>Password<input name="password" type="password" autocomplete="current-password" required></label>'
             '<button class="btn btn-primary">Sign in</button></form>'
             '<p class="muted small">Forgotten your password? Ask your administrator to reset it.</p></main></body></html>',
             err=err, u=username, name=settings["brand_name"], css=brand_css_link(req), mark=brand_mark(req, settings), action=action,
             tag=H('<p class="muted small">{}</p>', settings["tagline"]) if settings.get("tagline") else Safe(""))
    return html


def _choose_brand_page():
    return H('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in</title>'
             '<link rel="stylesheet" href="/static/app.css?v=fix1"></head><body class="login-body"><main class="login card"><h1>Sign in</h1>'
             '<p>Please use the address your organisation gave you. It starts with your organisation\'s name.</p></main></body></html>')


@route("GET", "/login", public=True)
def login_get(req):
    if req.brand is None:
        return Response(_choose_brand_page())
    if req.host_brand:
        return redirect("/") if req.user else Response(_login_form(req))
    return redirect("/b/{}/login".format(req.brand["slug"]))


@route("POST", "/login", public=True)
def host_login_post(req):
    if req.brand is None:
        raise HttpError(404, "Page not found.")
    return login_post(req)


@route("GET", r"(?:/b/[a-z0-9-]+)?/handoff", public=True)
def handoff(req):
    """Redeems the one-time link from the owner console. Needed because a cookie cannot cross from its port to a subdomain."""
    if req.brand is None:
        raise HttpError(404, "Page not found.")
    row = req.conn.execute("SELECT * FROM handoffs WHERE code_hash=?", (hashlib.sha256(req.query.get("code", "").encode()).hexdigest(),)).fetchone()
    if row is None or row["expires_at"] < db.now():
        raise HttpError(403, "This link has expired. Open the organisation again from the console.")
    req.conn.execute("DELETE FROM handoffs WHERE code_hash=?", (row["code_hash"],))
    user = req.conn.execute("SELECT * FROM users WHERE id=? AND is_active=1", (row["user_id"],)).fetchone()
    if user is None:
        raise HttpError(403, "This organisation has turned off platform support access.")
    req.new_cookie = "{}.{}".format(req.brand["slug"], sec.create_session(req.conn, user["id"]))
    return redirect("/")


@route("GET", r"/b/[a-z0-9-]+/?", public=True)
def brand_root(req):
    return redirect("/b/{}/login".format(req.brand["slug"]))


@route("GET", r"/b/[a-z0-9-]+/login", public=True)
def brand_login_get(req):
    if req.user:
        return redirect("/")
    return Response(_login_form(req))


@route("GET", "/platform/login", public=True)
def platform_login_get(req):
    if req.user:
        return redirect("/platform/")
    return Response(_login_form(req))


@route("POST", "/platform/login", public=True)
def platform_login_post(req):
    return login_post(req)


@route("POST", r"/b/[a-z0-9-]+/login", public=True)
def login_post(req):
    username = req.form.get("username", "")[:100]
    password = req.form.get("password", "")[:200]
    scope = "platform" if req.platform else req.brand["slug"]
    blocked = webserver.login_block(scope, req.ip, username)
    if blocked:
        db.audit(req.conn, None, req.ip, "login.blocked", detail="username: " + username)
        return Response(_login_form(req, blocked[0], username), blocked[1])
    try:
        with webserver.LoginSlot(req.ip):
            user, error = sec.check_login(req.conn, username, password, count_failures=False)
    except sec.Busy:
        return Response(_login_form(req, "Too many sign-ins are in progress. Please try again in a moment.", username), 429, headers=[("Retry-After", "15")])
    if user is None:
        webserver.login_failed(scope, req.ip, username)
        db.audit(req.conn, None, req.ip, "login.failed", detail="username: " + username)
        return Response(_login_form(req, error, username), 401)
    webserver.login_succeeded(scope, req.ip, username)
    token = sec.create_session(req.conn, user["id"])
    req.new_cookie = token if req.platform else "{}.{}".format(req.brand["slug"], token)
    db.audit(req.conn, user, req.ip, "login.success")
    return redirect("/platform/" if req.platform else "/")


@route("POST", "/platform/logout")
def platform_logout(req):
    return logout(req)


@route("POST", "/logout")
def logout(req):
    sec.destroy_session(req.conn, req.token)
    req.new_cookie = ""
    req.audit("logout")
    req.session = None
    return redirect("/platform/login" if req.platform else ("/login" if req.host_brand else "/b/{}/login".format(req.brand["slug"])))


@route("GET", "/platform/password")
def platform_password_get(req):
    return password_get(req)


@route("POST", "/platform/password")
def platform_password_post(req):
    return password_post(req)


@route("GET", "/password")
def password_get(req):
    forced = req.user["must_change_password"]
    note = H('<p class="flash flash-warn">Set your own password before continuing.</p>') if forced else Safe("")
    body = H('{note}<form method="post" class="card form narrow">{csrf}'
             '<label>Current password<input type="password" name="current_password" autocomplete="current-password" required></label>'
             '<label>New password<input type="password" name="new_password" autocomplete="new-password" required>'
             '<span class="muted small">At least {n} characters, using three of: lowercase, uppercase, digits, symbols.</span></label>'
             '<label>Confirm new password<input type="password" name="confirm_password" autocomplete="new-password" required></label>'
             '<button class="btn btn-primary">Change password</button></form>', note=note, csrf=csrf(req), n=sec.MIN_PASSWORD)
    return page(req, "Change password", body)


@route("POST", "/password")
def password_post(req):
    new = req.form.get("new_password", "")
    if not sec.verify_password(req.form.get("current_password", ""), req.user["pw_hash"]):
        raise HttpError(400, "Your current password is incorrect.")
    if new != req.form.get("confirm_password"):
        raise HttpError(400, "The new passwords do not match.")
    if new == req.form.get("current_password"):
        raise HttpError(400, "The new password must be different.")
    problem = sec.password_problem(new, req.user["username"])
    if problem:
        raise HttpError(400, problem)
    req.conn.execute("UPDATE users SET pw_hash=?, must_change_password=0 WHERE id=?", (sec.hash_password(new), req.user["id"]))
    sec.revoke_user_sessions(req.conn, req.user["id"], keep_token=req.token)
    req.audit("password.changed", "user", req.user["id"])
    initial = os.path.join(os.path.dirname(db.db_path()), "INITIAL_ADMIN_PASSWORD.txt")
    if req.user["role"] == "super_admin" and os.path.exists(initial):
        os.remove(initial)
    req.flash("Password changed.")
    return redirect("/platform/" if req.platform else "/")


# ---------- dashboard ----------

@route("GET", "/")
def dashboard(req):
    tasks = visible_tasks(req)
    total = len(tasks)
    by = {s: 0 for s in STATUSES}
    for t in tasks:
        by[t["status"]] += 1
    overall = round(sum(t["progress"] for t in tasks) / total) if total else 0
    overdue = sum(t["overdue"] for t in tasks)
    unassigned = sum(1 for t in tasks if not t["assignee_id"] and t["status"] != "Completed")
    undated = sum(1 for t in tasks if not t["due_date"] and t["status"] != "Completed")
    unest = sum(1 for t in tasks if not t["target_hours"] and t["status"] != "Completed")
    est = sum(t["est_hours"] for t in tasks)
    act = sum(t["actual_hours"] for t in tasks)
    project = req.conn.execute("SELECT name FROM projects WHERE id=?", (req.session["project_id"],)).fetchone() if req.session["project_id"] else None
    scope = (project["name"] + " · ") if project else ""
    scope += "All departments" if sec.is_manager(req.user) else (
        "Your department and work routed to you" if sec.is_dept_manager(req.user) else "Tasks assigned to you")
    hero = H('<section class="hero card"><div><div class="muted small">Overall completion · {scope}</div>'
             '<div class="hero-v">{p}%</div><div>{done} of {total} tasks approved and complete</div></div>'
             '<div class="hero-bar">{bar}<div class="muted small">Progress counts completed implementation steps. '
             'A task turns green only after approval.</div></div></section>',
             scope=scope, p=overall, done=by["Completed"], total=total, bar=bar(overall, "Completed" if overall == 100 else "In Progress"))
    tiles = H('<section class="tiles">{}</section>', J([
        tile("Completed", by["Completed"], "approved", "/tasks?status=Completed", "t-done"),
        tile("In progress", by["In Progress"], "", "/tasks?status=In+Progress", "t-prog"),
        tile("Awaiting approval", by["Awaiting Approval"], "", "/tasks?status=Awaiting+Approval", "t-wait"),
        tile("Blocked", by["Blocked"], "open blocking pendency", "/tasks?status=Blocked", "t-block"),
        tile("Not started", by["Not Started"], "", "/tasks?status=Not+Started"),
        tile("Overdue", overdue, "past deadline", "/tasks?overdue=1", "t-block" if overdue else ""),
    ]))
    gaps = []
    if unassigned:
        gaps.append(H('<a href="/tasks?owner=none">{} tasks have no owner</a>', unassigned))
    if undated:
        gaps.append(H('<span>{} tasks have no deadline</span>', undated))
    if unest:
        gaps.append(H('<span>{} tasks have no agreed time</span>', unest))
    gap_html = H('<p class="gaps"><b>Planning gaps:</b> {}</p>', Safe(" · ".join(gaps))) if gaps else Safe("")

    depts = {}
    for t in tasks:
        d = depts.setdefault(t["department_id"], {"name": t["department"], "n": 0, "p": 0, "done": 0, "blocked": 0, "over": 0})
        d["n"] += 1
        d["p"] += t["progress"]
        d["done"] += t["status"] == "Completed"
        d["blocked"] += t["status"] == "Blocked"
        d["over"] += t["overdue"]
    rows = J(H('<tr><td class="tl"><a href="/departments/{id}">{name}</a></td><td class="mcell">{bar}</td>'
               '<td class="num">{done}/{n}</td><td class="num{bcls}">{blocked}</td><td class="num{ocls}">{over}</td></tr>',
               id=i, name=d["name"], bar=bar(round(d["p"] / d["n"]), "Completed" if d["done"] == d["n"] else "In Progress"),
               done=d["done"], n=d["n"], blocked=d["blocked"], over=d["over"],
               bcls=" late" if d["blocked"] else "", ocls=" late" if d["over"] else "")
             for i, d in sorted(depts.items(), key=lambda kv: kv[1]["name"]))
    dept_card = H('<section class="card"><h2>Department progress</h2><div class="table-wrap"><table><thead><tr>'
                  '<th>Department</th><th>Progress</th><th class="num">Done</th><th class="num">Blocked</th><th class="num">Overdue</th>'
                  '</tr></thead><tbody>{}</tbody></table></div></section>', rows or Safe('<tr><td colspan="5" class="empty">No tasks.</td></tr>'))
    pend = _open_pendencies(req)
    summary = {}
    for p in pend:
        key = p["pending_dept"] + (" · " + p["pending_user"] if p["pending_user"] else "")
        s = summary.setdefault(key, [0, 0])
        s[0] += 1
        s[1] = max(s[1], p["age"])
    pend_rows = J(H('<tr><td class="tl">{}</td><td class="num">{}</td><td class="num">{} d</td></tr>', k, v[0], v[1])
                  for k, v in sorted(summary.items(), key=lambda kv: -kv[1][1])[:8])
    pend_card = H('<section class="card"><h2>Pending with</h2>{}<p><a href="/pendency">Open pendency board</a></p></section>',
                  H('<div class="table-wrap"><table><thead><tr><th>Department · person</th><th class="num">Open</th>'
                    '<th class="num">Oldest</th></tr></thead><tbody>{}</tbody></table></div>', pend_rows)
                  if pend else H('<p class="empty">Nothing is pending.</p>'))
    hours = H('<section class="card"><h2>Time</h2><dl class="kv"><dt>Estimated</dt><dd>{}</dd><dt>Actual logged</dt><dd>{}</dd></dl></section>', hrs(est), hrs(act))
    export = H('<p class="right"><a class="btn btn-ghost btn-sm" href="/export/tasks.csv">Export tasks (CSV)</a></p>')
    description = brand_settings(req).get("description")
    body = J([H('<p class="muted">{}</p>', description) if description else Safe(""), hero, tiles, gap_html, H('<div class="cols"><div>{}</div><div>{}{}</div></div>', dept_card, pend_card, hours), export])
    return page(req, "Dashboard", body, "dash")


def _open_pendencies(req, extra="1=1", params=(), all_projects=False):
    clause, vp = sec.visible_clause(req.conn, req.user)
    scope, sp = _project_scope(req, all_projects)
    extra += scope
    params = list(params) + sp
    sql = ("SELECT p.*, t.code, t.title, t.id AS tid, t.department AS task_dept, d.name AS pending_dept, u.full_name AS pending_user, "
           "r.full_name AS raised_name, v.name AS pending_vendor, CAST(julianday('now','localtime') - julianday(p.raised_at) AS INTEGER) AS age "
           "FROM pendencies p JOIN task_v t ON t.id=p.task_id JOIN departments d ON d.id=p.pending_dept_id "
           "LEFT JOIN users u ON u.id=p.pending_user_id JOIN users r ON r.id=p.raised_by LEFT JOIN vm_vendors v ON v.id=p.pending_vendor_id "
           "WHERE p.resolved_at IS NULL AND {} AND {} ORDER BY p.raised_at").format(clause, extra)
    return req.conn.execute(sql, vp + list(params)).fetchall()


def pendency_table(req, rows):
    if not rows:
        return H('<p class="empty">Nothing is pending.</p>')
    trs = J(H('<tr><td class="tl"><a href="/tasks/{tid}">{code} · {title}</a><div class="muted small">{tdept}</div></td>'
              '<td><b>{dept}</b><div>{user}</div></td><td class="tl">{reason}</td><td>{kind}</td>'
              '<td class="num{agecls}">{age} d</td><td class="small">{raised}<div class="muted">due {due}</div></td></tr>',
              tid=p["tid"], code=p["code"], title=p["title"], tdept=p["task_dept"], dept=p["pending_dept"],
              user=J([p["pending_user"] or Safe('<span class="muted">Anyone in department</span>'), H('<div class="small warn-text">Vendor: {}</div>', p["pending_vendor"]) if p["pending_vendor"] else Safe("")]), reason=p["reason"],
              kind=H('<span class="badge st-block">■ Blocking</span>') if p["is_blocking"] else H('<span class="badge st-new">Non-blocking</span>'),
              age=p["age"], agecls=" late" if p["age"] >= 3 else "", raised=p["raised_name"], due=fmt_date(p["due_date"]))
            for p in rows)
    return H('<div class="table-wrap"><table><thead><tr><th>Task</th><th>Pending with</th><th>Reason</th><th>Type</th>'
             '<th class="num">Age</th><th>Raised by</th></tr></thead><tbody>{}</tbody></table></div>', trs)


# ---------- my work ----------

@route("GET", "/my")
def my_work(req):
    u = req.user
    where, params = _pending_on_me_where(u)
    waiting = _open_pendencies(req, where, params, all_projects=True)
    mine = visible_tasks(req, "t.assignee_id=? AND t.approved_at IS NULL", [u["id"]], all_projects=True)
    steps = req.conn.execute(
        "SELECT s.*, t.code, t.title AS task_title, t.id AS tid FROM steps s JOIN tasks t ON t.id=s.task_id "
        "WHERE s.assignee_id=? AND s.done_at IS NULL AND t.approved_at IS NULL ORDER BY t.due_date IS NULL, t.due_date, s.seq",
        (u["id"],)).fetchall()
    logs = req.conn.execute(
        "SELECT l.*, t.code, t.id AS tid, t.title FROM time_logs l JOIN tasks t ON t.id=l.task_id WHERE l.user_id=? "
        "ORDER BY l.log_date DESC, l.id DESC LIMIT 10", (u["id"],)).fetchall()
    step_list = J(H('<li><a href="/tasks/{}">{} · {}</a> — {}</li>', s["tid"], s["code"], s["task_title"], s["title"]) for s in steps)
    log_rows = J(H('<tr><td class="nowrap">{}</td><td class="tl"><a href="/tasks/{}">{} · {}</a></td><td class="num">{}</td></tr>',
                   fmt_date(l["log_date"]), l["tid"], l["code"], l["title"], hrs(l["hours"])) for l in logs)
    body = H('<section class="card"><h2>Waiting on you ({n})</h2>{w}</section>'
             '<section class="card"><h2>Tasks you own ({m})</h2>{t}</section>'
             '<div class="cols"><section class="card"><h2>Steps assigned to you ({sn})</h2>{s}</section>'
             '<section class="card"><h2>Your recent time</h2>{l}</section></div>',
             n=len(waiting), w=pendency_table(req, waiting), m=len(mine),
             t=task_table(mine, "You own no open tasks."), sn=len(steps),
             s=H('<ul class="plain">{}</ul>', step_list) if steps else H('<p class="empty">No steps assigned to you directly.</p>'),
             l=H('<div class="table-wrap"><table><tbody>{}</tbody></table></div>', log_rows) if logs else H('<p class="empty">No time logged yet.</p>'))
    return page(req, "My work", body, "my")


# ---------- task list and forms ----------

@route("GET", "/tasks")
def tasks_list(req):
    q = req.query
    where, params = ["1=1"], []
    if _is_id(q.get("dept")):
        where.append("t.department_id=?")
        params.append(int(q["dept"]))
    if q.get("status") in STATUSES:
        where.append("t.status=?")
        params.append(q["status"])
    if q.get("priority") in PRIORITIES:
        where.append("t.priority=?")
        params.append(q["priority"])
    if q.get("kind") in kinds.KINDS:
        where.append("t.kind=?")
        params.append(q["kind"])
    if q.get("overdue") == "1":
        where.append("t.overdue=1")
    if q.get("owner") == "none":
        where.append("t.assignee_id IS NULL AND t.approved_at IS NULL")
    elif _is_id(q.get("owner")):
        where.append("t.assignee_id=?")
        params.append(int(q["owner"]))
    if q.get("q"):
        where.append("(t.title LIKE ? OR t.code LIKE ? OR t.category LIKE ?)")
        like = "%" + q["q"].replace("%", "") + "%"
        params += [like, like, like]
    clause, vp = sec.visible_clause(req.conn, req.user)
    scope, sp = _project_scope(req)
    total = req.conn.execute("SELECT COUNT(*) c FROM task_v t WHERE {} AND {}{}".format(clause, " AND ".join(where), scope), vp + params + sp).fetchone()["c"]
    pages = max(1, (total + TASK_PAGE_SIZE - 1) // TASK_PAGE_SIZE)
    current = min(int(q["page"]), pages) if _is_id(q.get("page")) and int(q["page"]) > 0 else 1
    rows = visible_tasks(req, " AND ".join(where), params, order="{} LIMIT {} OFFSET {}".format(DEFAULT_ORDER, int(TASK_PAGE_SIZE), (current - 1) * int(TASK_PAGE_SIZE)))
    # Only people on tasks this user can already see, so the filter reveals no one new.
    owners = [(r["id"], r["full_name"]) for r in req.conn.execute(
        "SELECT DISTINCT u.id, u.full_name FROM tasks t JOIN users u ON u.id=t.assignee_id WHERE {}{} ORDER BY u.full_name".format(clause, scope), vp + sp)]

    def page_link(number, label):
        query = {k: v for k, v in q.items() if k != "page"}
        query["page"] = number
        return H('<a class="btn btn-ghost btn-sm" href="/tasks?{}">{}</a>', urlencode(query), label)
    pager = Safe("")
    if pages > 1:
        pager = H('<nav class="pager" aria-label="Pages">{}<span class="muted small">Page {} of {}</span>{}</nav>', page_link(current - 1, "← Previous") if current > 1 else Safe(""), current, pages, page_link(current + 1, "Next →") if current < pages else Safe(""))
    filters = H('<form class="filters card" method="get" data-autosubmit>'
                '<label>Search<input name="q" value="{q}" placeholder="Task, ID or category"></label>'
                '<label>Department<select name="dept">{d}</select></label>'
                '<label>Status<select name="status">{s}</select></label>'
                '<label>Owner<select name="owner">{o}</select></label>'
                '<label>Priority<select name="priority">{p}</select></label>'
                '<label>Type<select name="kind">{k}</select></label>'
                '<button class="btn btn-sm">Filter</button><a class="btn btn-ghost btn-sm" href="/tasks">Clear</a></form>',
                k=opts([("", "All")] + [(k, v[0]) for k, v in kinds.KINDS.items()], q.get("kind")),
                o=opts([("", "All"), ("none", "Unassigned")] + owners, q.get("owner")),
                q=q.get("q", ""), d=opts(dept_pairs(req, "All"), q.get("dept")),
                s=opts([("", "All")] + [(s, s) for s in STATUSES], q.get("status")),
                p=opts([("", "All")] + [(s, s) for s in PRIORITIES], q.get("priority")))
    new = H('<p class="right"><a class="btn btn-primary" href="/tasks/new">New task</a></p>') if (
        sec.is_manager(req.user) or sec.is_dept_manager(req.user)) else Safe("")
    body = J([new, filters, H('<p class="muted small">{} tasks</p>', total), task_table(rows, "No tasks match these filters.", req), pager])
    return page(req, "Tasks", body, "tasks")


def _task_form(req, task=None):
    t = task or {}
    get = lambda k, d="": (t[k] if task is not None and t[k] is not None else d)
    if sec.is_manager(req.user):
        dept_field = H('<label>Department<select name="department_id" required>{}</select></label>',
                       opts(dept_pairs(req, "Choose…"), get("department_id", "")))
    else:
        dept_field = H('<label>Department<input value="{}" disabled></label>', _user_dept_name(req))
    users = list(assignable(req))
    if task is not None and task["assignee_id"] and task["assignee_id"] not in [u["id"] for u in users]:
        users.append({"id": task["assignee_id"], "full_name": task["assignee"]})
    return H('<form method="post" class="card form">{csrf}'
             '<label>Title<input name="title" value="{title}" maxlength="300" required></label>'
             '<label>Description<textarea name="description" rows="3">{desc}</textarea></label>'
             '<label>Project<select name="project_id">{proj}</select></label>'
             '<label>Task type<select name="kind">{kind}</select><span class="help">Decides which details this task asks for.</span></label>'
             '<div class="form-row"><label>Category<input name="category" value="{cat}" maxlength="100"></label>{dept}'
             '<label>Owner<select name="assignee_id">{owner}</select></label></div>'
             '<div class="form-row"><label>Priority<select name="priority">{pri}</select></label>'
             '<label>Start date<input type="date" name="start_date" value="{start}"></label>'
             '<label>Deadline<input type="date" name="due_date" value="{due}"></label></div>'
             '<label class="check"><input type="checkbox" name="evidence_required" value="1"{ev}> Evidence file required before approval</label>'
             '<label class="check"><input type="checkbox" name="confidential" value="1"{conf}> Confidential attachments (owner, department head and managers only)</label>'
             '<label>Notes<textarea name="notes" rows="2">{notes}</textarea></label>'
             '{steps}<button class="btn btn-primary">Save</button></form>',
             kind=opts([(k, v[0]) for k, v in kinds.KINDS.items()], get("kind", "general")),
             proj=opts([(p["id"], p["name"]) for p in req.conn.execute("SELECT id,name FROM projects WHERE status<>'Archived' ORDER BY name")], get("project_id", req.session["project_id"] or "")),
             csrf=csrf(req), title=get("title"), desc=get("description"), cat=get("category", "General"), dept=dept_field,
             owner=opts(user_pairs(users), get("assignee_id", "")), pri=opts([(p, p) for p in PRIORITIES], get("priority", "Medium")),
             start=get("start_date"), due=get("due_date"),
             ev=Safe(" checked") if get("evidence_required", 0) else Safe(""),
             conf=Safe(" checked") if get("confidential", 0) else Safe(""), notes=get("notes"),
             steps=Safe("") if task is not None else H('<label>Implementation steps (one per line; leave blank for the task type\'s standard steps)<textarea name="steps" rows="5" '
                 'placeholder="Confirm requirements&#10;Set up&#10;Test&#10;Sign off"></textarea></label>'))


def _task_fields(req, existing=None):
    if sec.is_manager(req.user):
        dept = check_dept(req, opt_int(req.form.get("department_id")))
    elif existing is not None:
        dept = existing["department_id"]
    else:
        dept = req.user["department_id"]
    start, due = parse_date(req.form.get("start_date"), "Start date"), parse_date(req.form.get("due_date"), "Deadline")
    if start and due and due < start:
        raise HttpError(400, "The deadline cannot be before the start date.")
    priority = req.form.get("priority")
    if priority not in PRIORITIES:
        raise HttpError(400, "Choose a valid priority.")
    kind = req.form.get("kind", existing["kind"] if existing is not None else "general")
    if kind not in kinds.KINDS:
        raise HttpError(400, "Choose a valid task type.")
    project = opt_int(req.form.get("project_id"))
    if project is None:
        project = existing["project_id"] if existing is not None else (req.session["project_id"] or req.conn.execute("SELECT MIN(id) m FROM projects").fetchone()["m"])
    elif not req.conn.execute("SELECT 1 FROM projects WHERE id=?", (project,)).fetchone():
        raise HttpError(400, "Choose a valid project.")
    return dict(
        project_id=project,
        kind=kind,
        title=required(req, "title", "Title", 300), description=optional(req, "description"),
        category=(optional(req, "category", 100) or "General"), department_id=dept,
        assignee_id=check_assignee(req, opt_int(req.form.get("assignee_id")), existing["assignee_id"] if existing is not None else None),
        priority=priority, start_date=start, due_date=due,
        evidence_required=1 if req.form.get("evidence_required") else 0,
        confidential=1 if req.form.get("confidential") else 0, notes=optional(req, "notes"))


@route("GET", "/tasks/new")
def task_new_get(req):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    return page(req, "New task", _task_form(req), "tasks")


@route("POST", "/tasks/new")
def task_new_post(req):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    f = _task_fields(req)
    steps = [s.strip() for s in req.form.get("steps", "").splitlines() if s.strip()]
    steps = steps or TEMPLATES.get(f["kind"], [])
    if not steps:
        raise HttpError(400, "Add at least one implementation step; progress is calculated from them.")
    next_id = req.conn.execute("SELECT COALESCE(MAX(id),0)+1 n FROM tasks").fetchone()["n"]
    ts = db.now()
    cur = req.conn.execute(
        "INSERT INTO tasks(project_id,code,title,kind,description,category,department_id,assignee_id,priority,start_date,due_date,"
        "evidence_required,confidential,notes,source,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (f["project_id"], "{}-{:03d}".format(brand_settings(req).get("task_prefix", "T"), next_id), f["title"], f["kind"], f["description"], f["category"], f["department_id"], f["assignee_id"],
         f["priority"], f["start_date"], f["due_date"], f["evidence_required"], f["confidential"], f["notes"],
         "Created in tracker", req.user["id"], ts, ts))
    for i, title in enumerate(steps, 1):
        req.conn.execute("INSERT INTO steps(task_id,seq,title,assignee_id) VALUES(?,?,?,?)", (cur.lastrowid, i, title[:300], f["assignee_id"]))
    req.audit("task.created", "task", cur.lastrowid, f["title"])
    req.flash("Task created.")
    return redirect("/tasks/{}".format(cur.lastrowid))


@route("GET", r"/tasks/(\d+)/edit")
def task_edit_get(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_manage_task(req.user, task))
    return page(req, "Edit " + task["code"], _task_form(req, task), "tasks")


@route("POST", r"/tasks/(\d+)/edit")
def task_edit_post(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_manage_task(req.user, task))
    f = _task_fields(req, task)
    changed = ["{}: {!r} -> {!r}".format(k, task[k], v) for k, v in f.items() if task[k] != v]
    req.conn.execute(
        "UPDATE tasks SET project_id=?,kind=?,title=?,description=?,category=?,department_id=?,assignee_id=?,priority=?,start_date=?,due_date=?,"
        "evidence_required=?,confidential=?,notes=?,updated_at=? WHERE id=?",
        (f["project_id"], f["kind"], f["title"], f["description"], f["category"], f["department_id"], f["assignee_id"], f["priority"], f["start_date"],
         f["due_date"], f["evidence_required"], f["confidential"], f["notes"], db.now(), task["id"]))
    if f["assignee_id"] != task["assignee_id"]:
        # Steps that followed the old owner move with the task; steps given to someone else stay put.
        req.conn.execute("UPDATE steps SET assignee_id=? WHERE task_id=? AND done_at IS NULL AND (assignee_id IS ? OR assignee_id IS NULL)",
                         (f["assignee_id"], task["id"], task["assignee_id"]))
    if changed:
        req.audit("task.updated", "task", task["id"], "; ".join(changed)[:1000])
    req.flash("Task saved.")
    return redirect("/tasks/{}".format(task["id"]))


# ---------- task detail ----------

@route("GET", r"/tasks/(\d+)")
def task_detail(req, task_id):
    task = load_task(req, int(task_id))
    u, conn = req.user, req.conn
    can_work = sec.can_work_task(u, task)
    can_manage = sec.can_manage_task(u, task)
    locked = bool(task["approved_at"])
    steps = conn.execute(
        "SELECT s.*, us.full_name AS who, dn.full_name AS done_name, "
        "(SELECT COALESCE(SUM(hours),0) FROM time_logs l WHERE l.step_id=s.id) AS logged "
        "FROM steps s LEFT JOIN users us ON us.id=s.assignee_id LEFT JOIN users dn ON dn.id=s.done_by "
        "WHERE s.task_id=? ORDER BY s.seq, s.id", (task["id"],)).fetchall()
    step_people = list(assignable(req)) if can_manage else []

    def step_row(s):
        can_step = sec.can_work_step(u, task, s) and not locked
        action = Safe("")
        if can_step and s["done_at"]:
            action = H('<form method="post" action="/steps/{id}/toggle" class="inline">{c}<button class="btn btn-ghost btn-sm">Undo</button></form>', id=s["id"], c=csrf(req))
        elif can_step:
            action = H('<form method="post" action="/steps/{id}/toggle" class="inline step-done">{c}'
                       '<input class="hours" type="number" name="hours" step="0.25" min="0.25" max="24" placeholder="Hours" aria-label="Hours spent on this step">'
                       '<button class="btn btn-done btn-sm">✓ Mark done</button></form>', id=s["id"], c=csrf(req))
        edit = Safe("")
        if can_work and not locked:
            pairs = user_pairs(step_people)
            if s["assignee_id"] and s["assignee_id"] not in [p[0] for p in pairs]:
                pairs.append((s["assignee_id"], s["who"]))
            who = H('<label>Assigned to<select name="assignee_id">{}</select></label>', opts(pairs, s["assignee_id"] or "")) if can_manage else Safe("")
            remove = H('<form method="post" action="/steps/{id}/delete" class="inline" data-confirm="Remove this step?">{c}<button class="btn btn-ghost btn-sm danger">Remove step</button></form>', id=s["id"], c=csrf(req)) if can_manage else Safe("")
            edit = H('<details class="step-edit"><summary>Edit</summary><form method="post" action="/steps/{id}/update" class="form-row">{c}'
                     '<label>Step<input name="title" value="{t}" required maxlength="300"></label>'
                     '<label>Estimated hours<input type="number" name="est_hours" step="0.25" min="0.25" max="1000" value="{e}"></label>{who}'
                     '<button class="btn btn-sm">Save</button></form>{remove}</details>',
                     id=s["id"], c=csrf(req), t=s["title"], e="" if s["est_hours"] is None else "{:g}".format(s["est_hours"]), who=who, remove=remove)
        done_line = H(' · done {} by {}', fmt_date(s["done_at"]), s["done_name"]) if s["done_at"] else Safe("")
        return H('<li class="step{cls}"><span class="tick" aria-hidden="true">{tick}</span><div class="step-body">'
                 '<div class="step-title">{title}{state}</div><div class="muted small">{who} · est {est} · actual {act}{done}</div>{edit}</div>'
                 '<div class="step-act">{action}</div></li>',
                 cls=" is-done" if s["done_at"] else "", tick="✓" if s["done_at"] else "", title=s["title"],
                 state=Safe(' <span class="sr">(done)</span>') if s["done_at"] else Safe(""),
                 who=s["who"] or "Unassigned", est=hrs(s["est_hours"]), act=hrs(s["logged"]), done=done_line, edit=edit, action=action)

    add_step = H('<form method="post" action="/tasks/{id}/steps" class="form-row add-step">{c}<label>Add a step<input name="title" required maxlength="300"></label>'
                 '<label>Estimated hours<input type="number" name="est_hours" step="0.25" min="0.25" max="1000"></label><button class="btn btn-sm">Add</button></form>',
                 id=task["id"], c=csrf(req)) if (can_work and not locked) else Safe("")
    steps_card = H('<section class="card"><h2>Implementation steps ({d}/{n})</h2><ol class="steps">{rows}</ol>{add}</section>',
                   d=task["done_steps"], n=task["total_steps"], rows=J(step_row(s) for s in steps), add=add_step)

    # Approval panel
    blockers = _submit_blockers(conn, task)
    wf = Safe("")
    if locked:
        approver = conn.execute("SELECT full_name FROM users WHERE id=?", (task["approved_by"],)).fetchone()
        reopen = H('<form method="post" action="/tasks/{id}/reopen" class="form" data-confirm="Reopen this approved task?">{c}<label>Reason for reopening<input name="reason" required maxlength="500"></label><button class="btn btn-sm">Reopen</button></form>', id=task["id"], c=csrf(req)) if can_manage else Safe("")
        wf = H('<section class="card wf-done"><h2>✓ Completed</h2><p>Approved by {} on {}.</p>{}</section>', approver["full_name"] if approver else "—", fmt_date(task["approved_at"]), reopen)
    elif task["submitted_at"]:
        if sec.can_approve_task(u, task):
            wf = H('<section class="card wf-wait"><h2>Approval needed</h2><p>Submitted {when}. Review the steps and evidence.</p>'
                   '<form method="post" action="/tasks/{id}/approve">{c}<button class="btn btn-done">✓ Approve and complete</button></form>'
                   '<form method="post" action="/tasks/{id}/reject" class="form">{c}<label>Or send back, with a reason<input name="reason" required maxlength="500"></label><button class="btn btn-sm">Send back</button></form></section>',
                   when=fmt_date(task["submitted_at"]), id=task["id"], c=csrf(req))
        else:
            wf = H('<section class="card wf-wait"><h2>Awaiting approval</h2><p>Submitted {}. A department head or project manager who did not submit it must approve.</p></section>', fmt_date(task["submitted_at"]))
    elif can_work:
        if blockers:
            wf = H('<section class="card"><h2>Submit for approval</h2><p class="muted">Still needed:</p><ul class="plain">{}</ul></section>', J(H('<li>{}</li>', b) for b in blockers))
        else:
            wf = H('<section class="card wf-wait"><h2>Ready for approval</h2><p>All steps are done.</p><form method="post" action="/tasks/{id}/submit">{c}<button class="btn btn-primary">Submit for approval</button></form></section>', id=task["id"], c=csrf(req))

    # Type-specific details
    if not kinds.fields_for(task["kind"]):
        details_card = H('<section class="card muted small">This task has no type-specific details. {}</section>',
                         H('<a href="/tasks/{}/edit">Choose a task type</a> to add them.', task["id"]) if can_manage else Safe(""))
    elif sec.can_view_attachments(u, task):
        details_card = details_panel(req, "task", task["id"], task["kind"], "/tasks/{}/details".format(task["id"]), can_work and not locked)
    else:
        details_card = H('<section class="card"><h2>Details</h2><p class="muted">Details on this task are confidential.</p></section>')

    if sec.can_view_attachments(u, task) and any(f["key"] == "secret_ref" for f in kinds.fields_for(task["kind"])):
        details_card = J([details_card, vault_panel(req, "task", task["id"], can_work and not locked)])

    details_card = J([details_card, time_panel(req, task)])

    # Pendency
    pend = conn.execute(
        "SELECT p.*, d.name AS dept, u.full_name AS person, r.full_name AS raiser, v.name AS vendor, CAST(julianday('now','localtime')-julianday(p.raised_at) AS INTEGER) AS age "
        "FROM pendencies p LEFT JOIN vm_vendors v ON v.id=p.pending_vendor_id JOIN departments d ON d.id=p.pending_dept_id LEFT JOIN users u ON u.id=p.pending_user_id JOIN users r ON r.id=p.raised_by "
        "WHERE p.task_id=? ORDER BY p.resolved_at IS NOT NULL, p.raised_at DESC", (task["id"],)).fetchall()

    def pend_row(p):
        resolve = Safe("")
        if not p["resolved_at"] and _can_resolve(u, task, p):
            resolve = H('<form method="post" action="/pendency/{id}/resolve" class="form-row">{c}<label>Resolution<input name="resolution" required maxlength="500"></label><button class="btn btn-sm">Resolve</button></form>', id=p["id"], c=csrf(req))
        head = H('<b>Pending with {} {} {}</b>', p["dept"], H('· {}', p["person"]) if p["person"] else Safe(""), H('· vendor: {}', p["vendor"]) if p["vendor"] else Safe(""))
        state = (H('<span class="badge st-done">✓ Resolved {}</span> {}', fmt_date(p["resolved_at"]), p["resolution"]) if p["resolved_at"]
                 else (H('<span class="badge st-block">■ Blocking · {} d</span>', p["age"]) if p["is_blocking"] else H('<span class="badge st-new">Open · {} d</span>', p["age"])))
        return H('<li class="pend">{head}<div>{reason}</div><div class="muted small">Raised by {r} · due {due}</div><div>{state}</div>{resolve}</li>',
                 head=head, reason=p["reason"], r=p["raiser"], due=fmt_date(p["due_date"]), state=state, resolve=resolve)

    active_users = conn.execute("SELECT id,full_name FROM users WHERE is_active=1 ORDER BY full_name").fetchall()
    raise_form = H('<details class="raise"{open}><summary>Raise a pendency</summary><form method="post" action="/tasks/{id}/pendency" class="form">{c}'
                   '<div class="form-row"><label>Pending with department<select name="pending_dept_id" required>{d}</select></label>'
                   '<label>Person (optional)<select name="pending_user_id">{p}</select></label>'
                   '<label>External vendor (optional)<select name="pending_vendor_id">{v}</select></label>'
                   '<label>Needed by<input type="date" name="due_date"></label></div>'
                   '<label>What is needed, and why<textarea name="reason" rows="2" required maxlength="1000"></textarea></label>'
                   '<label class="check"><input type="checkbox" name="is_blocking" value="1" checked> This blocks the task</label>'
                   '<button class="btn btn-sm">Raise pendency</button></form></details>',
                   open=Safe("") if pend else Safe(" open"), id=task["id"], c=csrf(req), d=opts(dept_pairs(req, "Choose…")),
                   p=opts(user_pairs(active_users, "Anyone in department")),
                   v=opts([("", "None")] + [(x["id"], x["name"]) for x in conn.execute("SELECT id,name FROM vm_vendors ORDER BY name")])) if not locked else Safe("")
    pend_card = H('<section class="card"><h2>Pendency</h2><ul class="plain">{}</ul>{}</section>', J(pend_row(p) for p in pend), raise_form)

    # Time
    logs = conn.execute("SELECT l.*, u.full_name who, s.title step FROM time_logs l JOIN users u ON u.id=l.user_id LEFT JOIN steps s ON s.id=l.step_id "
                        "WHERE l.task_id=? ORDER BY l.log_date DESC, l.id DESC LIMIT 30", (task["id"],)).fetchall()
    log_rows = J(H('<tr><td class="nowrap">{}</td><td>{}</td><td class="tl">{}</td><td class="num">{}</td></tr>', fmt_date(l["log_date"]), l["who"], l["note"] or l["step"] or "", hrs(l["hours"])) for l in logs)
    log_form = H('<form method="post" action="/tasks/{id}/time" class="form-row">{c}<label>Date<input type="date" name="log_date" value="{today}" max="{today}" required></label>'
                 '<label>Hours<input type="number" name="hours" step="0.25" min="0.25" max="24" required></label>'
                 '<label>Step<select name="step_id">{s}</select></label><label>Note<input name="note" maxlength="300"></label><button class="btn btn-sm">Log time</button></form>',
                 id=task["id"], c=csrf(req), today=date.today().isoformat(),
                 s=opts([("", "General")] + [(s["id"], s["title"][:50]) for s in steps])) if ((can_work or any(s["assignee_id"] == u["id"] for s in steps)) and not locked) else Safe("")
    time_card = H('<section class="card"><h2>Time taken</h2>{f}{t}</section>', f=log_form,
                  t=H('<div class="table-wrap"><table><tbody>{}</tbody></table></div>', log_rows) if logs else H('<p class="empty">No time logged yet.</p>'))

    # Attachments
    if sec.can_view_attachments(u, task):
        files = conn.execute("SELECT a.*, u.full_name who FROM attachments a JOIN users u ON u.id=a.user_id WHERE a.task_id=? ORDER BY a.id DESC", (task["id"],)).fetchall()
        file_rows = J(H('<li><a href="/attachments/{id}">{n}</a> <span class="muted small">{size} KB · {who} · {when}</span>{rm}</li>', id=a["id"], n=a["orig_name"],
                        size=max(1, a["size"] // 1024), who=a["who"], when=fmt_date(a["created_at"]),
                        rm=H(' <form method="post" action="/attachments/{id}/delete" class="inline" data-confirm="Delete this file?">{c}<button class="linkish danger">Delete</button></form>', id=a["id"], c=csrf(req))
                        if (not locked and (can_manage or a["user_id"] == u["id"])) else Safe("")) for a in files)
        upload = H('<form method="post" action="/tasks/{id}/attach" enctype="multipart/form-data" class="form-row">{c}<label>Add evidence (PDF, image, Office, CSV; up to 15 MB)'
                   '<input type="file" name="file" required accept=".pdf,.png,.jpg,.jpeg,.xlsx,.docx,.csv,.txt"></label><button class="btn btn-sm">Upload</button></form>',
                   id=task["id"], c=csrf(req)) if ((can_work or any(s["assignee_id"] == u["id"] for s in steps)) and not locked) else Safe("")
        files_card = H('<section class="card"><h2>Evidence{r}</h2>{conf}<ul class="plain">{f}</ul>{up}</section>',
                       r=" (required)" if task["evidence_required"] else "",
                       conf=H('<p class="tag">Confidential: visible to the owner, department head and managers only</p>') if task["confidential"] else Safe(""),
                       f=file_rows, up=upload)
    else:
        files_card = H('<section class="card"><h2>Evidence</h2><p class="muted">Files on this task are confidential.</p></section>')

    # Dependencies
    deps = conn.execute("SELECT t.id,t.code,t.title,t.status FROM task_deps x JOIN task_v t ON t.id=x.depends_on_id WHERE x.task_id=?", (task["id"],)).fetchall()
    dep_rows = J(H('<li>{st} <a href="/tasks/{id}">{code} · {t}</a>{rm}</li>', st=badge(d["status"]), id=d["id"], code=d["code"], t=d["title"],
                   rm=H(' <form method="post" action="/tasks/{id}/deps/{dep}/delete" class="inline">{c}<button class="linkish danger">Remove</button></form>', id=task["id"], dep=d["id"], c=csrf(req)) if (can_manage and not locked) else Safe("")) for d in deps)
    dep_form = H('<form method="post" action="/tasks/{id}/deps" class="form-row">{c}<label>Depends on task ID<input name="code" placeholder="Task ID" required maxlength="20"></label><button class="btn btn-sm">Add</button></form>', id=task["id"], c=csrf(req)) if (can_manage and not locked) else Safe("")
    deps_card = H('<section class="card"><h2>Depends on</h2>{}{}</section>', H('<ul class="plain">{}</ul>', dep_rows) if deps else H('<p class="empty">No dependencies.</p>'), dep_form)

    # Comments and history
    comments = conn.execute("SELECT c.*, u.full_name who FROM comments c JOIN users u ON u.id=c.user_id WHERE c.task_id=? ORDER BY c.id DESC LIMIT 50", (task["id"],)).fetchall()
    com_rows = J(H('<li><b>{}</b> <span class="muted small">{}</span><div class="prewrap">{}</div></li>', c["who"], c["created_at"][:16], c["body"]) for c in comments)
    comment_card = H('<section class="card"><h2>Comments</h2><form method="post" action="/tasks/{id}/comment" class="form">{c}<textarea name="body" rows="2" required maxlength="2000" aria-label="Comment"></textarea>'
                     '<p class="muted small">Never paste passwords or API keys here. Saving is refused if something looks like one.</p><button class="btn btn-sm">Comment</button></form><ul class="plain comments">{r}</ul></section>',
                     id=task["id"], c=csrf(req), r=com_rows)
    history = conn.execute("SELECT at,username,action FROM audit_log WHERE entity='task' AND entity_id=? ORDER BY id DESC LIMIT 15", (task["id"],)).fetchall()
    hist_card = H('<section class="card"><h2>History</h2><ul class="plain small">{}</ul></section>', J(H('<li>{} · {} · {}</li>', h["at"][:16], h["username"] or "system", h["action"]) for h in history)) if history else Safe("")

    # Summary
    elapsed = "—"
    if task["actual_start"]:
        end = (task["approved_at"] or date.today().isoformat())[:10]
        days = (date.fromisoformat(end) - date.fromisoformat(task["actual_start"][:10])).days + 1
        elapsed = "{} day{}".format(days, "" if days == 1 else "s")
    edit = H('<a class="btn btn-ghost btn-sm" href="/tasks/{}/edit">Edit task</a>', task["id"]) if can_manage else Safe("")
    summary = H('<section class="card task-head {cls}"><div class="task-top"><div>{status} <span class="badge pri-{pri}">{pri_label} priority</span> {conf}</div>{edit}</div>{bar}'
                '<dl class="kv grid-kv"><dt>Project</dt><dd>{proj}</dd><dt>Type</dt><dd>{kind}</dd><dt>Department</dt><dd><a href="/departments/{did}">{dept}</a></dd><dt>Owner</dt><dd>{owner}</dd>'
                '<dt>Category</dt><dd>{cat}</dd><dt>Environment</dt><dd>{env}</dd><dt>Start</dt><dd>{start}</dd><dt>Deadline</dt><dd class="{late}">{due}</dd>'
                '<dt>Estimated</dt><dd>{est}{partial}</dd><dt>Actual</dt><dd>{act}</dd><dt>Elapsed</dt><dd>{elapsed}</dd><dt>Source</dt><dd>{src}</dd></dl>{desc}{notes}</section>',
                cls="head-done" if task["status"] == "Completed" else "", status=badge(task["status"]), pri=task["priority"].lower(), pri_label=task["priority"],
                conf=Safe('<span class="tag">Confidential</span>') if task["confidential"] else Safe(""), edit=edit, bar=bar(task["progress"], task["status"]),
                proj=task["project"] or "—", kind=kinds.KINDS.get(task["kind"], kinds.KINDS["general"])[0], did=task["department_id"], dept=task["department"], owner=task["assignee"] or "Unassigned", cat=task["category"], env=task["environment"] or "—",
                start=fmt_date(task["start_date"]), due=fmt_date(task["due_date"]), late="late" if task["overdue"] else "",
                est=hrs(task["est_hours"]) if task["unestimated_steps"] < task["total_steps"] else "Not estimated",
                partial=" ({} steps unestimated)".format(task["unestimated_steps"]) if 0 < task["unestimated_steps"] < task["total_steps"] else "",
                act=hrs(task["actual_hours"]), elapsed=elapsed, src=task["source"] or "—",
                desc=H('<p class="prewrap">{}</p>', task["description"]) if task["description"] else Safe(""),
                notes=H('<p class="note"><b>Note:</b> {}</p>', task["notes"]) if task["notes"] else Safe(""))
    linked_vendors = conn.execute("SELECT v.id,v.name FROM task_vendors x JOIN vm_vendors v ON v.id=x.vendor_id WHERE x.task_id=? ORDER BY v.name", (task["id"],)).fetchall()
    all_vendors = conn.execute("SELECT id,name FROM vm_vendors ORDER BY name").fetchall()
    vendor_rows = J(H('<li>{n}{rm}</li>', n=H('<a href="/vendors/{}">{}</a>', x["id"], x["name"]) if _can_vendors(u) else x["name"],
                      rm=H(' <form method="post" action="/tasks/{}/vendors/{}/delete" class="inline">{}<button class="linkish danger">Remove</button></form>', task["id"], x["id"], csrf(req)) if (can_work and not locked) else Safe("")) for x in linked_vendors)
    vendor_add = H('<form method="post" action="/tasks/{id}/vendors" class="form-row">{c}<label>Link a vendor<select name="vendor_id" required>{o}</select></label><button class="btn btn-sm">Add</button></form>', id=task["id"], c=csrf(req), o=opts([("", "Choose…")] + [(x["id"], x["name"]) for x in all_vendors])) if (can_work and not locked) else Safe("")
    vendors_card = H('<section class="card"><h2>Vendors involved</h2>{}{}</section>', H('<ul class="plain">{}</ul>', vendor_rows) if linked_vendors else H('<p class="empty">No vendors linked.</p>'), vendor_add)
    body = H('{s}{w}{dc}<div class="cols"><div>{st}{p}{t}</div><div>{f}{vc}{d}{c}{h}</div></div>', s=summary, w=wf, dc=details_card, vc=vendors_card, st=steps_card, p=pend_card, t=time_card, f=files_card, d=deps_card, c=comment_card, h=hist_card)
    return page(req, task["code"] + " · " + task["title"], body, "tasks")


def load_details(conn, entity, entity_id):
    return {r["field"]: r["value"] for r in conn.execute("SELECT field,value FROM details WHERE entity=? AND entity_id=?", (entity, entity_id))}


def details_panel(req, entity, entity_id, kind, action, editable):
    fields = kinds.fields_for(kind, entity)
    values = load_details(req.conn, entity, entity_id)
    missing = kinds.missing_required(fields, values)
    needed = len([f for f in fields if f["req"]])
    state = (H('<span class="badge st-done">✓ All required details added</span>') if not missing
             else H('<span class="badge st-wait">{} of {} required still missing</span>', len(missing), needed))
    title = H('<h2>{} details</h2><p>{}</p>', kinds.KINDS[kind][0], state)
    if not editable:
        def shown(f):
            v = values.get(f["key"])
            if v and f["type"] == "url":
                return H('<a href="{v}" rel="noopener noreferrer" target="_blank">{v}</a>', v=v)
            return v or "—"
        rows = J(H('<div><dt>{}</dt><dd>{}</dd></div>', f["label"], shown(f)) for f in fields)
        return H('<section class="card">{}<dl class="detail-grid">{}</dl></section>', title, rows)

    def control(f):
        name, v = "d_" + f["key"], values.get(f["key"], "")
        if f["type"] == "select":
            return H('<select name="{}">{}</select>', name, opts([("", "Choose…")] + [(o, o) for o in f["options"]], v))
        html_type = {"url": "url", "date": "date"}.get(f["type"], "text")
        return H('<input type="{}" name="{}" value="{}" maxlength="500" autocomplete="off">', html_type, name, v)
    inputs = J(H('<label>{l}{r}{c}<span class="help">{h}</span></label>', l=f["label"],
                 r=Safe(' <span class="req" title="Required before approval">* required</span>') if f["req"] else Safe(""),
                 c=control(f), h=f["help"]) for f in fields)
    return H('<section class="card">{t}<form method="post" action="{a}">{c}<div class="detail-grid">{i}</div>'
             '<button class="btn btn-primary btn-sm">Save details</button> '
             '<span class="muted small">You can save part-way. Required details must be complete before approval.</span></form></section>',
             t=title, a=action, c=csrf(req), i=inputs)


def save_details(req, entity, entity_id, kind):
    fields = kinds.fields_for(kind, entity)
    old = load_details(req.conn, entity, entity_id)
    changed = []
    for f in fields:
        value = req.form.get("d_" + f["key"], "")
        if value:
            problem = kinds.field_problem(f, value)
            if problem:
                raise HttpError(400, problem)
        if value == old.get(f["key"], ""):
            continue
        changed.append("{}: {!r} -> {!r}".format(f["key"], old.get(f["key"], ""), value))
        if value:
            req.conn.execute("INSERT INTO details VALUES(?,?,?,?,?,?) ON CONFLICT(entity,entity_id,field) DO UPDATE SET "
                             "value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                             (entity, entity_id, f["key"], value, req.user["id"], db.now()))
        else:
            req.conn.execute("DELETE FROM details WHERE entity=? AND entity_id=? AND field=?", (entity, entity_id, f["key"]))
    if changed:
        req.audit("details.updated", entity, entity_id, "; ".join(changed)[:1000])
    return bool(changed)


SECRET_NAMES = ["API key", "Client ID", "Client secret", "Username", "Password", "Access token", "Other"]
SECRET_ENVS = ["UAT", "Pre-Prod", "Prod"]


def _secure_transport(req):
    return webserver.TLS_ENABLED or req.ip in ("127.0.0.1", "::1")


def vault_panel(req, entity, entity_id, editable):
    rows = req.conn.execute("SELECT s.*, u.full_name who FROM secrets s JOIN users u ON u.id=s.updated_by WHERE s.entity=? AND s.entity_id=? ORDER BY s.env, s.name",
                            (entity, entity_id)).fetchall()
    if not req.user["perm_vault"] or req.user["username"] == db.SUPPORT_USER:
        return H('<section class="card vault"><h2>Encrypted keys</h2><p class="muted">{} stored. Viewing them needs separate permission from your administrator.</p></section>',
                 "{} key{}".format(len(rows), "" if len(rows) == 1 else "s"))
    if not _secure_transport(req):
        return H('<section class="card vault"><h2>Encrypted keys</h2><p class="flash flash-warn">Keys are unavailable because this connection is not using HTTPS.</p></section>')
    trs = J(H('<tr><td>{env}</td><td>{name}</td><td class="nowrap">••••••••</td><td class="small">{who}<div class="muted">{when}</div></td><td>'
              '<form method="post" action="/secrets/{id}/reveal" class="inline">{c}<input type="password" name="current_password" placeholder="Your password" aria-label="Your password" autocomplete="off" required><button class="btn btn-sm">Reveal</button></form>{rm}</td></tr>',
              env=s["env"], name=s["name"], who=s["who"], when=s["updated_at"][:16], id=s["id"], c=csrf(req),
              rm=H(' <form method="post" action="/secrets/{id}/delete" class="inline" data-confirm="Permanently delete this key? It cannot be recovered.">{c}<button class="btn btn-ghost btn-sm danger">Delete</button></form>', id=s["id"], c=csrf(req)) if editable else Safe("")) for s in rows)
    table = H('<div class="table-wrap"><table><thead><tr><th>Environment</th><th>Key</th><th>Value</th><th>Last changed by</th><th></th></tr></thead><tbody>{}</tbody></table></div>', trs) if rows else H('<p class="empty">No keys stored yet.</p>')
    form = H('<form method="post" action="/secrets/{e}/{i}" class="form-row">{c}<label>Environment<select name="env">{ev}</select></label><label>Key<select name="name">{nm}</select></label>'
             '<label>Value<input type="password" name="secret_value" required maxlength="4000" autocomplete="new-password"></label><button class="btn btn-primary btn-sm">Encrypt and save</button></form>'
             '<p class="muted small">Saving the same environment and key replaces the old value permanently.</p>',
             e=entity, i=entity_id, c=csrf(req), ev=opts([(x, x) for x in SECRET_ENVS]), nm=opts([(x, x) for x in SECRET_NAMES])) if editable else Safe("")
    return H('<section class="card vault"><h2>Encrypted keys</h2><p class="muted small">Encrypted with AES-256. Revealing a key needs your password and is recorded in the audit log.</p>{}{}</section>', table, form)


def _vault_access(req, entity, entity_id, edit=False):
    """Vault permission alone is not enough: the user must also be able to reach the record itself."""
    require(req.user["username"] != db.SUPPORT_USER, "Platform support cannot use encrypted keys.")
    require(req.user["perm_vault"], "Encrypted keys need separate permission from your administrator.")
    require(_secure_transport(req), "Encrypted keys are unavailable because this connection is not using HTTPS.")
    if entity == "task":
        task = load_task(req, entity_id)
        if not sec.can_view_attachments(req.user, task):
            raise HttpError(404, "Not found.")
        if edit:
            require(sec.can_work_task(req.user, task))
            require_unlocked(task)
        return "/tasks/{}".format(entity_id)
    require(_can_edit_apis(req) if edit else _can_apis(req))
    return "/apis/{}".format(entity_id)


def _load_secret(req, sid):
    s = req.conn.execute("SELECT * FROM secrets WHERE id=?", (sid,)).fetchone()
    if s is None:
        raise HttpError(404, "Not found.")
    return s


def _vault_call(fn, *args):
    try:
        return fn(*args)
    except vault.VaultError as e:
        raise HttpError(503, str(e))


@route("POST", r"/secrets/(task|api)/(\d+)")
def secret_save(req, entity, entity_id):
    entity_id = int(entity_id)
    back = _vault_access(req, entity, entity_id, edit=True)
    if entity == "api" and not req.conn.execute("SELECT 1 FROM apis WHERE id=?", (entity_id,)).fetchone():
        raise HttpError(404, "Not found.")
    env, name, value = req.form.get("env"), req.form.get("name"), req.form.get("secret_value", "").strip()
    if env not in SECRET_ENVS or name not in SECRET_NAMES:
        raise HttpError(400, "Choose a valid environment and key.")
    if not value or len(value) > 4000:
        raise HttpError(400, "Enter a value of up to 4000 characters.")
    nonce, cipher = _vault_call(vault.encrypt, entity, entity_id, env, name, value)
    req.conn.execute("INSERT INTO secrets(entity,entity_id,env,name,nonce,ciphertext,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(entity,entity_id,env,name) DO UPDATE SET nonce=excluded.nonce, ciphertext=excluded.ciphertext, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                     (entity, entity_id, env, name, nonce, cipher, req.user["id"], db.now()))
    req.conn.execute("INSERT OR IGNORE INTO details VALUES(?,?,'secret_ref','tracker-vault',?,?)", (entity, entity_id, req.user["id"], db.now()))
    req.audit("secret.saved", entity, entity_id, "{} {}".format(env, name))
    req.flash("{} {} encrypted and saved.".format(env, name))
    return redirect(back)


@route("POST", r"/secrets/(\d+)/reveal")
def secret_reveal(req, sid):
    s = _load_secret(req, int(sid))
    back = _vault_access(req, s["entity"], s["entity_id"])
    user, _ = sec.check_login(req.conn, req.user["username"], req.form.get("current_password", "")[:200])
    label = "{} {}".format(s["env"], s["name"])
    if user is None:
        req.audit("secret.reveal_denied", s["entity"], s["entity_id"], label)
        locked = req.conn.execute("SELECT locked_until FROM users WHERE id=?", (req.user["id"],)).fetchone()["locked_until"]
        if locked and locked > db.now():
            # Repeated wrong passwords may mean someone else is at this session, so end it.
            sec.revoke_user_sessions(req.conn, req.user["id"])
            req.new_cookie = ""
            req.session = None
            return redirect("/login")
        req.flash("Incorrect password. The key was not revealed.", "err")
        return redirect(back)
    value = _vault_call(vault.decrypt, s["entity"], s["entity_id"], s["env"], s["name"], s["nonce"], s["ciphertext"])
    req.audit("secret.revealed", s["entity"], s["entity_id"], label)
    body = H('<div class="card"><p>Shown once. Copy it now and do not paste it into chats or email.</p><p><code class="secret">{v}</code></p><p><a class="btn btn-primary" href="{b}">Done</a></p></div>', v=value, b=back)
    return page(req, label, body)


@route("POST", r"/secrets/(\d+)/delete")
def secret_delete(req, sid):
    s = _load_secret(req, int(sid))
    back = _vault_access(req, s["entity"], s["entity_id"], edit=True)
    req.conn.execute("DELETE FROM secrets WHERE id=?", (s["id"],))
    if not req.conn.execute("SELECT 1 FROM secrets WHERE entity=? AND entity_id=?", (s["entity"], s["entity_id"])).fetchone():
        req.conn.execute("DELETE FROM details WHERE entity=? AND entity_id=? AND field='secret_ref' AND value='tracker-vault'", (s["entity"], s["entity_id"]))
    req.audit("secret.deleted", s["entity"], s["entity_id"], "{} {}".format(s["env"], s["name"]))
    req.flash("Key deleted.")
    return redirect(back)


@route("POST", r"/tasks/(\d+)/details")
def task_details_save(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_work_task(req.user, task) and sec.can_view_attachments(req.user, task))
    require_unlocked(task)
    save_details(req, "task", task["id"], task["kind"])
    req.flash("Details saved.")
    return redirect("/tasks/{}".format(task["id"]))


def _submit_blockers(conn, task):
    out = []
    remaining = task["total_steps"] - task["done_steps"]
    missing = kinds.missing_required(kinds.fields_for(task["kind"]), load_details(conn, "task", task["id"]))
    if missing:
        out.append("Required details missing: " + ", ".join(missing) + ".")
    if task["total_steps"] == 0:
        out.append("Add at least one implementation step.")
    elif remaining:
        out.append("{} of {} steps still open.".format(remaining, task["total_steps"]))
    if task["blocking_pend"]:
        out.append("{} blocking pendency still open.".format(task["blocking_pend"]))
    if task["evidence_required"] and not conn.execute("SELECT 1 FROM attachments WHERE task_id=?", (task["id"],)).fetchone():
        out.append("An evidence file is required.")
    unmet = conn.execute("SELECT t.code FROM task_deps x JOIN tasks t ON t.id=x.depends_on_id WHERE x.task_id=? AND t.approved_at IS NULL", (task["id"],)).fetchall()
    if unmet:
        out.append("Depends on unfinished tasks: " + ", ".join(r["code"] for r in unmet))
    return out


def _can_resolve(user, task, p):
    if sec.can_manage_task(user, task) or user["id"] in (p["pending_user_id"], p["raised_by"], task["assignee_id"]):
        return True
    return sec.is_dept_manager(user) and p["pending_dept_id"] == user["department_id"]


# ---------- step and time actions ----------

def _load_step(req, step_id):
    step = req.conn.execute("SELECT * FROM steps WHERE id=?", (step_id,)).fetchone()
    if step is None:
        raise HttpError(404, "Step not found.")
    return step, load_task(req, step["task_id"])


@route("POST", r"/steps/(\d+)/toggle")
def step_toggle(req, step_id):
    step, task = _load_step(req, int(step_id))
    require(sec.can_work_step(req.user, task, step))
    require_unlocked(task)
    if step["done_at"]:
        req.conn.execute("UPDATE steps SET done_at=NULL, done_by=NULL WHERE id=?", (step["id"],))
        if task["submitted_at"]:
            req.conn.execute("UPDATE tasks SET submitted_at=NULL, submitted_by=NULL WHERE id=?", (task["id"],))
        req.audit("step.reopened", "task", task["id"], step["title"])
    else:
        hours = parse_hours(req.form.get("hours"))
        req.conn.execute("UPDATE steps SET done_at=?, done_by=? WHERE id=?", (db.now(), req.user["id"], step["id"]))
        if hours:
            req.conn.execute("INSERT INTO time_logs(task_id,step_id,user_id,log_date,hours,created_at) VALUES(?,?,?,?,?,?)",
                             (task["id"], step["id"], req.user["id"], date.today().isoformat(), hours, db.now()))
        _mark_started(req, task)
        req.audit("step.done", "task", task["id"], step["title"])
        done = req.conn.execute("SELECT done_steps,total_steps,progress FROM task_v WHERE id=?", (task["id"],)).fetchone()
        if done["done_steps"] == done["total_steps"]:
            req.flash("All steps are done (100%). Submit the task for approval to mark it completed.")
        else:
            req.flash("Step done. Task is now {}% complete.".format(done["progress"]))
    _touch(req, task["id"])
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/steps")
def step_add(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_work_task(req.user, task))
    require_unlocked(task)
    seq = req.conn.execute("SELECT COALESCE(MAX(seq),0)+1 n FROM steps WHERE task_id=?", (task["id"],)).fetchone()["n"]
    req.conn.execute("INSERT INTO steps(task_id,seq,title,assignee_id,est_hours) VALUES(?,?,?,?,?)",
                     (task["id"], seq, required(req, "title", "Step", 300), task["assignee_id"], parse_hours(req.form.get("est_hours"), "Estimated hours", 1000)))
    # A new open step means the task can no longer be awaiting approval.
    req.conn.execute("UPDATE tasks SET submitted_at=NULL, submitted_by=NULL WHERE id=?", (task["id"],))
    req.audit("step.added", "task", task["id"], req.form.get("title"))
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/steps/(\d+)/update")
def step_update(req, step_id):
    step, task = _load_step(req, int(step_id))
    require(sec.can_work_task(req.user, task))
    require_unlocked(task)
    assignee = step["assignee_id"]
    if sec.can_manage_task(req.user, task) and "assignee_id" in req.form:
        assignee = check_assignee(req, opt_int(req.form.get("assignee_id")), step["assignee_id"])
    est = parse_hours(req.form.get("est_hours"), "Estimated hours", 1000)
    req.conn.execute("UPDATE steps SET title=?, est_hours=?, assignee_id=? WHERE id=?",
                     (required(req, "title", "Step", 300), est, assignee, step["id"]))
    req.audit("step.updated", "task", task["id"], "{}: est {} -> {}, assignee {} -> {}".format(step["title"], step["est_hours"], est, step["assignee_id"], assignee))
    _touch(req, task["id"])
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/steps/(\d+)/delete")
def step_delete(req, step_id):
    step, task = _load_step(req, int(step_id))
    require(sec.can_manage_task(req.user, task))
    require_unlocked(task)
    req.conn.execute("DELETE FROM steps WHERE id=?", (step["id"],))
    req.audit("step.removed", "task", task["id"], step["title"])
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/time")
def time_add(req, task_id):
    task = load_task(req, int(task_id))
    step_id = opt_int(req.form.get("step_id"))
    steps = req.conn.execute("SELECT * FROM steps WHERE task_id=?", (task["id"],)).fetchall()
    require(sec.can_work_task(req.user, task) or any(s["assignee_id"] == req.user["id"] for s in steps))
    require_unlocked(task)
    if step_id is not None and step_id not in [s["id"] for s in steps]:
        raise HttpError(400, "That step is not part of this task.")
    log_date = parse_date(req.form.get("log_date"), "Date") or date.today().isoformat()
    if log_date > date.today().isoformat():
        raise HttpError(400, "Time cannot be logged for a future date.")
    hours = parse_hours(req.form.get("hours"), required=True)
    req.conn.execute("INSERT INTO time_logs(task_id,step_id,user_id,log_date,hours,note,created_at) VALUES(?,?,?,?,?,?,?)",
                     (task["id"], step_id, req.user["id"], log_date, hours, optional(req, "note", 300), db.now()))
    _mark_started(req, task)
    req.audit("time.logged", "task", task["id"], "{} h on {}".format(hours, log_date))
    req.flash("Logged {}.".format(hrs(hours)))
    return redirect("/tasks/{}".format(task["id"]))


# ---------- approval workflow ----------

@route("POST", r"/tasks/(\d+)/submit")
def task_submit(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_work_task(req.user, task))
    require_unlocked(task)
    blockers = _submit_blockers(req.conn, task)
    if blockers:
        raise HttpError(400, " ".join(blockers))
    req.conn.execute("UPDATE tasks SET submitted_at=?, submitted_by=? WHERE id=?", (db.now(), req.user["id"], task["id"]))
    req.audit("task.submitted", "task", task["id"])
    req.flash("Submitted for approval.")
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/approve")
def task_approve(req, task_id):
    task = load_task(req, int(task_id))
    require_unlocked(task)
    if not task["submitted_at"]:
        raise HttpError(400, "This task has not been submitted.")
    require(sec.can_approve_task(req.user, task), "You cannot approve this task. Approval needs its department head or a project manager, and cannot be your own work.")
    blockers = _submit_blockers(req.conn, task)
    if blockers:
        raise HttpError(400, " ".join(blockers))
    req.conn.execute("UPDATE tasks SET approved_at=?, approved_by=? WHERE id=?", (db.now(), req.user["id"], task["id"]))
    req.audit("task.approved", "task", task["id"])
    req.flash("Approved. Task marked completed.")
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/reject")
def task_reject(req, task_id):
    task = load_task(req, int(task_id))
    require_unlocked(task)
    require(sec.can_approve_task(req.user, task))
    reason = required(req, "reason", "Reason")
    req.conn.execute("UPDATE tasks SET submitted_at=NULL, submitted_by=NULL WHERE id=?", (task["id"],))
    req.conn.execute("INSERT INTO comments(task_id,user_id,body,created_at) VALUES(?,?,?,?)", (task["id"], req.user["id"], "Sent back: " + reason, db.now()))
    req.audit("task.sent_back", "task", task["id"], reason)
    req.flash("Sent back to the owner.")
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/reopen")
def task_reopen(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_manage_task(req.user, task))
    reason = required(req, "reason", "Reason")
    req.conn.execute("UPDATE tasks SET approved_at=NULL, approved_by=NULL, submitted_at=NULL, submitted_by=NULL WHERE id=?", (task["id"],))
    req.conn.execute("INSERT INTO comments(task_id,user_id,body,created_at) VALUES(?,?,?,?)", (task["id"], req.user["id"], "Reopened: " + reason, db.now()))
    req.audit("task.reopened", "task", task["id"], reason)
    req.flash("Task reopened.")
    return redirect("/tasks/{}".format(task["id"]))


@route("GET", "/approvals")
def approvals(req):
    rows = _approval_queue(req)
    return page(req, "Approvals", task_table(rows, "Nothing is waiting for your approval."), "appr")


# ---------- pendency, comments, deps, attachments ----------

@route("POST", r"/tasks/(\d+)/pendency")
def pendency_add(req, task_id):
    task = load_task(req, int(task_id))
    require_unlocked(task)
    dept = check_dept(req, opt_int(req.form.get("pending_dept_id")))
    person = opt_int(req.form.get("pending_user_id"))
    if person is not None and not req.conn.execute("SELECT 1 FROM users WHERE id=? AND is_active=1", (person,)).fetchone():
        raise HttpError(400, "Choose a valid person.")
    blocking = 1 if req.form.get("is_blocking") else 0
    vendor = opt_int(req.form.get("pending_vendor_id"))
    if vendor is not None and not req.conn.execute("SELECT 1 FROM vm_vendors WHERE id=?", (vendor,)).fetchone():
        raise HttpError(400, "Choose a valid vendor.")
    cur = req.conn.execute("INSERT INTO pendencies(task_id,pending_dept_id,pending_user_id,pending_vendor_id,reason,is_blocking,due_date,raised_by,raised_at) VALUES(?,?,?,?,?,?,?,?,?)",
                           (task["id"], dept, person, vendor, required(req, "reason", "Reason", 1000), blocking, parse_date(req.form.get("due_date"), "Needed by"), req.user["id"], db.now()))
    if blocking and task["submitted_at"]:
        req.conn.execute("UPDATE tasks SET submitted_at=NULL, submitted_by=NULL WHERE id=?", (task["id"],))
    req.audit("pendency.raised", "task", task["id"], "#{} dept {} user {}".format(cur.lastrowid, dept, person))
    req.flash("Pendency raised.")
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/pendency/(\d+)/resolve")
def pendency_resolve(req, pid):
    p = req.conn.execute("SELECT * FROM pendencies WHERE id=?", (int(pid),)).fetchone()
    if p is None:
        raise HttpError(404, "Not found.")
    task = load_task(req, p["task_id"])
    require(_can_resolve(req.user, task, p))
    if p["resolved_at"]:
        raise HttpError(400, "Already resolved.")
    req.conn.execute("UPDATE pendencies SET resolved_at=?, resolved_by=?, resolution=? WHERE id=?",
                     (db.now(), req.user["id"], required(req, "resolution", "Resolution"), p["id"]))
    req.audit("pendency.resolved", "task", task["id"], "#{}".format(p["id"]))
    req.flash("Pendency resolved.")
    return redirect("/tasks/{}".format(task["id"]))


@route("GET", "/pendency")
def pendency_board(req):
    q = req.query
    extra, params = "1=1", []
    if _is_id(q.get("dept")):
        extra, params = "p.pending_dept_id=?", [int(q["dept"])]
    rows = _open_pendencies(req, extra, params)
    by_dept = {}
    for p in rows:
        d = by_dept.setdefault(p["pending_dept"], [p["pending_dept_id"], 0, 0, 0])
        d[1] += 1
        d[2] += p["is_blocking"]
        d[3] = max(d[3], p["age"])
    tiles_html = H('<section class="tiles">{}</section>', J(tile(k, v[1], "{} blocking · oldest {} d".format(v[2], v[3]), "/pendency?dept={}".format(v[0]), "t-block" if v[2] else "") for k, v in sorted(by_dept.items()))) if by_dept else Safe("")
    filt = H('<form class="filters card" method="get" data-autosubmit><label>Pending with department<select name="dept">{}</select></label><button class="btn btn-sm">Filter</button></form>', opts(dept_pairs(req, "All"), q.get("dept")))
    return page(req, "Pendency board", J([tiles_html, filt, pendency_table(req, rows)]), "pend")


@route("POST", r"/tasks/(\d+)/assign")
def task_assign(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_manage_task(req.user, task))
    require_unlocked(task)
    person = opt_int(req.form.get("assignee_id"))
    name = "nobody"
    if person is not None and person != task["assignee_id"]:
        row = req.conn.execute("SELECT full_name FROM users WHERE id=? AND is_active=1 AND department_id=?", (person, task["department_id"])).fetchone()
        if row is None:
            raise HttpError(400, "Choose an active person from {}.".format(task["department"]))
        name = row["full_name"]
    elif person is not None:
        name = task["assignee"]
    req.conn.execute("UPDATE tasks SET assignee_id=?, updated_at=? WHERE id=?", (person, db.now(), task["id"]))
    # Open steps that followed the old owner move with the task; steps given to someone else stay put.
    req.conn.execute("UPDATE steps SET assignee_id=? WHERE task_id=? AND done_at IS NULL AND (assignee_id IS ? OR assignee_id IS NULL)", (person, task["id"], task["assignee_id"]))
    if person != task["assignee_id"]:
        req.audit("task.assigned", "task", task["id"], "{} -> {}".format(task["assignee"] or "nobody", name))
    req.flash("{} is now assigned to {}.".format(task["code"], name) if person else "{} is now unassigned.".format(task["code"]))
    back = req.form.get("next", "")
    return redirect(back if re.fullmatch(r"/(?![/\\])[^\s\\]*", back) else "/tasks")


@route("POST", r"/tasks/(\d+)/vendors")
def task_vendor_add(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_work_task(req.user, task))
    require_unlocked(task)
    vendor = opt_int(req.form.get("vendor_id"))
    if vendor is None or not req.conn.execute("SELECT 1 FROM vm_vendors WHERE id=?", (vendor,)).fetchone():
        raise HttpError(400, "Choose a valid vendor.")
    req.conn.execute("INSERT OR IGNORE INTO task_vendors VALUES(?,?)", (task["id"], vendor))
    req.audit("task.vendor_linked", "task", task["id"], str(vendor))
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/vendors/(\d+)/delete")
def task_vendor_remove(req, task_id, vendor):
    task = load_task(req, int(task_id))
    require(sec.can_work_task(req.user, task))
    require_unlocked(task)
    req.conn.execute("DELETE FROM task_vendors WHERE task_id=? AND vendor_id=?", (task["id"], int(vendor)))
    req.audit("task.vendor_unlinked", "task", task["id"], vendor)
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/comment")
def comment_add(req, task_id):
    task = load_task(req, int(task_id))
    req.conn.execute("INSERT INTO comments(task_id,user_id,body,created_at) VALUES(?,?,?,?)", (task["id"], req.user["id"], required(req, "body", "Comment", 2000), db.now()))
    req.audit("comment.added", "task", task["id"])
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/deps")
def dep_add(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_manage_task(req.user, task))
    require_unlocked(task)
    other = req.conn.execute("SELECT id FROM tasks WHERE code=?", (req.form.get("code", "").upper(),)).fetchone()
    if other is None or other["id"] == task["id"]:
        raise HttpError(400, "Enter the ID of another task.")
    # Reject cycles: walk everything the other task depends on.
    cycle = req.conn.execute("WITH RECURSIVE r(id) AS (SELECT ? UNION SELECT d.depends_on_id FROM task_deps d JOIN r ON d.task_id=r.id) "
                             "SELECT 1 FROM r WHERE id=?", (other["id"], task["id"])).fetchone()
    if cycle:
        raise HttpError(400, "That would create a circular dependency.")
    req.conn.execute("INSERT OR IGNORE INTO task_deps VALUES(?,?)", (task["id"], other["id"]))
    req.audit("dependency.added", "task", task["id"], req.form.get("code"))
    return redirect("/tasks/{}".format(task["id"]))


@route("POST", r"/tasks/(\d+)/deps/(\d+)/delete")
def dep_delete(req, task_id, dep_id):
    task = load_task(req, int(task_id))
    require(sec.can_manage_task(req.user, task))
    require_unlocked(task)
    req.conn.execute("DELETE FROM task_deps WHERE task_id=? AND depends_on_id=?", (task["id"], int(dep_id)))
    req.audit("dependency.removed", "task", task["id"], dep_id)
    return redirect("/tasks/{}".format(task["id"]))


def attachment_path(stored):
    return os.path.join(db.attachments_dir(), stored)


def store_upload(req):
    """Validates the uploaded "file" field and writes it privately. Returns (name, stored name, size, sha256)."""
    item = req.files.get("file")
    if not item or not item[1]:
        raise HttpError(400, "Choose a file to upload.")
    name, data = item
    name = re.sub(r"[^\w.\- ()]", "_", os.path.basename(name.replace("\\", "/")))[:150]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in UPLOAD_MAGIC:
        raise HttpError(400, "That file type is not allowed. Use PDF, PNG, JPG, XLSX, DOCX, CSV or TXT.")
    if len(data) > UPLOAD_LIMIT:
        raise HttpError(413, "That file is larger than the 15 MB limit.")
    magic = UPLOAD_MAGIC[ext]
    if magic and not any(data.startswith(m) for m in magic):
        raise HttpError(400, "The file's contents do not match its .{} extension.".format(ext))
    stored = secrets.token_hex(24)
    fd = os.open(attachment_path(stored), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return name, stored, len(data), hashlib.sha256(data).hexdigest()


@route("POST", r"/tasks/(\d+)/attach")
def attach(req, task_id):
    task = load_task(req, int(task_id))
    steps = req.conn.execute("SELECT 1 FROM steps WHERE task_id=? AND assignee_id=?", (task["id"], req.user["id"])).fetchone()
    require(sec.can_work_task(req.user, task) or steps)
    require_unlocked(task)
    name, stored, size, sha = store_upload(req)
    req.conn.execute("INSERT INTO attachments(task_id,user_id,orig_name,stored_name,size,sha256,created_at) VALUES(?,?,?,?,?,?,?)",
                     (task["id"], req.user["id"], name, stored, size, sha, db.now()))
    req.audit("attachment.added", "task", task["id"], name)
    req.flash("File uploaded.")
    return redirect("/tasks/{}".format(task["id"]))


def _load_attachment(req, aid):
    a = req.conn.execute("SELECT * FROM attachments WHERE id=?", (aid,)).fetchone()
    if a is None:
        raise HttpError(404, "File not found.")
    task = load_task(req, a["task_id"])
    if not sec.can_view_attachments(req.user, task):
        raise HttpError(404, "File not found.")
    return a, task


@route("GET", r"/attachments/(\d+)")
def attachment_get(req, aid):
    a, task = _load_attachment(req, int(aid))
    with open(os.path.join(db.attachments_dir(), a["stored_name"]), "rb") as f:
        data = f.read()
    req.audit("attachment.downloaded", "task", task["id"], a["orig_name"])
    return Response(data, ctype="application/octet-stream", headers=[("Content-Disposition", 'attachment; filename="{}"'.format(a["orig_name"]))])


@route("POST", r"/attachments/(\d+)/delete")
def attachment_delete(req, aid):
    a, task = _load_attachment(req, int(aid))
    require_unlocked(task)
    require(sec.can_manage_task(req.user, task) or a["user_id"] == req.user["id"])
    req.conn.execute("DELETE FROM attachments WHERE id=?", (a["id"],))
    path = os.path.join(db.attachments_dir(), a["stored_name"])
    if os.path.exists(path):
        os.remove(path)
    req.audit("attachment.deleted", "task", task["id"], a["orig_name"])
    return redirect("/tasks/{}".format(task["id"]))


# ---------- departments ----------

@route("GET", "/departments")
def departments_page(req):
    tasks = visible_tasks(req)
    stats = {}
    for t in tasks:
        s = stats.setdefault(t["department_id"], {"name": t["department"], "n": 0, "p": 0, "done": 0, "block": 0, "over": 0, "act": 0.0, "est": 0.0})
        s["n"] += 1
        s["p"] += t["progress"]
        s["done"] += t["status"] == "Completed"
        s["block"] += t["status"] == "Blocked"
        s["over"] += t["overdue"]
        s["act"] += t["actual_hours"]
        s["est"] += t["est_hours"]
    pend = {}
    for p in _open_pendencies(req):
        pend[p["pending_dept_id"]] = pend.get(p["pending_dept_id"], 0) + 1
    cards = J(H('<a class="card dept" href="/departments/{id}"><h2>{name}</h2>{bar}<div class="muted small">{done} of {n} complete · {block} blocked · {over} overdue</div>'
                '<div class="muted small">{pend} pending with this department · {act} logged of {est} estimated</div></a>',
                id=i, name=s["name"], bar=bar(round(s["p"] / s["n"]), "Completed" if s["done"] == s["n"] else "In Progress"), done=s["done"], n=s["n"],
                block=s["block"], over=s["over"], pend=pend.get(i, 0), act=hrs(s["act"]), est=hrs(s["est"]))
              for i, s in sorted(stats.items(), key=lambda kv: kv[1]["name"]))
    return page(req, "Departments", H('<div class="dept-grid">{}</div>', cards) if stats else H('<p class="empty">No tasks to show.</p>'), "depts")


@route("GET", r"/departments/(\d+)")
def department_detail(req, dept_id):
    dept = req.conn.execute("SELECT * FROM departments WHERE id=?", (int(dept_id),)).fetchone()
    if dept is None:
        raise HttpError(404, "Department not found.")
    rows = visible_tasks(req, "t.department_id=?", [dept["id"]])
    waiting = _open_pendencies(req, "p.pending_dept_id=?", [dept["id"]])
    more = H('<p><a href="/tasks?dept={}">See all {} tasks</a></p>', dept["id"], len(rows)) if len(rows) > TASK_PAGE_SIZE else Safe("")
    body = J([H('<section class="card"><h2>Pending with {} ({})</h2>{}</section>', dept["name"], len(waiting), pendency_table(req, waiting)),
              H('<section class="card"><h2>Tasks ({})</h2>{}{}</section>', len(rows), task_table(rows[:TASK_PAGE_SIZE], req=req), more)])
    return page(req, dept["name"], body, "depts")


# ---------- resources ----------

@route("GET", "/resources")
def resources(req):
    u, conn = req.user, req.conn
    if sec.is_manager(u):
        where, params = "1=1", []
    elif sec.is_dept_manager(u):
        where, params = "x.department_id=?", [u["department_id"]]
    else:
        where, params = "x.id=?", [u["id"]]
    week_start = (date.today() - timedelta(days=date.today().weekday())).isoformat()
    people = conn.execute(
        "SELECT x.id, x.full_name, x.role, x.capacity_hours, x.is_active, d.name dept, "
        "(SELECT COUNT(*) FROM tasks t WHERE t.assignee_id=x.id AND t.approved_at IS NULL) open_tasks, "
        "(SELECT COUNT(*) FROM steps s JOIN tasks t ON t.id=s.task_id WHERE s.assignee_id=x.id AND s.done_at IS NULL AND t.approved_at IS NULL) open_steps, "
        "(SELECT COALESCE(SUM(s.est_hours),0) FROM steps s JOIN tasks t ON t.id=s.task_id WHERE s.assignee_id=x.id AND s.done_at IS NULL AND t.approved_at IS NULL) remaining, "
        "(SELECT COALESCE(SUM(hours),0) FROM time_logs l WHERE l.user_id=x.id) logged, "
        "(SELECT COALESCE(SUM(hours),0) FROM time_logs l WHERE l.user_id=x.id AND l.log_date>=?) this_week "
        "FROM users x LEFT JOIN departments d ON d.id=x.department_id WHERE {} ORDER BY d.name, x.full_name".format(where), [week_start] + params).fetchall()

    def load_cell(p):
        cap = p["capacity_hours"] or 0
        pct = round(100 * p["this_week"] / cap) if cap else 0
        cls = "Blocked" if pct > 100 else "In Progress"
        return H('{}<div class="muted small">{} of {} this week</div>', bar(min(pct, 100), cls), hrs(p["this_week"]), hrs(cap))

    rows = J(H('<tr><td class="tl">{name}{inactive}<div class="muted small">{role}</div></td><td>{dept}</td><td class="num">{t}</td><td class="num">{s}</td><td class="num">{r}</td><td class="num">{l}</td><td class="mcell">{load}</td></tr>',
               name=p["full_name"], inactive=Safe(' <span class="tag">No login yet</span>') if not p["is_active"] else Safe(""),
               role=sec.ROLES[p["role"]], dept=p["dept"] or "—", t=p["open_tasks"], s=p["open_steps"], r=hrs(p["remaining"]), l=hrs(p["logged"]), load=load_cell(p)) for p in people)
    people_card = H('<section class="card"><h2>People</h2><div class="table-wrap"><table><thead><tr><th>Person</th><th>Department</th><th class="num">Open tasks</th><th class="num">Open steps</th>'
                    '<th class="num">Remaining est.</th><th class="num">Logged total</th><th>Load this week</th></tr></thead><tbody>{}</tbody></table></div></section>', rows)
    hiring_card = Safe("")
    if sec.is_manager(u) or sec.is_dept_manager(u):
        hw, hp = ("1=1", []) if sec.is_manager(u) else ("h.department_id=?", [u["department_id"]])
        hires = conn.execute("SELECT h.*, d.name dept FROM hiring h JOIN departments d ON d.id=h.department_id WHERE {} ORDER BY d.name, h.id".format(hw), hp).fetchall()
        can_edit = _can_edit_hiring(req)
        req_total = sum(h["required"] for h in hires)
        filled_total = sum(h["filled"] for h in hires)

        def filled_cell(h):
            if can_edit:
                return H('<form method="post" action="/hiring/{id}" class="inline">{c}<input class="hours" type="number" min="0" max="{m}" name="filled" value="{v}" aria-label="Filled"><button class="btn btn-ghost btn-sm">Save</button></form>', id=h["id"], c=csrf(req), v=h["filled"], m=max(h["required"], h["filled"]))
            return h["filled"]
        hrows = J(H('<tr><td>{}</td><td class="tl">{}</td><td class="num">{}</td><td class="num">{}</td><td class="mcell">{}</td></tr>',
                    h["dept"], " · ".join(x for x in (h["function_label"], h["position"]) if x), h["required"], filled_cell(h),
                    bar(round(100 * h["filled"] / h["required"]) if h["required"] else 100)) for h in hires)
        if hires:
            hiring_card = H('<section class="card"><h2>Hiring plan · {f} of {r} positions filled</h2><div class="table-wrap"><table><thead><tr><th>Department</th><th>Position</th><th class="num">Required</th><th class="num">Filled</th><th>Filled %</th></tr></thead><tbody>{rows}</tbody></table></div></section>', f=filled_total, r=req_total, rows=hrows)
    return page(req, "Resource allocation", J([people_card, hiring_card]), "res")


def _can_edit_hiring(req):
    return sec.is_manager(req.user) or (req.user["role"] == "dept_head" and _user_dept_name(req) == "HR & Admin")


@route("POST", r"/hiring/(\d+)")
def hiring_update(req, hid):
    require(_can_edit_hiring(req))
    v = req.form.get("filled", "")
    if not re.fullmatch(r"\d{1,4}", v):
        raise HttpError(400, "Filled must be a whole number.")
    h = req.conn.execute("SELECT * FROM hiring WHERE id=?", (int(hid),)).fetchone()
    if h is None:
        raise HttpError(404, "Not found.")
    if int(v) > h["required"]:
        raise HttpError(400, "Filled cannot exceed the {} positions required.".format(h["required"]))
    req.conn.execute("UPDATE hiring SET filled=? WHERE id=?", (int(v), h["id"]))
    req.audit("hiring.updated", "hiring", h["id"], "filled {} -> {}".format(h["filled"], v))
    return redirect("/resources")


# ---------- timeline ----------

@route("GET", "/timeline")
def timeline(req):
    tasks = visible_tasks(req, order="t.category, t.start_date IS NULL, t.start_date, t.code")
    groups = {}
    for t in tasks:
        groups.setdefault(t["category"], []).append(t)
    dated = [t for t in tasks if t["start_date"] and t["due_date"]]
    undated = len(tasks) - len(dated)
    gantt = H('<p class="empty">No task has both a start date and a deadline yet. Add dates on each task and it will appear here.</p>')
    if dated:
        lo = min(date.fromisoformat(t["start_date"]) for t in dated)
        hi = max(date.fromisoformat(t["due_date"]) for t in dated)
        span = max((hi - lo).days, 1)
        rows = []
        for t in dated:
            s = (date.fromisoformat(t["start_date"]) - lo).days
            e = (date.fromisoformat(t["due_date"]) - lo).days
            left = round(100 * s / span)
            width = max(2, min(100 - left, round(100 * (e - s) / span)))
            rows.append(H('<div class="g-row"><a class="g-label" href="/tasks/{id}">{code} · {title}</a><div class="g-track"><span class="g-bar ml{l} w{w} st-fill-{c}" title="{start} to {due}: {status}"></span></div></div>',
                          id=t["id"], code=t["code"], title=t["title"], l=left, w=width, c=STATUS_STYLE[t["status"]][0], start=fmt_date(t["start_date"]), due=fmt_date(t["due_date"]), status=t["status"]))
        gantt = H('<div class="g-range muted small"><span>{}</span><span>{}</span></div><div class="gantt">{}</div>', fmt_date(lo.isoformat()), fmt_date(hi.isoformat()), J(rows))
    rollup = J(H('<tr><td class="tl">{}</td><td class="mcell">{}</td><td class="num">{}/{}</td></tr>', c, bar(round(sum(t["progress"] for t in ts) / len(ts)), "Completed" if all(t["status"] == "Completed" for t in ts) else "In Progress"),
                 sum(t["status"] == "Completed" for t in ts), len(ts)) for c, ts in sorted(groups.items()))
    body = H('<section class="card"><h2>Schedule</h2>{note}{g}</section><section class="card"><h2>Milestones by category</h2><div class="table-wrap"><table><thead><tr><th>Category</th><th>Progress</th><th class="num">Done</th></tr></thead><tbody>{r}</tbody></table></div></section>',
             note=H('<p class="muted small">{} tasks still have no dates (the workbook lists them as TBD).</p>', undated) if undated else Safe(""), g=gantt, r=rollup)
    return page(req, "Timeline & milestones", body, "time")


# ---------- vendors and APIs ----------

def _vendor_tabs(req, cur):
    tabs = []
    if _can_vendors(req.user):
        tabs.append(("/vendors", "Vendors & agreements", "v"))
    if _can_apis(req):
        tabs += [("/apis", "API integrations", "a"), ("/coverage", "Multi-vendor coverage", "c")]
    return H('<div class="tabs">{}</div>', J(H('<a href="{}"{}>{}</a>', h, Safe(' class="cur"') if k == cur else Safe(""), l) for h, l, k in tabs))


@route("GET", "/apis")
def apis_page(req):
    require(_can_apis(req))
    rows = req.conn.execute("SELECT * FROM apis ORDER BY module, vendor").fetchall()
    edit = _can_edit_apis(req)
    stages = ["Not Started", "Agreement", "UAT", "Pre-Prod", "Live"]

    def stage_cell(a):
        if edit:
            return H('<form method="post" action="/apis/{id}" class="inline">{c}<select name="stage" aria-label="Stage">{o}</select><button class="btn btn-ghost btn-sm">Save</button></form>', id=a["id"], c=csrf(req), o=opts([(s, s) for s in stages], a["stage"]))
        return a["stage"]
    fields = kinds.fields_for("vendor", "api")
    needed = len([f for f in fields if f["req"]])

    def details_cell(a):
        missing = kinds.missing_required(fields, load_details(req.conn, "api", a["id"]))
        label = H('<span class="badge st-done">✓ Complete</span>') if not missing else H('<span class="badge st-wait">{} of {} added</span>', needed - len(missing), needed)
        return H('<a href="/apis/{}">{}</a>', a["id"], label)
    trs = J(H('<tr><td class="tl"><a href="/apis/{}">{}</a></td><td>{}<div class="muted small">{}</div></td><td>{}</td><td>{}</td><td>{}</td></tr>', a["id"], a["module"], a["vendor"], a["vendor_role"], a["api_type"] or "—", details_cell(a), stage_cell(a)) for a in rows)
    live = sum(1 for a in rows if a["stage"] == "Live")
    add = H('<details class="card"><summary>Add an API</summary><form method="post" action="/apis/new" class="form-row">{c}<label>Function<input name="module" required maxlength="100" placeholder="PAN verification"></label>'
            '<label>Vendor<input name="vendor" required maxlength="100"></label><label>API type<select name="api_type">{o}</select></label><button class="btn btn-primary btn-sm">Add and enter details</button></form></details>',
            c=csrf(req), o=opts([("RE API", "RE API"), ("NON-RE API", "NON-RE API"), ("Other", "Other")])) if edit else Safe("")
    body = H('{t}{add}<p class="muted small">{l} of {n} integrations live. Open an API to enter its endpoint, domain and keys. Keys are stored encrypted.</p><div class="table-wrap"><table><thead><tr><th>Function</th><th>Vendor</th><th>Type</th><th>Details</th><th>Stage</th></tr></thead><tbody>{r}</tbody></table></div>', t=_vendor_tabs(req, "a"), add=add, l=live, n=len(rows), r=trs)
    return page(req, "API integrations", body, "vend")


@route("POST", r"/apis/(\d+)")
def api_update(req, aid):
    require(_can_edit_apis(req))
    a = req.conn.execute("SELECT * FROM apis WHERE id=?", (int(aid),)).fetchone()
    if a is None:
        raise HttpError(404, "Not found.")
    stage = req.form.get("stage")
    if stage not in ("Not Started", "Agreement", "UAT", "Pre-Prod", "Live"):
        raise HttpError(400, "Invalid stage.")
    if stage == "Live":
        values = load_details(req.conn, "api", a["id"])
        missing = kinds.missing_required(kinds.fields_for("vendor", "api"), values)
        if not values.get("endpoint_prod"):
            missing.append("Production endpoint")
        if missing:
            raise HttpError(400, "This API cannot be marked Live until these are added: " + ", ".join(missing) + ".")
    req.conn.execute("UPDATE apis SET stage=? WHERE id=?", (stage, a["id"]))
    req.audit("api.updated", "api", a["id"], "{}/{}: {} -> {}".format(a["module"], a["vendor"], a["stage"], stage))
    return redirect("/apis")


@route("POST", "/apis/new")
def api_new(req):
    require(_can_edit_apis(req))
    module, vendor = required(req, "module", "Function", 100), required(req, "vendor", "Vendor", 100)
    api_type = req.form.get("api_type")
    if api_type not in ("RE API", "NON-RE API", "Other"):
        raise HttpError(400, "Choose a valid API type.")
    if req.conn.execute("SELECT 1 FROM apis WHERE module=? COLLATE NOCASE AND vendor=? COLLATE NOCASE", (module, vendor)).fetchone():
        raise HttpError(400, "That API is already listed for this vendor.")
    cur = req.conn.execute("INSERT INTO apis(module,vendor,vendor_id,api_type,source) VALUES(?,?,?,?,'Added in tracker')", (module, vendor, db.vendor_id_for(req.conn, vendor), api_type))
    req.audit("api.created", "api", cur.lastrowid, "{}/{}".format(module, vendor))
    return redirect("/apis/{}".format(cur.lastrowid))


@route("GET", r"/apis/(\d+)")
def api_detail(req, aid):
    require(_can_apis(req))
    a = req.conn.execute("SELECT * FROM apis WHERE id=?", (int(aid),)).fetchone()
    if a is None:
        raise HttpError(404, "API not found.")
    head = H('<p><a href="/apis">← All APIs</a></p><p class="muted">{} · {} · {} · Stage: {}</p>', H('<a href="/vendors/{}">{}</a>', a["vendor_id"], a["vendor"]) if (a["vendor_id"] and _can_vendors(req.user)) else a["vendor"], a["api_type"] or "Type not set", a["vendor_role"], a["stage"])
    if _can_edit_apis(req):
        head = J([head, H('<details class="card"><summary>Change function, vendor or role</summary><form method="post" action="/apis/{id}/edit" class="form-row">{c}<label>Function<input name="module" value="{m}" required maxlength="100"></label><label>Vendor<input name="vendor" value="{v}" required maxlength="100"></label><label>Role<select name="vendor_role">{r}</select></label><button class="btn btn-sm">Save</button></form></details>',
                          id=a["id"], c=csrf(req), m=a["module"], v=a["vendor"], r=opts([(x, x) for x in ("Primary", "Backup", "Available", "Evaluating", "Retired")], a["vendor_role"]))])
    return page(req, a["module"], J([head, details_panel(req, "api", a["id"], "vendor", "/apis/{}/details".format(a["id"]), _can_edit_apis(req)), vault_panel(req, "api", a["id"], _can_edit_apis(req))]), "vend")


@route("POST", r"/apis/(\d+)/details")
def api_details_save(req, aid):
    require(_can_edit_apis(req))
    a = req.conn.execute("SELECT * FROM apis WHERE id=?", (int(aid),)).fetchone()
    if a is None:
        raise HttpError(404, "API not found.")
    save_details(req, "api", a["id"], "vendor")
    req.flash("Details saved.")
    return redirect("/apis/{}".format(a["id"]))


# ---------- risks and changes ----------

def _scoped(req, table_alias="r"):
    if sec.is_manager(req.user):
        return "1=1", []
    return "{}.department_id=?".format(table_alias), [req.user["department_id"]]


def _people_for_owner(req):
    return user_pairs(assignable(req))


@route("GET", "/risks")
def risks_page(req):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    w, p = _scoped(req)
    rows = req.conn.execute("SELECT r.*, d.name dept, u.full_name owner FROM risks r JOIN departments d ON d.id=r.department_id LEFT JOIN users u ON u.id=r.owner_id "
                            "WHERE {} ORDER BY r.status='Closed', CASE r.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, r.id DESC".format(w), p).fetchall()
    trs = J(H('<tr><td>{kind}</td><td class="tl"><b>{t}</b><div class="small">{d}</div><div class="muted small">Mitigation: {m}</div></td><td>{dept}</td><td>{owner}</td><td><span class="badge pri-{sevc}">{sev}</span></td><td class="nowrap">{target}</td>'
              '<td><form method="post" action="/risks/{id}" class="inline">{c}<select name="status" aria-label="Status">{o}</select><button class="btn btn-ghost btn-sm">Save</button></form></td></tr>',
              kind=r["kind"], t=r["title"], d=r["description"], m=r["mitigation"] or "—", dept=r["dept"], owner=r["owner"] or "—", sevc=r["severity"].lower(), sev=r["severity"], target=fmt_date(r["target_date"]), id=r["id"], c=csrf(req),
              o=opts([(s, s) for s in ("Open", "Mitigating", "Closed")], r["status"])) for r in rows)
    dept_field = H('<label>Department<select name="department_id" required>{}</select></label>', opts(dept_pairs(req, "Choose…"))) if sec.is_manager(req.user) else Safe("")
    form = H('<details class="card"{open}><summary>Add a risk or issue</summary><form method="post" action="/risks/new" class="form">{c}'
             '<div class="form-row"><label>Type<select name="kind"><option>Risk</option><option>Issue</option></select></label>{d}<label>Owner<select name="owner_id">{o}</select></label><label>Severity<select name="severity">{s}</select></label><label>Target date<input type="date" name="target_date"></label></div>'
             '<label>Title<input name="title" required maxlength="300"></label><label>Description<textarea name="description" rows="2"></textarea></label><label>Mitigation<textarea name="mitigation" rows="2"></textarea></label><button class="btn btn-primary btn-sm">Add</button></form></details>',
             open=Safe("") if rows else Safe(" open"), c=csrf(req), d=dept_field, o=opts(_people_for_owner(req)), s=opts([(x, x) for x in PRIORITIES], "Medium"))
    table = H('<div class="table-wrap"><table><thead><tr><th>Type</th><th>Risk or issue</th><th>Department</th><th>Owner</th><th>Severity</th><th>Target</th><th>Status</th></tr></thead><tbody>{}</tbody></table></div>', trs) if rows else H('<p class="empty">No risks or issues recorded yet.</p>')
    return page(req, "Risks & issues", J([form, table]), "risk")


@route("POST", "/risks/new")
def risk_new(req):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    dept = check_dept(req, opt_int(req.form.get("department_id"))) if sec.is_manager(req.user) else req.user["department_id"]
    kind, severity = req.form.get("kind"), req.form.get("severity")
    if kind not in ("Risk", "Issue") or severity not in PRIORITIES:
        raise HttpError(400, "Check the type and severity.")
    cur = req.conn.execute("INSERT INTO risks(kind,title,description,department_id,owner_id,severity,mitigation,target_date,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (kind, required(req, "title", "Title", 300), optional(req, "description"), dept, check_assignee(req, opt_int(req.form.get("owner_id"))), severity, optional(req, "mitigation"), parse_date(req.form.get("target_date")), req.user["id"], db.now()))
    req.audit("risk.created", "risk", cur.lastrowid, req.form.get("title"))
    return redirect("/risks")


@route("POST", r"/risks/(\d+)")
def risk_update(req, rid):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    w, p = _scoped(req)
    r = req.conn.execute("SELECT * FROM risks r WHERE r.id=? AND " + w, [int(rid)] + p).fetchone()
    if r is None:
        raise HttpError(404, "Not found.")
    status = req.form.get("status")
    if status not in ("Open", "Mitigating", "Closed"):
        raise HttpError(400, "Invalid status.")
    req.conn.execute("UPDATE risks SET status=?, closed_at=? WHERE id=?", (status, db.now() if status == "Closed" else None, r["id"]))
    req.audit("risk.updated", "risk", r["id"], "{} -> {}".format(r["status"], status))
    return redirect("/risks")


@route("GET", "/changes")
def changes_page(req):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    w, p = _scoped(req, "c")
    rows = req.conn.execute("SELECT c.*, d.name dept, u.full_name who, a.full_name decider FROM changes c JOIN departments d ON d.id=c.department_id JOIN users u ON u.id=c.requested_by LEFT JOIN users a ON a.id=c.decided_by WHERE {} ORDER BY c.status<>'Proposed', c.id DESC".format(w), p).fetchall()

    def decide(c):
        if c["status"] != "Proposed":
            return H('{}<div class="muted small">{} · {}</div>', c["status"], c["decider"] or "—", fmt_date(c["decided_at"]))
        if sec.is_manager(req.user) and c["requested_by"] != req.user["id"]:
            return H('<form method="post" action="/changes/{id}" class="inline">{c}<button class="btn btn-done btn-sm" name="decision" value="Approved">Approve</button> <button class="btn btn-ghost btn-sm danger" name="decision" value="Rejected">Reject</button></form>', id=c["id"], c=csrf(req))
        return "Proposed"
    trs = J(H('<tr><td class="nowrap">PCR-{id:0>3}</td><td class="tl"><b>{t}</b><div class="small">{d}</div><div class="muted small">Why: {j}</div></td><td>{dept}</td><td>{who}</td><td class="num">{e}</td><td class="num">{s}</td><td>{dec}</td></tr>',
              id=c["id"], t=c["title"], d=c["description"], j=c["justification"] or "—", dept=c["dept"], who=c["who"], e=c["effort_days"] if c["effort_days"] is not None else "—", s=c["schedule_impact_days"] if c["schedule_impact_days"] is not None else "—", dec=decide(c)) for c in rows)
    dept_field = H('<label>Department<select name="department_id" required>{}</select></label>', opts(dept_pairs(req, "Choose…"))) if sec.is_manager(req.user) else Safe("")
    form = H('<details class="card"{open}><summary>Request a change</summary><form method="post" action="/changes/new" class="form">{c}<label>Title<input name="title" required maxlength="300"></label><label>What changes<textarea name="description" rows="2"></textarea></label><label>Justification<textarea name="justification" rows="2"></textarea></label>'
             '<div class="form-row">{d}<label>Effort (days)<input type="number" name="effort_days" min="0" step="0.5"></label><label>Schedule impact (days)<input type="number" name="schedule_impact_days" min="0" step="0.5"></label></div><button class="btn btn-primary btn-sm">Submit request</button></form></details>',
             open=Safe("") if rows else Safe(" open"), c=csrf(req), d=dept_field)
    table = H('<div class="table-wrap"><table><thead><tr><th>ID</th><th>Change</th><th>Department</th><th>Requested by</th><th class="num">Effort</th><th class="num">Impact</th><th>Decision</th></tr></thead><tbody>{}</tbody></table></div>', trs) if rows else H('<p class="empty">No change requests yet.</p>')
    return page(req, "Change management", J([form, table]), "chg")


def _nonneg(v, label):
    if not v:
        return None
    try:
        n = float(v)
    except ValueError:
        raise HttpError(400, label + " must be a number.")
    if not 0 <= n <= 10000:
        raise HttpError(400, label + " is out of range.")
    return n


@route("POST", "/changes/new")
def change_new(req):
    require(sec.is_manager(req.user) or sec.is_dept_manager(req.user))
    dept = check_dept(req, opt_int(req.form.get("department_id"))) if sec.is_manager(req.user) else req.user["department_id"]
    cur = req.conn.execute("INSERT INTO changes(title,description,justification,department_id,effort_days,schedule_impact_days,requested_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                           (required(req, "title", "Title", 300), optional(req, "description"), optional(req, "justification"), dept, _nonneg(req.form.get("effort_days"), "Effort"), _nonneg(req.form.get("schedule_impact_days"), "Schedule impact"), req.user["id"], db.now()))
    req.audit("change.requested", "change", cur.lastrowid, req.form.get("title"))
    return redirect("/changes")


@route("POST", r"/changes/(\d+)")
def change_decide(req, cid):
    require(sec.is_manager(req.user))
    c = req.conn.execute("SELECT * FROM changes WHERE id=?", (int(cid),)).fetchone()
    if c is None:
        raise HttpError(404, "Not found.")
    decision = req.form.get("decision")
    if decision not in ("Approved", "Rejected") or c["status"] != "Proposed":
        raise HttpError(400, "This change cannot be decided.")
    require(c["requested_by"] != req.user["id"], "You cannot decide your own change request.")
    req.conn.execute("UPDATE changes SET status=?, decided_by=?, decided_at=? WHERE id=?", (decision, req.user["id"], db.now(), c["id"]))
    req.audit("change." + decision.lower(), "change", c["id"])
    return redirect("/changes")


# ---------- suggested and agreed time ----------

def suggested_time(conn, department_id, kind):
    """A department's own standard wins over the built-in suggestion. Returns (hours, days, source)."""
    row = conn.execute("SELECT s.hours, s.days, d.name FROM time_standards s JOIN departments d ON d.id=s.department_id WHERE s.department_id=? AND s.kind=?", (department_id, kind)).fetchone()
    if row:
        return row["hours"], row["days"], "{} standard".format(row["name"])
    hours, days = kinds.SUGGESTED.get(kind, kinds.SUGGESTED["general"])
    return float(hours), float(days), "Suggested for this task type"


def _add_working_days(start, days):
    current = date.fromisoformat(start)
    remaining = int(days + 0.999)
    while remaining > 0:
        current += timedelta(days=1)
        if current.weekday() < 5:
            remaining -= 1
    return current.isoformat()


def _apply_time(req, task, hours, days, note):
    req.conn.execute("UPDATE tasks SET target_hours=?, target_days=?, target_set_by=?, target_set_at=?, target_note=?, updated_at=? WHERE id=?",
                     (hours, days, req.user["id"], db.now(), note, db.now(), task["id"]))
    # Steps nobody has estimated share the time evenly, so resource load has something to work from.
    blanks = req.conn.execute("SELECT id FROM steps WHERE task_id=? AND est_hours IS NULL AND done_at IS NULL", (task["id"],)).fetchall()
    known = req.conn.execute("SELECT COALESCE(SUM(est_hours),0) h FROM steps WHERE task_id=? AND est_hours IS NOT NULL", (task["id"],)).fetchone()["h"]
    if blanks and hours > known:
        share = round((hours - known) / len(blanks) * 4) / 4 or 0.25
        for b in blanks:
            req.conn.execute("UPDATE steps SET est_hours=? WHERE id=?", (share, b["id"]))
    if task["start_date"] and not task["due_date"]:
        req.conn.execute("UPDATE tasks SET due_date=? WHERE id=?", (_add_working_days(task["start_date"], days), task["id"]))


def time_panel(req, task):
    hours, days, source = suggested_time(req.conn, task["department_id"], task["kind"])
    suggestion = H('<p><b>{} · {} working day{}</b> <span class="muted small">{}</span></p>', hrs(hours), "{:g}".format(days), "" if days == 1 else "s", source)
    can_set = sec.can_set_time(req.user, task) and not task["approved_at"]
    if task["target_hours"]:
        who = req.conn.execute("SELECT full_name FROM users WHERE id=?", (task["target_set_by"],)).fetchone()
        used = 100 * task["actual_hours"] / task["target_hours"]
        over = task["actual_hours"] - task["target_hours"]
        state = H('<p class="late">{} over the agreed time.</p>', hrs(over)) if over > 0 else H('<p class="muted small">{} of {} used.</p>', hrs(task["actual_hours"]), hrs(task["target_hours"]))
        current = H('<p><b>Agreed: {h} · {d} working days</b> <span class="muted small">set by {w} on {on}</span></p>{bar}{state}{note}', h=hrs(task["target_hours"]), d="{:g}".format(task["target_days"] or 0), w=who["full_name"] if who else "—", on=fmt_date(task["target_set_at"]),
                    bar=bar(min(used, 100), "Blocked" if over > 0 else "In Progress"), state=state, note=H('<p class="small">{}</p>', task["target_note"]) if task["target_note"] else Safe(""))
    else:
        current = H('<p class="warn-text">No time agreed yet. The department head or project manager sets it.</p>')
    form = Safe("")
    if can_set:
        form = H('<div class="actions"><form method="post" action="/tasks/{id}/time-target">{c}<input type="hidden" name="use_suggested" value="1"><button class="btn btn-sm">Use suggested time</button></form></div>'
                 '<details class="raise"><summary>Set a different time</summary><form method="post" action="/tasks/{id}/time-target" class="form-row">{c}<label>Effort (hours)<input type="number" name="hours" min="0.25" max="10000" step="0.25" value="{h}" required></label><label>Duration (working days)<input type="number" name="days" min="0.5" max="1000" step="0.5" value="{d}" required></label><label>Reason (optional)<input name="note" maxlength="300" value="{n}"></label><button class="btn btn-primary btn-sm">Save time</button></form></details>',
                 id=task["id"], c=csrf(req), h="{:g}".format(task["target_hours"] or hours), d="{:g}".format(task["target_days"] or days), n=task["target_note"])
    return H('<section class="card"><h2>Time to complete</h2><div class="cols"><div><div class="muted small">Suggested</div>{}</div><div>{}</div></div>{}</section>', suggestion, current, form)


@route("POST", r"/tasks/(\d+)/time-target")
def task_time_target(req, task_id):
    task = load_task(req, int(task_id))
    require(sec.can_set_time(req.user, task), "Only the department head or a project manager can set a task's time.")
    require_unlocked(task)
    if req.form.get("use_suggested"):
        hours, days, source = suggested_time(req.conn, task["department_id"], task["kind"])
        note = source
    else:
        hours = parse_hours(req.form.get("hours"), "Effort", 10000, required=True)
        days = parse_hours(req.form.get("days"), "Duration", 1000, required=True)
        note = optional(req, "note", 300)
    _apply_time(req, task, hours, days, note)
    req.audit("task.time_set", "task", task["id"], "{} h, {} days: {}".format(hours, days, note or ""))
    req.flash("Time set to {} over {:g} working days.".format(hrs(hours), days))
    return redirect("/tasks/{}".format(task["id"]))


def _standards_dept(req):
    if sec.is_manager(req.user):
        dept = opt_int(req.query.get("dept") or req.form.get("dept")) or (departments(req)[0]["id"] if departments(req) else None)
        return check_dept(req, dept)
    require(req.user["role"] == "dept_head", "Only department heads and project managers can set time standards.")
    return req.user["department_id"]


@route("GET", "/time-standards")
def time_standards(req):
    require(sec.is_manager(req.user) or req.user["role"] == "dept_head", "Only department heads and project managers can set time standards.")
    dept = _standards_dept(req)
    saved = {r["kind"]: r for r in req.conn.execute("SELECT s.*, u.full_name who FROM time_standards s LEFT JOIN users u ON u.id=s.set_by WHERE s.department_id=?", (dept,))}
    rows = []
    for kind, (label, _) in kinds.KINDS.items():
        base_h, base_d = kinds.SUGGESTED.get(kind, kinds.SUGGESTED["general"])
        s = saved.get(kind)
        rows.append(H('<tr><td class="tl">{l}</td><td class="num">{bh} h · {bd} d</td><td><form method="post" action="/time-standards" class="inline">{c}<input type="hidden" name="dept" value="{dept}"><input type="hidden" name="kind" value="{k}">'
                      '<input class="hours" type="number" name="hours" min="0.25" max="10000" step="0.25" value="{h}" placeholder="Hours" aria-label="Hours for {l}"><input class="hours" type="number" name="days" min="0.5" max="1000" step="0.5" value="{d}" placeholder="Days" aria-label="Working days for {l}"><button class="btn btn-ghost btn-sm">Save</button></form></td><td class="small">{by}</td></tr>',
                      l=label, bh=base_h, bd=base_d, c=csrf(req), dept=dept, k=kind, h="{:g}".format(s["hours"]) if s else "", d="{:g}".format(s["days"]) if s else "", by="{} · {}".format(s["who"] or "—", fmt_date(s["set_at"])) if s else "Using suggestion"))
    picker = H('<form class="filters card" method="get" data-autosubmit><label>Department<select name="dept">{}</select></label><button class="btn btn-sm">Show</button></form>', opts(dept_pairs(req), dept)) if sec.is_manager(req.user) else Safe("")
    untimed = req.conn.execute("SELECT COUNT(*) c FROM tasks WHERE department_id=? AND target_hours IS NULL AND approved_at IS NULL", (dept,)).fetchone()["c"]
    bulk = H('<section class="card"><h2>Apply to open tasks</h2><p class="muted">{n} open tasks in this department have no agreed time. This sets each to its current suggestion and leaves tasks that already have a time unchanged.</p><form method="post" action="/time-standards/apply" data-confirm="Set the suggested time on {n} tasks?">{c}<input type="hidden" name="dept" value="{d}"><button class="btn btn-primary btn-sm">Apply to {n} tasks</button></form></section>', n=untimed, c=csrf(req), d=dept) if untimed else Safe("")
    intro = H('<p class="muted">Effort is hours of work and duration is working days. Your department\'s standard replaces the suggestion on its tasks. Leave both blank and save to go back to the suggestion.</p>')
    table = H('<div class="table-wrap"><table><thead><tr><th>Task type</th><th class="num">Suggestion</th><th>Department standard</th><th>Set by</th></tr></thead><tbody>{}</tbody></table></div>', J(rows))
    return page(req, "Time standards", J([intro, picker, bulk, table]), "stds")


@route("POST", "/time-standards")
def time_standard_save(req):
    dept = _standards_dept(req)
    kind = req.form.get("kind")
    if kind not in kinds.KINDS:
        raise HttpError(400, "Invalid task type.")
    if not req.form.get("hours") and not req.form.get("days"):
        req.conn.execute("DELETE FROM time_standards WHERE department_id=? AND kind=?", (dept, kind))
        req.audit("time_standard.cleared", "department", dept, kind)
    else:
        hours = parse_hours(req.form.get("hours"), "Hours", 10000, required=True)
        days = parse_hours(req.form.get("days"), "Days", 1000, required=True)
        req.conn.execute("INSERT INTO time_standards VALUES(?,?,?,?,?,?) ON CONFLICT(department_id,kind) DO UPDATE SET hours=excluded.hours, days=excluded.days, set_by=excluded.set_by, set_at=excluded.set_at",
                         (dept, kind, hours, days, req.user["id"], db.now()))
        req.audit("time_standard.set", "department", dept, "{}: {} h, {} d".format(kind, hours, days))
    req.flash("Standard saved.")
    return redirect("/time-standards?dept={}".format(dept))


@route("POST", "/time-standards/apply")
def time_standard_apply(req):
    dept = _standards_dept(req)
    tasks = req.conn.execute("SELECT * FROM tasks WHERE department_id=? AND target_hours IS NULL AND approved_at IS NULL", (dept,)).fetchall()
    for t in tasks:
        hours, days, source = suggested_time(req.conn, dept, t["kind"])
        _apply_time(req, t, hours, days, source)
    req.audit("time_standard.applied", "department", dept, "{} tasks".format(len(tasks)))
    req.flash("Time set on {} tasks.".format(len(tasks)))
    return redirect("/time-standards?dept={}".format(dept))


# ---------- white-label branding ----------

BRAND_FIELDS = [("brand_name", "Brand name", 100), ("legal_name", "Legal name", 150), ("tagline", "Tagline", 150), ("website", "Website", 200), ("support_email", "Support email", 150), ("support_phone", "Support phone", 40), ("address", "Address", 300), ("footer_text", "Footer text", 200)]
LOGO_MAGIC = {"png": b"\x89PNG", "jpg": b"\xff\xd8\xff"}


def brand_settings(req):
    if req.platform:
        return {"brand_name": "Owner console"}
    if req.brand is None or req.conn is None:
        return {"brand_name": "Sign in"}
    values = {r["key"]: r["value"] for r in req.conn.execute("SELECT key,value FROM settings")}
    if not values.get("brand_name"):
        values["brand_name"] = req.brand["name"]
    return values


def brand_css_link(req):
    return H('<link rel="stylesheet" href="/b/{}/brand.css">', req.brand["slug"]) if req.brand is not None else Safe("")


def brand_mark(req, settings):
    if req.brand is not None and settings.get("logo_type"):
        return H('<img class="logo" src="/b/{}/logo" alt="{}">', req.brand["slug"], settings["brand_name"])
    return H('{}', settings["brand_name"])


def brand_footer(settings):
    parts = [settings[k] for k in ("footer_text", "legal_name", "support_email", "support_phone") if settings.get(k)]
    return H('<footer class="foot">{}</footer>', " · ".join(parts)) if parts else Safe("")


def _luminance(color):
    channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _lighten(color, amount):
    return "#" + "".join("{:02x}".format(int(int(color[i:i + 2], 16) + (255 - int(color[i:i + 2], 16)) * amount)) for i in (1, 3, 5))


@route("GET", r"/b/[a-z0-9-]+/brand\.css", public=True)
def brand_css(req):
    color = brand_settings(req).get("primary_color", "")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
        return Response(b"", ctype="text/css", headers=[("Cache-Control", "max-age=60")])
    ink = "#ffffff" if _luminance(color) < 0.4 else "#111111"
    dark = color
    # Dark brand colours are unreadable as links on a dark background, so step them lighter there.
    for _ in range(8):
        if _luminance(dark) >= 0.3:
            break
        dark = _lighten(dark, 0.2)
    dark_ink = "#ffffff" if _luminance(dark) < 0.4 else "#111111"
    css = ":root{{--accent:{c};--accent-ink:{i}}}@media (prefers-color-scheme:dark){{:root{{--accent:{d};--accent-ink:{di}}}}}".format(c=color, i=ink, d=dark, di=dark_ink)
    return Response(css, ctype="text/css", headers=[("Cache-Control", "max-age=60")])


@route("GET", r"/b/[a-z0-9-]+/logo", public=True)
def brand_logo(req):
    kind = brand_settings(req).get("logo_type")
    path = os.path.join(os.path.dirname(db.db_path()), "logo")
    if not kind or not os.path.exists(path):
        raise HttpError(404, "No logo.")
    with open(path, "rb") as f:
        return Response(f.read(), ctype="image/png" if kind == "png" else "image/jpeg", headers=[("Cache-Control", "max-age=60")])


def _require_brand_admin(req):
    require(req.user["role"] == "super_admin", "Only a Super Administrator can change the brand.")


@route("GET", "/brand-settings")
def brand_settings_page(req):
    _require_brand_admin(req)
    s = brand_settings(req)
    inputs = J(H('<label>{l}<input name="{k}" value="{v}" maxlength="{m}"{r}></label>', l=l, k=k, v=s.get(k, ""), m=m, r=Safe(" required") if k == "brand_name" else Safe("")) for k, l, m in BRAND_FIELDS)
    form = H('<form method="post" class="card form">{c}<div class="detail-grid">{i}</div><label>Description<textarea name="description" rows="3" maxlength="1000">{d}</textarea><span class="help">Shown at the top of the dashboard.</span></label>'
             '<div class="form-row"><label>Brand colour<input type="color" name="primary_color" value="{col}"></label><label>Task ID prefix<input name="task_prefix" value="{pre}" maxlength="6" pattern="[A-Za-z]+"><span class="help">Used for new tasks; existing IDs stay the same.</span></label></div><button class="btn btn-primary btn-sm">Save brand</button></form>',
             c=csrf(req), i=inputs, d=s.get("description", ""), col=s.get("primary_color", "#1f5fbf"), pre=s.get("task_prefix", ""))
    current = H('<p><img class="logo logo-lg" src="/b/{}/logo" alt="Current logo"></p><form method="post" action="/brand-settings/logo/delete">{}<button class="btn btn-ghost btn-sm danger">Remove logo</button></form>', req.brand["slug"], csrf(req)) if s.get("logo_type") else Safe("")
    logo = H('<section class="card"><h2>Logo</h2>{}<form method="post" action="/brand-settings/logo" enctype="multipart/form-data" class="form-row">{}<label>PNG or JPG, up to 1 MB<input type="file" name="file" accept=".png,.jpg,.jpeg" required></label><button class="btn btn-sm">Upload</button></form></section>', current, csrf(req))
    link = H('<p class="muted">Your team signs in at <a href="{u}">{u}</a>.</p>', u=webserver.origin_for(req, req.brand["slug"]) + "/login")
    return page(req, "Brand", J([link, form, logo]), "brandset")


@route("POST", "/brand-settings")
def brand_settings_save(req):
    _require_brand_admin(req)
    color = req.form.get("primary_color", "")
    if color and not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
        raise HttpError(400, "Choose a valid colour.")
    prefix = req.form.get("task_prefix", "").upper()
    if not re.fullmatch(r"[A-Z]{1,6}", prefix):
        raise HttpError(400, "The task ID prefix must be 1 to 6 letters.")
    website = req.form.get("website", "")
    if website and not re.match(r"https?://", website):
        raise HttpError(400, "Website must start with https://.")
    values = {"primary_color": color, "task_prefix": prefix, "description": optional(req, "description", 1000) or ""}
    required(req, "brand_name", "Brand name", 100)
    for key, label, limit in BRAND_FIELDS:
        values[key] = optional(req, key, limit) or ""
    for key, value in values.items():
        req.conn.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
    req.audit("brand.updated")
    req.flash("Brand saved.")
    return redirect("/brand-settings")


@route("POST", "/brand-settings/logo")
def brand_logo_save(req):
    _require_brand_admin(req)
    item = req.files.get("file")
    if not item or not item[1]:
        raise HttpError(400, "Choose a file.")
    data = item[1]
    if len(data) > 1024 * 1024:
        raise HttpError(413, "The logo must be 1 MB or smaller.")
    kind = next((k for k, m in LOGO_MAGIC.items() if data.startswith(m)), None)
    if kind is None:
        raise HttpError(400, "The logo must be a PNG or JPG image.")
    fd = os.open(os.path.join(os.path.dirname(db.db_path()), "logo"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    req.conn.execute("INSERT INTO settings VALUES('logo_type',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (kind,))
    req.audit("brand.logo_changed")
    req.flash("Logo updated.")
    return redirect("/brand-settings")


@route("POST", "/brand-settings/logo/delete")
def brand_logo_delete(req):
    _require_brand_admin(req)
    req.conn.execute("DELETE FROM settings WHERE key='logo_type'")
    path = os.path.join(os.path.dirname(db.db_path()), "logo")
    if os.path.exists(path):
        os.remove(path)
    req.audit("brand.logo_removed")
    return redirect("/brand-settings")


def check_user_limit(req):
    limit = req.brand["user_limit"]
    if limit:
        used = req.conn.execute("SELECT COUNT(*) c FROM users WHERE is_active=1 AND username<>?", (db.SUPPORT_USER,)).fetchone()["c"]
        if used >= limit:
            raise HttpError(400, "This workspace has reached its limit of {} active users.".format(limit))


# ---------- user management ----------

def require_admin(req):
    require(req.user["role"] == "super_admin", "Only a Super Administrator can manage users.")


def require_admin_change(req):
    """Platform support may look, but people, permissions and passwords stay the organisation's own decision."""
    require_admin(req)
    require(req.user["username"] != db.SUPPORT_USER, "Platform support cannot change users, permissions or passwords.")


@route("GET", "/admin/users")
def admin_users(req):
    require_admin(req)
    users = req.conn.execute("SELECT u.*, d.name dept FROM users u LEFT JOIN departments d ON d.id=u.department_id ORDER BY u.is_active DESC, d.name, u.full_name").fetchall()
    flags = lambda u: ", ".join(l for k, l in (("perm_vendors", "Vendors"), ("perm_contacts", "Contacts"), ("perm_audit", "Audit"), ("perm_vault", "Encrypted keys")) if u[k]) or "—"
    trs = J(H('<tr class="{cls}"><td class="tl"><a href="/admin/users/{id}">{name}</a><div class="muted small">{un}</div></td><td>{role}</td><td>{dept}</td><td class="small">{fl}</td><td>{state}</td><td class="small nowrap">{last}</td></tr>',
              cls="row-off" if not u["is_active"] else "", id=u["id"], name=u["full_name"], un=u["username"], role=sec.ROLES[u["role"]], dept=u["dept"] or "—", fl=flags(u),
              state=H('<span class="badge st-done">✓ Active</span>') if u["is_active"] else H('<span class="badge st-new">Inactive</span>'), last=(u["last_login"] or "Never")[:16]) for u in users)
    vis = req.conn.execute("SELECT value FROM settings WHERE key='employee_visibility'").fetchone()["value"]
    settings = H('<section class="card"><h2>What employees can see</h2><form method="post" action="/admin/settings" class="form-row">{c}<label>Task visibility<select name="employee_visibility">{o}</select></label><button class="btn btn-sm">Save</button></form></section>',
                 c=csrf(req), o=opts([("assigned", "Only tasks assigned to them, or pending with them"), ("department", "Their whole department, plus assigned tasks")], vis))
    add_dept = H('<section class="card"><h2>Add a department</h2><form method="post" action="/admin/departments" class="form-row">{}<label>Name<input name="name" required maxlength="80"></label><button class="btn btn-sm">Add</button></form></section>', csrf(req))
    body = H('<p class="right"><a class="btn btn-primary" href="/admin/users/new">New user</a></p><div class="table-wrap"><table><thead><tr><th>User</th><th>Role</th><th>Department</th><th>Sensitive access</th><th>Status</th><th>Last sign-in</th></tr></thead><tbody>{}</tbody></table></div><div class="cols">{}{}</div>', trs, settings, add_dept)
    return page(req, "Users", body, "users")


def _user_form(req, u=None):
    get = lambda k, d="": (u[k] if u is not None and u[k] is not None else d)
    checks = J(H('<label class="check"><input type="checkbox" name="{k}" value="1"{c}> {l}</label>', k=k, l=l, c=Safe(" checked") if get(k, 0) else Safe(""))
               for k, l in (("perm_vendors", "Vendor agreements"), ("perm_contacts", "Vendor contact details (phone, email)"), ("perm_audit", "Audit log"), ("perm_vault", "Encrypted API keys (view and manage)")))
    uname = H('<label>Username<input name="username" value="{}" required maxlength="50" pattern="[A-Za-z0-9._-]+" autocomplete="off"></label>', get("username")) if u is None else H('<label>Username<input value="{}" disabled></label>', u["username"])
    return H('<form method="post" class="card form">{c}<div class="form-row">{un}<label>Full name<input name="full_name" value="{fn}" required maxlength="100"></label><label>Email<input type="email" name="email" value="{em}" maxlength="150"></label></div>'
             '<div class="form-row"><label>Role<select name="role">{r}</select></label><label>Department<select name="department_id">{d}</select></label><label>Weekly capacity (hours)<input type="number" name="capacity_hours" min="0" max="80" step="0.5" value="{cap}"></label></div>'
             '<fieldset><legend>Sensitive access (off unless needed)</legend>{ch}</fieldset><button class="btn btn-primary">Save</button></form>',
             c=csrf(req), un=uname, fn=get("full_name"), em=get("email"), r=opts(list(sec.ROLES.items()), get("role", "employee")), d=opts(dept_pairs(req, "None"), get("department_id", "")), cap="{:g}".format(get("capacity_hours", 40)), ch=checks)


def _user_fields(req):
    role = req.form.get("role")
    if role not in sec.ROLES:
        raise HttpError(400, "Choose a valid role.")
    dept = opt_int(req.form.get("department_id"))
    if dept is not None:
        check_dept(req, dept)
    if role in ("dept_head", "team_lead", "employee") and dept is None:
        raise HttpError(400, "This role needs a department.")
    cap = _nonneg(req.form.get("capacity_hours"), "Capacity")
    return dict(full_name=required(req, "full_name", "Full name", 100), email=optional(req, "email", 150), role=role, department_id=dept,
                capacity_hours=40 if cap is None else min(cap, 80), perm_vendors=1 if req.form.get("perm_vendors") else 0,
                perm_contacts=1 if req.form.get("perm_contacts") else 0, perm_audit=1 if req.form.get("perm_audit") else 0,
                perm_vault=1 if req.form.get("perm_vault") else 0)


def _support_page(req, u):
    state = "On: the product owner can open this organisation." if u["is_active"] else "Off: the product owner cannot open this organisation."
    action = "deactivate" if u["is_active"] else "support-on"
    label = "Turn off support access" if u["is_active"] else "Allow support access"
    form = H('<form method="post" action="/admin/users/{}/{}">{}<button class="btn btn-sm">{}</button></form>', u["id"], action, csrf(req), label) if req.user["username"] != db.SUPPORT_USER else Safe("")
    return page(req, u["full_name"], H('<section class="card"><h2>Support access</h2><p>{}</p><p class="muted small">This account can view pages and help with tasks and settings. It cannot change users, permissions or passwords, and cannot use encrypted keys or see vendor contact details. Its actions appear in the audit log.</p>{}</section>', state, form), "users")


@route("POST", r"/admin/users/(\d+)/support-on")
def admin_support_on(req, uid):
    require_admin_change(req)
    conn = req.conn
    u = conn.execute("SELECT * FROM users WHERE id=? AND username=?", (int(uid), db.SUPPORT_USER)).fetchone()
    if u is None:
        raise HttpError(404, "User not found.")
    conn.execute("UPDATE users SET is_active=1 WHERE id=?", (u["id"],))
    req.audit("support.allowed", "user", u["id"])
    req.flash("Support access is on.")
    return redirect("/admin/users")


def _show_temp_password(req, user_name, password):
    body = H('<div class="card"><p>Temporary password for <b>{}</b>. Share it privately. It is shown only this once, and they must change it at first sign-in.</p><p><code class="secret">{}</code></p><p><a class="btn btn-primary" href="/admin/users">Done</a></p></div>', user_name, password)
    return page(req, "Temporary password", body, "users")


@route("GET", "/admin/users/new")
def admin_user_new_get(req):
    require_admin(req)
    return page(req, "New user", _user_form(req), "users")


@route("POST", "/admin/users/new")
def admin_user_new_post(req):
    require_admin_change(req)
    username = required(req, "username", "Username", 50)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", username):
        raise HttpError(400, "Usernames may use letters, digits, dots, hyphens and underscores.")
    if req.conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        raise HttpError(400, "That username is already taken.")
    f = _user_fields(req)
    check_user_limit(req)
    password = sec.generate_password()
    cur = req.conn.execute("INSERT INTO users(username,full_name,email,role,department_id,capacity_hours,perm_vendors,perm_contacts,perm_audit,perm_vault,pw_hash,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                           (username, f["full_name"], f["email"], f["role"], f["department_id"], f["capacity_hours"], f["perm_vendors"], f["perm_contacts"], f["perm_audit"], f["perm_vault"], sec.hash_password(password), db.now()))
    req.audit("user.created", "user", cur.lastrowid, "{} role {}".format(username, f["role"]))
    return _show_temp_password(req, f["full_name"], password)


@route("GET", r"/admin/users/(\d+)")
def admin_user_get(req, uid):
    require_admin(req)
    u = req.conn.execute("SELECT * FROM users WHERE id=?", (int(uid),)).fetchone()
    if u is None:
        raise HttpError(404, "User not found.")
    if u["username"] == db.SUPPORT_USER:
        return _support_page(req, u)
    locked = u["locked_until"] and u["locked_until"] > db.now()
    actions = H('<section class="card"><h2>Account</h2><p>{state}{lock}</p><div class="actions">'
                '<form method="post" action="/admin/users/{id}/reset" data-confirm="Generate a new temporary password? Their current sessions will end.">{c}<button class="btn btn-sm">{reset}</button></form>'
                '{toggle}</div></section>',
                state="Active. " if u["is_active"] else "Inactive; cannot sign in. ", lock="Locked after failed attempts." if locked else "", id=u["id"], c=csrf(req),
                reset="Reset password" if u["pw_hash"] else "Activate and create password",
                toggle=H('<form method="post" action="/admin/users/{id}/deactivate" data-confirm="Deactivate this user? They are signed out at once. Their task history stays.">{c}<button class="btn btn-ghost btn-sm danger">Deactivate</button></form>', id=u["id"], c=csrf(req)) if (u["is_active"] and u["id"] != req.user["id"]) else Safe(""))
    return page(req, u["full_name"], J([_user_form(req, u), actions]), "users")


def _active_admins(conn):
    return conn.execute("SELECT COUNT(*) c FROM users WHERE role='super_admin' AND is_active=1 AND username<>?", (db.SUPPORT_USER,)).fetchone()["c"]


@route("POST", r"/admin/users/(\d+)")
def admin_user_post(req, uid):
    require_admin_change(req)
    u = req.conn.execute("SELECT * FROM users WHERE id=?", (int(uid),)).fetchone()
    if u is None:
        raise HttpError(404, "User not found.")
    if u["username"] == db.SUPPORT_USER:
        raise HttpError(400, "The Platform support account's role and permissions are fixed.")
    f = _user_fields(req)
    if u["role"] == "super_admin" and f["role"] != "super_admin" and _active_admins(req.conn) <= 1:
        raise HttpError(400, "This is the last Super Administrator. Appoint another before changing this role.")
    changed = ["{}: {!r} -> {!r}".format(k, u[k], v) for k, v in f.items() if u[k] != v]
    req.conn.execute("UPDATE users SET full_name=?,email=?,role=?,department_id=?,capacity_hours=?,perm_vendors=?,perm_contacts=?,perm_audit=?,perm_vault=? WHERE id=?",
                     (f["full_name"], f["email"], f["role"], f["department_id"], f["capacity_hours"], f["perm_vendors"], f["perm_contacts"], f["perm_audit"], f["perm_vault"], u["id"]))
    if changed:
        req.audit("user.updated", "user", u["id"], "; ".join(changed))
    if (u["role"] != f["role"] or (u["perm_vault"] and not f["perm_vault"])) and u["id"] != req.user["id"]:
        sec.revoke_user_sessions(req.conn, u["id"])
    req.flash("User saved.")
    return redirect("/admin/users")


@route("POST", r"/admin/users/(\d+)/reset")
def admin_user_reset(req, uid):
    require_admin_change(req)
    u = req.conn.execute("SELECT * FROM users WHERE id=?", (int(uid),)).fetchone()
    if u is None:
        raise HttpError(404, "User not found.")
    if u["username"] == db.SUPPORT_USER:
        raise HttpError(400, "The Platform support account has no password. Deactivate it to turn off support access.")
    if not u["is_active"]:
        check_user_limit(req)
    password = sec.generate_password()
    req.conn.execute("UPDATE users SET pw_hash=?, must_change_password=1, is_active=1, failed_logins=0, locked_until=NULL WHERE id=?", (sec.hash_password(password), u["id"]))
    if u["id"] != req.user["id"]:
        sec.revoke_user_sessions(req.conn, u["id"])
    req.audit("user.password_reset", "user", u["id"], u["username"])
    return _show_temp_password(req, u["full_name"], password)


@route("POST", r"/admin/users/(\d+)/deactivate")
def admin_user_deactivate(req, uid):
    require_admin_change(req)
    u = req.conn.execute("SELECT * FROM users WHERE id=?", (int(uid),)).fetchone()
    if u is None:
        raise HttpError(404, "User not found.")
    if u["id"] == req.user["id"]:
        raise HttpError(400, "You cannot deactivate your own account.")
    if u["role"] == "super_admin" and u["username"] != db.SUPPORT_USER and _active_admins(req.conn) <= 1:
        raise HttpError(400, "This is the last Super Administrator.")
    req.conn.execute("UPDATE users SET is_active=0 WHERE id=?", (u["id"],))
    sec.revoke_user_sessions(req.conn, u["id"])
    req.audit("user.deactivated", "user", u["id"], u["username"])
    req.flash("{} deactivated.".format(u["full_name"]))
    return redirect("/admin/users")


@route("POST", "/admin/settings")
def admin_settings(req):
    require_admin_change(req)
    value = req.form.get("employee_visibility")
    if value not in ("assigned", "department"):
        raise HttpError(400, "Invalid setting.")
    req.conn.execute("UPDATE settings SET value=? WHERE key='employee_visibility'", (value,))
    req.audit("settings.employee_visibility", detail=value)
    req.flash("Setting saved.")
    return redirect("/admin/users")


@route("POST", "/admin/departments")
def admin_department(req):
    require_admin_change(req)
    name = required(req, "name", "Name", 80)
    if req.conn.execute("SELECT 1 FROM departments WHERE name=?", (name,)).fetchone():
        raise HttpError(400, "That department already exists.")
    cur = req.conn.execute("INSERT INTO departments(name) VALUES(?)", (name,))
    req.audit("department.created", "department", cur.lastrowid, name)
    req.flash("Department added.")
    return redirect("/admin/users")


# ---------- audit and export ----------

@route("GET", "/audit")
def audit_page(req):
    require(_can_audit(req.user))
    q = req.query
    where, params = ["1=1"], []
    if q.get("action"):
        where.append("action LIKE ?")
        params.append(q["action"].replace("%", "") + "%")
    if q.get("user"):
        where.append("username=?")
        params.append(q["user"])
    rows = req.conn.execute("SELECT * FROM audit_log WHERE {} ORDER BY id DESC LIMIT 300".format(" AND ".join(where)), params).fetchall()
    trs = J(H('<tr><td class="nowrap small">{}</td><td>{}</td><td>{}</td><td class="small">{}</td><td class="tl small">{}</td><td class="small">{}</td></tr>',
              r["at"], r["username"] or "—", r["action"], "{} {}".format(r["entity"], r["entity_id"]) if r["entity"] else "—", r["detail"] or "", r["ip"] or "") for r in rows)
    filt = H('<form class="filters card" method="get"><label>Action starts with<input name="action" value="{}" placeholder="task. or login."></label><label>Username<input name="user" value="{}"></label><button class="btn btn-sm">Filter</button></form>', q.get("action", ""), q.get("user", ""))
    table = H('<div class="table-wrap"><table><thead><tr><th>When</th><th>User</th><th>Action</th><th>Record</th><th>Detail</th><th>IP</th></tr></thead><tbody>{}</tbody></table></div>', trs)
    return page(req, "Audit log", J([H('<p class="muted small">Append-only: the database refuses changes or deletions. Latest 300 entries.</p>'), filt, table]), "audit")


def _csv_safe(v):
    """Stops spreadsheets from running exported text as a formula."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@route("GET", "/export/tasks.csv")
def export_tasks(req):
    rows = visible_tasks(req)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["ID", "Task", "Category", "Department", "Owner", "Priority", "Status", "Progress %", "Steps done", "Steps total", "Est hours", "Actual hours", "Start", "Deadline", "Open pendencies", "Overdue"])
    for t in rows:
        w.writerow([_csv_safe(x) for x in (t["code"], t["title"], t["category"], t["department"], t["assignee"], t["priority"], t["status"], t["progress"], t["done_steps"], t["total_steps"], t["est_hours"], t["actual_hours"], t["start_date"], t["due_date"], t["open_pend"], "Yes" if t["overdue"] else "No")])
    req.audit("export.tasks", detail="{} rows".format(len(rows)))
    return Response("﻿" + out.getvalue(), ctype="text/csv; charset=utf-8", headers=[("Content-Disposition", 'attachment; filename="tasks.csv"')])


from . import platform, projects, vendors  # noqa: E402,F401 - registers their routes
