"""The platform owner's console: create brands, suspend them and open them. Each brand keeps its own database."""
import hashlib
import re
import secrets
from datetime import datetime, timedelta

from . import db, security as sec
from .web import origin_for
from .views import H, HttpError, J, Safe, bar, csrf, fmt_date, optional, opts, page, redirect, required, route, tile


def _usage(slug):
    db.use_brand(slug)
    conn = db.connect()
    try:
        users = conn.execute("SELECT COUNT(*) c FROM users WHERE is_active=1 AND username<>?", (db.SUPPORT_USER,)).fetchone()["c"]
        t = conn.execute("SELECT COUNT(*) n, COALESCE(SUM(status='Completed'),0) done, COALESCE(SUM(progress),0) p FROM task_v").fetchone()
        last = conn.execute("SELECT MAX(last_login) m FROM users WHERE username<>?", (db.SUPPORT_USER,)).fetchone()["m"]
        return dict(users=users, tasks=t["n"], done=t["done"], progress=round(t["p"] / t["n"]) if t["n"] else 0, last=last)
    finally:
        conn.close()
        db.use_platform()


def _brand(brand_id):
    conn = db.platform_conn()
    try:
        b = conn.execute("SELECT * FROM brands WHERE id=?", (brand_id,)).fetchone()
    finally:
        conn.close()
    if b is None:
        raise HttpError(404, "Organisation not found.")
    return b


def _org_view(slug):
    """A summary for the owner: its projects and team size, without task content."""
    db.use_brand(slug)
    conn = db.connect()
    try:
        projects = conn.execute("SELECT p.name,p.status,COUNT(t.id) n,COALESCE(SUM(t.status='Completed'),0) done,COALESCE(SUM(t.progress),0) prog,COALESCE(SUM(t.status='Blocked'),0) blocked FROM projects p LEFT JOIN task_v t ON t.project_id=p.id GROUP BY p.id ORDER BY p.name").fetchall()
        roles = conn.execute("SELECT role,COUNT(*) c FROM users WHERE is_active=1 AND username<>? GROUP BY role", (db.SUPPORT_USER,)).fetchall()
        depts = conn.execute("SELECT COUNT(*) c FROM departments WHERE is_active=1").fetchone()["c"]
        vendors = conn.execute("SELECT COUNT(*) c FROM vm_vendors").fetchone()["c"]
    finally:
        conn.close()
        db.use_platform()
    tiles = H('<section class="tiles">{}</section>', J([tile("Projects", len(projects)), tile("Active team", sum(r["c"] for r in roles), ", ".join("{} {}".format(r["c"], sec.ROLES[r["role"]]) for r in roles)), tile("Departments", depts), tile("Vendors", vendors)]))
    rows = J(H('<tr><td class="tl">{}</td><td>{}</td><td class="mcell">{}</td><td class="num">{}/{}</td><td class="num">{}</td></tr>', p["name"], p["status"], bar(round(p["prog"] / p["n"]) if p["n"] else 0), p["done"], p["n"], p["blocked"]) for p in projects)
    return J([tiles, H('<section class="card"><h2>Projects</h2><div class="table-wrap"><table><thead><tr><th>Project</th><th>Status</th><th>Progress</th><th class="num">Done</th><th class="num">Blocked</th></tr></thead><tbody>{}</tbody></table></div></section>', rows)])


@route("GET", "/platform")
def console(req):
    return redirect("/platform/")


@route("GET", "/platform/")
def brands_page(req):
    brands = db.list_brands()
    usage = {b["slug"]: _usage(b["slug"]) for b in brands}
    trs = J(H('<tr class="{cls}"><td class="tl"><a href="/platform/brands/{id}"><b>{n}</b></a><div class="muted small"><a href="{url}">{url}</a></div><form method="post" action="/platform/brands/{id}/open" class="inline">{c}<button class="btn btn-primary btn-sm">Open</button></form></td><td>{st}</td><td class="small">{plan}</td><td class="num">{u}{lim}</td><td class="num">{d}/{t}</td><td class="num">{p}%</td><td class="small nowrap">{last}</td></tr>',
              cls="row-off" if b["status"] != "Active" else "", id=b["id"], n=b["name"], url=origin_for(req, b["slug"]) + "/login",
              st=H('<span class="badge st-done">✓ Active</span>') if b["status"] == "Active" else H('<span class="badge st-block">■ Suspended</span>'), plan=b["plan"] or "—",
              u=usage[b["slug"]]["users"], lim=" / {}".format(b["user_limit"]) if b["user_limit"] else "", d=usage[b["slug"]]["done"], t=usage[b["slug"]]["tasks"], p=usage[b["slug"]]["progress"], last=(usage[b["slug"]]["last"] or "Never")[:16], c=csrf(req)) for b in brands)
    tiles = H('<section class="tiles">{}</section>', J([tile("Organisations", len(brands), "{} active".format(sum(b["status"] == "Active" for b in brands))),
                                                         tile("Active users", sum(u["users"] for u in usage.values())), tile("Tasks", sum(u["tasks"] for u in usage.values()))]))
    add = H('<details class="card"{op}><summary>Add an organisation</summary><form method="post" action="/platform/brands/new" class="form">{c}<div class="form-row"><label>Organisation name<input name="name" required maxlength="100"></label>'
            '<label>Web address name<input name="slug" required maxlength="40" pattern="[a-z0-9][a-z0-9-]+[a-z0-9]" placeholder="acme-finance"><span class="help">Lowercase letters, digits and hyphens. Cannot be changed later.</span></label><label>Task ID prefix<input name="task_prefix" maxlength="6" placeholder="ACME"></label></div>'
            '<div class="form-row"><label>Contact name<input name="contact_name" maxlength="100"></label><label>Contact email<input type="email" name="contact_email" maxlength="150"></label><label>Plan<input name="plan" maxlength="60"></label><label>User limit (0 = none)<input type="number" min="0" max="100000" name="user_limit" value="0"></label></div>'
            '<button class="btn btn-primary btn-sm">Create organisation</button></form></details>', op=Safe("") if brands else Safe(" open"), c=csrf(req))
    table = H('<div class="table-wrap"><table><thead><tr><th>Organisation</th><th>Status</th><th>Plan</th><th class="num">Users</th><th class="num">Tasks done</th><th class="num">Progress</th><th>Last sign-in</th></tr></thead><tbody>{}</tbody></table></div>', trs)
    return page(req, "Organisations", J([tiles, add, table]), "brands")


@route("POST", "/platform/brands/new")
def brand_new(req):
    name = required(req, "name", "Organisation name", 100)
    slug = req.form.get("slug", "").lower()
    if not db.SLUG_RE.fullmatch(slug) or slug in db.RESERVED_SLUGS:
        raise HttpError(400, "Use 3 to 40 lowercase letters, digits and hyphens for the web address name. That name may also be reserved.")
    if db.get_brand(slug):
        raise HttpError(400, "That web address name is already taken.")
    prefix = req.form.get("task_prefix", "").upper()
    if prefix and not re.fullmatch(r"[A-Z]{1,6}", prefix):
        raise HttpError(400, "The task ID prefix must be 1 to 6 letters.")
    limit = req.form.get("user_limit", "0") or "0"
    if not re.fullmatch(r"\d{1,6}", limit):
        raise HttpError(400, "User limit must be a whole number.")
    contact = optional(req, "contact_name", 100)
    email = optional(req, "contact_email", 150)
    db.create_brand_storage(slug, name, prefix or None, plan=optional(req, "plan", 60), user_limit=int(limit), contact_name=contact, contact_email=email)
    password = sec.generate_password()
    db.use_brand(slug)
    conn = db.connect()
    conn.execute("INSERT INTO users(username,full_name,email,role,pw_hash,perm_vendors,perm_contacts,perm_audit,created_at) VALUES('admin',?,?,'super_admin',?,1,1,1,?)",
                 (contact or "Administrator", email, sec.hash_password(password), db.now()))
    db.audit(conn, None, req.ip, "brand.created", detail="by platform user {}".format(req.user["username"]))
    conn.commit()
    conn.close()
    db.use_platform()
    req.audit("brand.created", "brand", None, slug)
    body = H('<div class="card"><p><b>{n}</b> is ready. Give these to its administrator privately. The password is shown only this once, and must be changed at first sign-in.</p>'
             '<dl class="kv"><dt>Sign-in page</dt><dd><a href="{u}">{u}</a></dd><dt>Username</dt><dd>admin</dd><dt>Temporary password</dt><dd><code class="secret">{p}</code></dd></dl><p><a class="btn btn-primary" href="/platform/">Done</a></p></div>', n=name, u=origin_for(req, slug) + "/login", p=password)
    return page(req, "Organisation created", body, "brands")


@route("GET", r"/platform/brands/(\d+)")
def brand_get(req, bid):
    b = _brand(int(bid))
    form = H('<form method="post" class="card form">{c}<div class="form-row"><label>Organisation name<input name="name" value="{n}" required maxlength="100"></label><label>Status<select name="status">{st}</select></label><label>Plan<input name="plan" value="{pl}" maxlength="60"></label><label>User limit (0 = none)<input type="number" min="0" name="user_limit" value="{lim}"></label></div>'
             '<div class="form-row"><label>Contact name<input name="contact_name" value="{cn}" maxlength="100"></label><label>Contact email<input type="email" name="contact_email" value="{ce}" maxlength="150"></label><label>Custom domain<input name="domain" value="{dm}" maxlength="200" placeholder="projects.brand.com"><span class="help">Needs DNS and an HTTPS certificate for that name on the server.</span></label></div>'
             '<label>Internal notes<textarea name="notes" rows="2">{nt}</textarea></label><button class="btn btn-primary btn-sm">Save</button></form>',
             c=csrf(req), n=b["name"], st=opts([("Active", "Active"), ("Suspended", "Suspended: nobody can sign in")], b["status"]), pl=b["plan"], lim=b["user_limit"], cn=b["contact_name"], ce=b["contact_email"], dm=b["domain"], nt=b["notes"])
    info = H('<p class="muted">Sign-in page: <a href="{u}">{u}</a> · created {w}</p>', u=origin_for(req, b["slug"]) + "/login", w=fmt_date(b["created_at"]))
    opener = H('<form method="post" action="/platform/brands/{}/open">{}<button class="btn btn-primary btn-sm">Open organisation</button></form>', b["id"], csrf(req))
    return page(req, b["name"], J([H('<p><a href="/platform/">← All organisations</a></p>'), info, opener if b["status"] == "Active" else Safe(""), _org_view(b["slug"]), form]), "brands")


@route("POST", r"/platform/brands/(\d+)")
def brand_post(req, bid):
    b = _brand(int(bid))
    status = req.form.get("status")
    if status not in ("Active", "Suspended"):
        raise HttpError(400, "Invalid status.")
    limit = req.form.get("user_limit", "0") or "0"
    domain = req.form.get("domain", "").lower() or None
    if not re.fullmatch(r"\d{1,6}", limit):
        raise HttpError(400, "User limit must be a whole number.")
    if domain and not re.fullmatch(r"([a-z0-9-]{1,63}\.)+[a-z]{2,63}", domain):
        raise HttpError(400, "Custom domain must be a host name such as projects.brand.com.")
    conn = db.platform_conn()
    try:
        if domain and conn.execute("SELECT 1 FROM brands WHERE domain=? AND id<>?", (domain, b["id"])).fetchone():
            raise HttpError(400, "Another brand already uses that domain.")
        conn.execute("UPDATE brands SET name=?,status=?,plan=?,user_limit=?,domain=?,contact_name=?,contact_email=?,notes=? WHERE id=?",
                     (required(req, "name", "Organisation name", 100), status, optional(req, "plan", 60), int(limit), domain, optional(req, "contact_name", 100), optional(req, "contact_email", 150), optional(req, "notes"), b["id"]))
        conn.commit()
    finally:
        conn.close()
    req.audit("brand.updated", "brand", b["id"], "{} status {}".format(b["slug"], status))
    req.flash("Organisation saved.")
    return redirect("/platform/")


@route("POST", r"/platform/brands/(\d+)/open")
def brand_open(req, bid):
    """Signs the platform owner in as the brand's visible support account. It has no access to encrypted keys or contacts."""
    b = _brand(int(bid))
    if b["status"] != "Active":
        raise HttpError(400, "Reactivate this brand before opening it.")
    db.use_brand(b["slug"])
    conn = db.connect()
    try:
        u = conn.execute("SELECT * FROM users WHERE username=?", (db.SUPPORT_USER,)).fetchone()
        if u is None:
            conn.execute("INSERT INTO users(username,full_name,role,must_change_password,created_at) VALUES(?,'Platform support','super_admin',0,?)", (db.SUPPORT_USER, db.now()))
            u = conn.execute("SELECT * FROM users WHERE username=?", (db.SUPPORT_USER,)).fetchone()
        elif not u["is_active"]:
            raise HttpError(403, "This brand has turned off platform support access.")
        # Whatever happened before, this account always enters with no sensitive permissions.
        conn.execute("UPDATE users SET perm_vendors=0, perm_contacts=0, perm_audit=0, perm_vault=0 WHERE id=?", (u["id"],))
        code = secrets.token_urlsafe(32)
        expires = (datetime.now() + timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("DELETE FROM handoffs WHERE expires_at<?", (db.now(),))
        conn.execute("INSERT INTO handoffs VALUES(?,?,?)", (hashlib.sha256(code.encode()).hexdigest(), u["id"], expires))
        db.audit(conn, u, req.ip, "support.opened", detail="platform user {}".format(req.user["username"]))
        conn.commit()
    finally:
        conn.close()
        db.use_platform()
    req.audit("brand.opened", "brand", b["id"], b["slug"])
    # A link rather than a redirect: the content security policy rightly stops a form redirecting to another address.
    link = "{}/handoff?code={}".format(origin_for(req, b["slug"]), code)
    return page(req, "Open " + b["name"], H('<div class="card"><p>You will enter as Platform support, and your actions appear in its audit log. This link works once, for 60 seconds.</p><p><a class="btn btn-primary" data-autofollow href="{}">Go to {}</a></p></div>', link, b["name"]), "brands")


@route("GET", "/platform/audit")
def platform_audit(req):
    rows = req.conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 300").fetchall()
    trs = J(H('<tr><td class="nowrap small">{}</td><td>{}</td><td>{}</td><td class="tl small">{}</td><td class="small">{}</td></tr>', r["at"], r["username"] or "—", r["action"], r["detail"] or "", r["ip"] or "") for r in rows)
    return page(req, "Platform audit log", H('<div class="table-wrap"><table><thead><tr><th>When</th><th>User</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead><tbody>{}</tbody></table></div>', trs), "paudit")
