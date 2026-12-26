"""Projects inside one organisation, the switcher that scopes every page to one of them, and the team list."""
from . import db, security as sec
from .views import (H, HttpError, J, Safe, _people_for_owner, bar, csrf, fmt_date, opt_int, optional, opts, page, parse_date, redirect,
                    require, required, route, visible_tasks)

STATUSES = ["Active", "On Hold", "Completed", "Archived"]


def _can_manage(req):
    return sec.is_manager(req.user)


def _project(req, pid):
    p = req.conn.execute("SELECT p.*, u.full_name owner FROM projects p LEFT JOIN users u ON u.id=p.owner_id WHERE p.id=?", (pid,)).fetchone()
    if p is None:
        raise HttpError(404, "Project not found.")
    return p


def _values(req):
    status = req.form.get("status", "Active")
    if status not in STATUSES:
        raise HttpError(400, "Choose a valid status.")
    start, target = parse_date(req.form.get("start_date"), "Start date"), parse_date(req.form.get("target_date"), "Target date")
    if start and target and target < start:
        raise HttpError(400, "The target date cannot be before the start date.")
    owner = opt_int(req.form.get("owner_id"))
    if owner is not None and not req.conn.execute("SELECT 1 FROM users WHERE id=?", (owner,)).fetchone():
        raise HttpError(400, "Choose a valid owner.")
    return required(req, "name", "Project name", 120), optional(req, "description", 1000), status, owner, start, target


def _form(req, p, action, submit):
    g = lambda k, d="": p[k] if p is not None and p[k] is not None else d
    return H('<form method="post" action="{a}" class="form">{c}<div class="form-row"><label>Project name<input name="name" value="{n}" required maxlength="120"></label><label>Status<select name="status">{s}</select></label><label>Owner<select name="owner_id">{o}</select></label></div>'
             '<div class="form-row"><label>Start date<input type="date" name="start_date" value="{st}"></label><label>Target date<input type="date" name="target_date" value="{t}"></label></div>'
             '<label>Description<textarea name="description" rows="2" maxlength="1000">{d}</textarea></label><button class="btn btn-primary btn-sm">{sub}</button></form>',
             a=action, c=csrf(req), n=g("name"), s=opts([(x, x) for x in STATUSES], g("status", "Active")), o=opts(_people_for_owner(req), g("owner_id", "")), st=g("start_date"), t=g("target_date"), d=g("description"), sub=submit)


@route("GET", "/projects")
def projects_page(req):
    tasks = visible_tasks(req, all_projects=True)
    stats = {}
    for t in tasks:
        s = stats.setdefault(t["project_id"], [0, 0, 0, 0])
        s[0] += 1
        s[1] += t["progress"]
        s[2] += t["status"] == "Completed"
        s[3] += t["status"] == "Blocked"
    rows = req.conn.execute("SELECT p.*, u.full_name owner FROM projects p LEFT JOIN users u ON u.id=p.owner_id ORDER BY p.status='Archived', p.name").fetchall()
    if not _can_manage(req):
        rows = [p for p in rows if p["id"] in stats]
    current = req.session["project_id"]

    def row(p):
        n, total, done, blocked = stats.get(p["id"], [0, 0, 0, 0])
        edit = H('<details class="step-edit"><summary>Edit</summary>{}</details>', _form(req, p, "/projects/{}".format(p["id"]), "Save project")) if _can_manage(req) else Safe("")
        open_form = H('<form method="post" action="/project/select" class="inline">{}<input type="hidden" name="project_id" value="{}"><button class="btn btn-sm{}">{}</button></form>', csrf(req), p["id"], " btn-primary" if p["id"] != current else "", "Open" if p["id"] != current else "Showing")
        return H('<tr><td class="tl"><b>{n}</b><div class="muted small">{d}</div>{e}</td><td>{s}</td><td>{o}</td><td class="mcell">{b}<div class="muted small">{dn}/{t} tasks · {bl} blocked</div></td><td class="small nowrap">{tg}</td><td>{f}</td></tr>',
                 n=p["name"], d=p["description"] or "", e=edit, s=p["status"], o=p["owner"] or "—", b=bar(round(total / n) if n else 0), dn=done, t=n, bl=blocked, tg=fmt_date(p["target_date"]), f=open_form)
    add = H('<details class="card"><summary>Add a project</summary>{}</details>', _form(req, None, "/projects/new", "Create project")) if _can_manage(req) else Safe("")
    table = H('<div class="table-wrap"><table><thead><tr><th>Project</th><th>Status</th><th>Owner</th><th>Progress</th><th>Target</th><th></th></tr></thead><tbody>{}</tbody></table></div>', J(row(p) for p in rows)) if rows else H('<p class="empty">No projects to show.</p>')
    note = H('<p class="muted small">Departments, team, vendors and time standards are shared across projects. Tasks, dashboards and pendencies follow the project you choose in the sidebar.</p>')
    return page(req, "Projects", J([note, add, table]), "projects")


@route("POST", "/projects/new")
def project_new(req):
    require(_can_manage(req), "Only a project manager or administrator can create projects.")
    name, desc, status, owner, start, target = _values(req)
    if req.conn.execute("SELECT 1 FROM projects WHERE name=?", (name,)).fetchone():
        raise HttpError(400, "A project with that name already exists.")
    cur = req.conn.execute("INSERT INTO projects(name,description,status,owner_id,start_date,target_date,created_at) VALUES(?,?,?,?,?,?,?)", (name, desc, status, owner, start, target, db.now()))
    req.conn.execute("UPDATE sessions SET project_id=? WHERE token_hash=?", (cur.lastrowid, req.session["token_hash"]))
    req.audit("project.created", "project", cur.lastrowid, name)
    req.flash("Project created. You are now viewing it.")
    return redirect("/projects")


@route("POST", r"/projects/(\d+)")
def project_save(req, pid):
    require(_can_manage(req), "Only a project manager or administrator can change projects.")
    p = _project(req, int(pid))
    name, desc, status, owner, start, target = _values(req)
    if req.conn.execute("SELECT 1 FROM projects WHERE name=? AND id<>?", (name, p["id"])).fetchone():
        raise HttpError(400, "A project with that name already exists.")
    req.conn.execute("UPDATE projects SET name=?,description=?,status=?,owner_id=?,start_date=?,target_date=? WHERE id=?", (name, desc, status, owner, start, target, p["id"]))
    req.audit("project.updated", "project", p["id"], "{}: {}".format(name, status))
    req.flash("Project saved.")
    return redirect("/projects")


@route("POST", "/project/select")
def project_select(req):
    pid = opt_int(req.form.get("project_id"))
    if pid is not None:
        _project(req, pid)
    req.conn.execute("UPDATE sessions SET project_id=? WHERE token_hash=?", (pid, req.session["token_hash"]))
    return redirect("/")


@route("GET", "/team")
def team_page(req):
    """Managers see everyone; everyone else sees their own department."""
    u, conn = req.user, req.conn
    where, params = "x.username<>?", [db.SUPPORT_USER]
    if not sec.is_manager(u):
        where += " AND x.is_active=1 AND x.department_id=?"
        params.append(u["department_id"])
    rows = conn.execute(
        "SELECT x.id,x.full_name,x.role,x.is_active,x.email,d.name dept, "
        "(SELECT COUNT(*) FROM tasks t WHERE t.assignee_id=x.id AND t.approved_at IS NULL) open_tasks, "
        "(SELECT COUNT(*) FROM pendencies p WHERE p.pending_user_id=x.id AND p.resolved_at IS NULL) pending "
        "FROM users x LEFT JOIN departments d ON d.id=x.department_id WHERE {} ORDER BY d.name, x.full_name".format(where), params).fetchall()
    show_work = sec.is_manager(u) or sec.is_dept_manager(u)
    head = H('<th class="num">Open tasks</th><th class="num">Pending with them</th>') if show_work else Safe("")

    def row(p):
        work = H('<td class="num">{}</td><td class="num">{}</td>', p["open_tasks"], p["pending"]) if show_work else Safe("")
        name = H('<a href="/admin/users/{}">{}</a>', p["id"], p["full_name"]) if u["role"] == "super_admin" else p["full_name"]
        return H('<tr class="{cls}"><td class="tl">{n}</td><td>{r}</td><td>{d}</td><td>{s}</td>{w}</tr>', cls="row-off" if not p["is_active"] else "", n=name, r=sec.ROLES[p["role"]], d=p["dept"] or "—",
                 s=H('<span class="badge st-done">✓ Active</span>') if p["is_active"] else H('<span class="badge st-new">Inactive</span>'), w=work)
    add = H('<p class="right"><a class="btn btn-primary" href="/admin/users/new">Add a team member</a></p>') if u["role"] == "super_admin" else Safe("")
    table = H('<div class="table-wrap"><table><thead><tr><th>Name</th><th>Role</th><th>Department</th><th>Status</th>{}</tr></thead><tbody>{}</tbody></table></div>', head, J(row(p) for p in rows))
    return page(req, "Team", J([add, table]), "team")
