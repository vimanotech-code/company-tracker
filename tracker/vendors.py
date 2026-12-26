"""Vendor management: one vendor, many agreements, contacts under each vendor, and multi-vendor coverage per function."""
import csv
import io
import os
import re
from datetime import date, timedelta

from . import db
from .views import (H, HttpError, J, Response, Safe, _can_apis, _can_edit_apis, _can_edit_vendors, _can_vendors, _csv_safe, _vendor_tabs,
                    attachment_path, badge, bar, csrf, dept_pairs, fmt_date, opt_int, optional, opts, page, parse_date, redirect, require,
                    required, route, store_upload, tile, user_pairs, visible_tasks)

CATEGORIES = ["KYC & identity", "Credit bureau", "Account aggregator", "Bank statement analysis", "Payments & banking", "SMS, WhatsApp & email",
              "Voice & dialer", "Cloud & infrastructure", "Security & compliance", "Marketing & analytics", "Software", "Other"]
STATUSES = ["Prospect", "Onboarding", "Active", "On Hold", "Terminated"]
CRITICALITY = ["Critical", "High", "Medium", "Low"]
AGR_STATUS = ["Not Started", "Draft", "Legal Review", "Sent to Vendor", "Signed", "Countersigned", "Expired", "Terminated"]
AGR_TYPES = ["Service agreement", "MSA", "NDA", "Statement of work", "Addendum", "Data processing agreement", "Order form", "Other"]
CYCLES = ["", "Monthly", "Quarterly", "Half-yearly", "Yearly", "Usage based", "One time"]
CONTACT_TYPES = ["General", "Sales", "Technical", "Accounts", "Legal", "Escalation L1", "Escalation L2", "Account manager"]
ACTIVITY = ["Meeting", "Call", "Email", "Escalation", "SLA breach", "Incident", "Decision", "Other"]
DOC_TYPES = ["Agreement", "NDA", "Security report", "Insurance", "Compliance certificate", "Invoice", "Other"]
SECURITY = ["Not reviewed", "In review", "Passed", "Passed with conditions", "Failed"]
DATA_ACCESS = ["None", "Business data", "Customer personal data", "Customer financial data"]
ROLES = ["Primary", "Backup", "Available", "Evaluating", "Retired"]


def _vendor(req, vid):
    v = req.conn.execute("SELECT v.*, u.full_name owner, d.name dept FROM vm_vendors v LEFT JOIN users u ON u.id=v.owner_id LEFT JOIN departments d ON d.id=v.department_id WHERE v.id=?", (vid,)).fetchone()
    if v is None:
        raise HttpError(404, "Vendor not found.")
    return v


def _people(req):
    return user_pairs(req.conn.execute("SELECT id,full_name FROM users WHERE is_active=1 AND username<>? ORDER BY full_name", (db.SUPPORT_USER,)).fetchall())


def _pairs(values):
    return [(v, v or "—") for v in values]


def _choice(req, field, allowed, label):
    v = req.form.get(field, "")
    if v not in allowed:
        raise HttpError(400, "Choose a valid {}.".format(label))
    return v


def _user(req, field):
    uid = opt_int(req.form.get(field))
    if uid is not None and not req.conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
        raise HttpError(400, "Choose a valid person.")
    return uid


def _amount(req, field):
    v = req.form.get(field, "").replace(",", "")
    if not v:
        return None
    try:
        n = float(v)
    except ValueError:
        raise HttpError(400, "Amount must be a number.")
    if not 0 <= n < 1e13:
        raise HttpError(400, "Amount is out of range.")
    return n


def _money(v):
    return "—" if v is None else "₹{:,.0f}".format(v)


def _days_left(d):
    return (date.fromisoformat(d) - date.today()).days


def _expiry_label(a):
    if not a["expiry_date"]:
        return H('<span class="muted">No expiry set</span>')
    left = _days_left(a["expiry_date"])
    if left < 0:
        return H('<span class="late">Expired {} · {} d ago</span>', fmt_date(a["expiry_date"]), -left)
    if left <= max(a["notice_days"] or 0, 30):
        return H('<span class="warn-text">{} · {} d left</span>', fmt_date(a["expiry_date"]), left)
    return H('{} <span class="muted small">· {} d left</span>', fmt_date(a["expiry_date"]), left)


def _state(text, kind):
    icon = {"done": "✓", "prog": "◐", "wait": "⧗", "block": "■", "new": "○"}[kind]
    return H('<span class="badge st-{}"><span aria-hidden="true">{}</span> {}</span>', kind, icon, text)


def _agr_badge(status):
    return _state(status, {"Countersigned": "done", "Signed": "wait", "Expired": "block", "Terminated": "block", "Not Started": "new"}.get(status, "prog"))


def _vendor_badge(status):
    return _state(status, {"Active": "done", "Onboarding": "prog", "Prospect": "new", "On Hold": "wait", "Terminated": "block"}[status])


def _alerts(req):
    """What a PMO needs to act on across all vendors."""
    conn, today = req.conn, date.today()
    out = []
    for a in conn.execute("SELECT a.*, v.name vendor FROM vm_agreements a JOIN vm_vendors v ON v.id=a.vendor_id WHERE a.expiry_date IS NOT NULL AND a.expiry_date<=? AND a.status<>'Terminated' ORDER BY a.expiry_date", ((today + timedelta(days=90)).isoformat(),)):
        left = _days_left(a["expiry_date"])
        out.append(("block" if left < 30 else "wait", a["vendor_id"], a["vendor"], "{} {}".format(a["title"], "expired {} d ago".format(-left) if left < 0 else "expires in {} d".format(left))))
    for p in conn.execute("SELECT p.*, v.name vendor FROM vm_payments p JOIN vm_vendors v ON v.id=p.vendor_id WHERE p.paid_on IS NULL AND p.due_date IS NOT NULL AND p.due_date<=? ORDER BY p.due_date", ((today + timedelta(days=7)).isoformat(),)):
        left = _days_left(p["due_date"])
        out.append(("block" if left < 0 else "wait", p["vendor_id"], p["vendor"], "Payment {} {}".format(p["reference"], "overdue by {} d".format(-left) if left < 0 else "due in {} d".format(left))))
    for f in conn.execute("SELECT f.*, v.name vendor FROM vm_activity f JOIN vm_vendors v ON v.id=f.vendor_id WHERE f.follow_up_done=0 AND f.follow_up_date IS NOT NULL AND f.follow_up_date<=? ORDER BY f.follow_up_date", (today.isoformat(),)):
        out.append(("wait", f["vendor_id"], f["vendor"], "Follow-up due: {}".format(f["summary"][:70])))
    return out


@route("GET", "/vendors")
def vendors_list(req):
    require(_can_vendors(req.user))
    conn, q = req.conn, req.query
    where, params = ["1=1"], []
    if q.get("status") in STATUSES:
        where.append("v.status=?")
        params.append(q["status"])
    if q.get("category") in CATEGORIES:
        where.append("v.category=?")
        params.append(q["category"])
    if q.get("criticality") in CRITICALITY:
        where.append("v.criticality=?")
        params.append(q["criticality"])
    if q.get("q"):
        where.append("(v.name LIKE ? OR v.legal_name LIKE ?)")
        like = "%" + q["q"].replace("%", "") + "%"
        params += [like, like]
    rows = conn.execute(
        "SELECT v.*, u.full_name owner, "
        "(SELECT COUNT(*) FROM vm_agreements a WHERE a.vendor_id=v.id) agr_total, "
        "(SELECT COUNT(*) FROM vm_agreements a WHERE a.vendor_id=v.id AND a.status='Countersigned') agr_done, "
        "(SELECT MIN(a.expiry_date) FROM vm_agreements a WHERE a.vendor_id=v.id AND a.expiry_date IS NOT NULL AND a.status<>'Terminated') next_expiry, "
        "(SELECT COUNT(*) FROM apis x WHERE x.vendor_id=v.id) api_total, "
        "(SELECT COUNT(*) FROM apis x WHERE x.vendor_id=v.id AND x.stage='Live') api_live, "
        "(SELECT COUNT(*) FROM pendencies p WHERE p.pending_vendor_id=v.id AND p.resolved_at IS NULL) pending, "
        "(SELECT ROUND(AVG((r.quality+r.timeliness+r.support)/3.0),1) FROM vm_reviews r WHERE r.vendor_id=v.id) score "
        "FROM vm_vendors v LEFT JOIN users u ON u.id=v.owner_id WHERE {} ORDER BY v.name".format(" AND ".join(where)), params).fetchall()
    allv = conn.execute("SELECT COUNT(*) n, SUM(status='Active') active FROM vm_vendors").fetchone()
    agr = conn.execute("SELECT COUNT(*) n, SUM(status='Countersigned') done, SUM(status IN ('Not Started','Draft','Legal Review','Sent to Vendor','Signed')) open FROM vm_agreements").fetchone()
    expiring = conn.execute("SELECT COUNT(*) c FROM vm_agreements WHERE expiry_date IS NOT NULL AND expiry_date<=? AND status<>'Terminated'", ((date.today() + timedelta(days=90)).isoformat(),)).fetchone()["c"]
    gaps = conn.execute("SELECT id,name FROM vm_vendors WHERE status IN ('Active','Onboarding') AND id NOT IN (SELECT vendor_id FROM vm_contacts) ORDER BY name").fetchall()
    tiles = H('<section class="tiles">{}</section>', J([
        tile("Vendors", allv["n"], "{} active".format(allv["active"] or 0)),
        tile("Agreements complete", "{}/{}".format(agr["done"] or 0, agr["n"]), "countersigned", cls="t-done"),
        tile("Agreements in progress", agr["open"] or 0, "not yet countersigned", cls="t-prog"),
        tile("Expiring in 90 days", expiring, "or already expired", "#alerts", "t-block" if expiring else ""),
        tile("No contact on file", len(gaps), "active or onboarding", "#alerts", "t-wait" if gaps else ""),
    ]))
    alerts = _alerts(req)
    alert_rows = J(H('<li>{} <a href="/vendors/{}">{}</a>: {}</li>', _state("Urgent" if k == "block" else "Soon", k), vid, name, text) for k, vid, name, text in alerts[:15])
    gap_links = J(J([H('<a href="/vendors/{}">{}</a>', g["id"], g["name"]), Safe(", " if i < len(gaps) - 1 else "")]) for i, g in enumerate(gaps))
    gap_line = H('<p class="muted small">No contact on file: {}</p>', gap_links) if gaps else Safe("")
    alert_card = H('<section class="card" id="alerts"><h2>Needs attention</h2>{}{}</section>',
                   H('<ul class="plain">{}</ul>', alert_rows) if alerts else H('<p class="empty">No renewals, payments or follow-ups are due.</p>'), gap_line)
    filters = H('<form class="filters card" method="get" data-autosubmit><label>Search<input name="q" value="{q}" placeholder="Vendor name"></label>'
                '<label>Status<select name="status">{s}</select></label><label>Category<select name="category">{c}</select></label><label>Criticality<select name="criticality">{r}</select></label>'
                '<button class="btn btn-sm">Filter</button><a class="btn btn-ghost btn-sm" href="/vendors">Clear</a></form>',
                q=q.get("q", ""), s=opts([("", "All")] + _pairs(STATUSES), q.get("status")), c=opts([("", "All")] + _pairs(CATEGORIES), q.get("category")), r=opts([("", "All")] + _pairs(CRITICALITY), q.get("criticality")))

    def row(v):
        return H('<tr><td class="tl"><a href="/vendors/{id}"><b>{n}</b></a><div class="muted small">{cat}</div></td><td>{st}</td><td><span class="badge pri-{crc}">{cr}</span></td><td>{own}</td>'
                 '<td class="mcell">{agr}<div class="muted small">{ad}/{at} countersigned</div></td><td class="small nowrap">{exp}</td><td class="num">{al}/{an}</td><td class="num{pc}">{p}</td><td class="num">{score}</td></tr>',
                 id=v["id"], n=v["name"], cat=v["category"] or "Category not set", st=_vendor_badge(v["status"]), crc=v["criticality"].lower(), cr=v["criticality"],
                 own=v["owner"] or H('<span class="warn-text">No owner</span>'), agr=bar(round(100 * v["agr_done"] / v["agr_total"]) if v["agr_total"] else 0),
                 ad=v["agr_done"], at=v["agr_total"], exp=fmt_date(v["next_expiry"]) if v["next_expiry"] else "—", al=v["api_live"], an=v["api_total"],
                 p=v["pending"], pc=" late" if v["pending"] else "", score=v["score"] if v["score"] is not None else "—")
    add = H('<details class="card"><summary>Add a vendor</summary><form method="post" action="/vendors/new" class="form-row">{c}<label>Vendor name<input name="name" required maxlength="120"></label>'
            '<label>Category<select name="category">{cat}</select></label><label>Criticality<select name="criticality">{cr}</select></label><button class="btn btn-primary btn-sm">Add vendor</button></form></details>',
            c=csrf(req), cat=opts(_pairs(CATEGORIES)), cr=opts(_pairs(CRITICALITY), "Medium")) if _can_edit_vendors(req.user) else Safe("")
    table = H('<div class="table-wrap"><table><thead><tr><th>Vendor</th><th>Status</th><th>Criticality</th><th>Owner</th><th>Agreements</th><th>Next expiry</th><th class="num">APIs live</th><th class="num">Pending</th><th class="num">Score</th></tr></thead><tbody>{}</tbody></table></div>', J(row(v) for v in rows))
    export = H('<p class="right"><a class="btn btn-ghost btn-sm" href="/vendors/export.csv">Export agreements (CSV)</a></p>')
    return page(req, "Vendor agreements", J([_vendor_tabs(req, "v"), tiles, alert_card, add, filters, table, export]), "vend")


@route("POST", "/vendors/new")
def vendor_new(req):
    require(_can_edit_vendors(req.user))
    name = required(req, "name", "Vendor name", 120)
    if req.conn.execute("SELECT 1 FROM vm_vendors WHERE name=?", (name,)).fetchone():
        raise HttpError(400, "That vendor already exists.")
    ts = db.now()
    cur = req.conn.execute("INSERT INTO vm_vendors(name,category,criticality,created_at,updated_at) VALUES(?,?,?,?,?)",
                           (name, _choice(req, "category", CATEGORIES, "category"), _choice(req, "criticality", CRITICALITY, "criticality"), ts, ts))
    req.audit("vendor.created", "vendor", cur.lastrowid, name)
    return redirect("/vendors/{}".format(cur.lastrowid))


@route("GET", "/vendors/export.csv")
def vendors_export(req):
    require(_can_vendors(req.user))
    rows = req.conn.execute("SELECT v.name vendor, v.category, v.status vendor_status, v.criticality, a.title, a.agreement_type, a.status, a.effective_date, a.expiry_date, a.notice_days, a.auto_renew, a.value_amount, a.billing_cycle, a.payment_terms, a.paid_by "
                            "FROM vm_agreements a JOIN vm_vendors v ON v.id=a.vendor_id ORDER BY v.name, a.title").fetchall()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Vendor", "Category", "Vendor status", "Criticality", "Agreement", "Type", "Status", "Effective", "Expiry", "Notice days", "Auto renew", "Value", "Billing", "Payment terms", "Paid by"])
    for r in rows:
        w.writerow([_csv_safe(x) for x in tuple(r)])
    req.audit("export.vendors", detail="{} rows".format(len(rows)))
    return Response("﻿" + out.getvalue(), ctype="text/csv; charset=utf-8", headers=[("Content-Disposition", 'attachment; filename="vendor-agreements.csv"')])


def _overview_form(req, v):
    return H('<form method="post" action="/vendors/{id}" class="form">{c}<div class="form-row"><label>Vendor name<input name="name" value="{n}" required maxlength="120"></label><label>Legal name<input name="legal_name" value="{ln}" maxlength="200"></label>'
             '<label>GSTIN<input name="gstin" value="{g}" maxlength="15"></label></div><div class="form-row"><label>Category<select name="category">{cat}</select></label><label>Status<select name="status">{st}</select></label><label>Criticality<select name="criticality">{cr}</select></label></div>'
             '<div class="form-row"><label>Relationship owner<select name="owner_id">{own}</select></label><label>Owning department<select name="department_id">{dep}</select></label><label>Website<input type="url" name="website" value="{w}" maxlength="200"></label></div>'
             '<div class="form-row"><label>Data this vendor can access<select name="data_access">{da}</select></label><label>Security review<select name="security_review">{sr}</select></label><label>Review date<input type="date" name="security_review_date" value="{srd}"></label></div>'
             '<label>Registered address<input name="address" value="{ad}" maxlength="300"></label><label>Exit plan (what happens if this vendor fails)<textarea name="exit_plan" rows="2">{ex}</textarea></label><label>Notes<textarea name="notes" rows="2">{nt}</textarea></label><button class="btn btn-primary btn-sm">Save vendor</button></form>',
             id=v["id"], c=csrf(req), n=v["name"], ln=v["legal_name"], g=v["gstin"], cat=opts([("", "Choose…")] + _pairs(CATEGORIES), v["category"] or ""), st=opts(_pairs(STATUSES), v["status"]), cr=opts(_pairs(CRITICALITY), v["criticality"]),
             own=opts(_people(req), v["owner_id"] or ""), dep=opts(dept_pairs(req, "None"), v["department_id"] or ""), w=v["website"], da=opts([("", "Choose…")] + _pairs(DATA_ACCESS), v["data_access"] or ""), sr=opts([("", "Choose…")] + _pairs(SECURITY), v["security_review"] or ""),
             srd=v["security_review_date"], ad=v["address"], ex=v["exit_plan"], nt=v["notes"])


def _agreement_fields(req, a, action, submit):
    g = lambda k, d="": a[k] if a is not None and a[k] is not None else d
    return H('<form method="post" action="{act}" class="form">{c}<div class="form-row"><label>Agreement or service<input name="title" value="{t}" required maxlength="200"></label><label>Type<select name="agreement_type">{ty}</select></label><label>Status<select name="status">{st}</select></label></div>'
             '<div class="form-row"><label>Effective date<input type="date" name="effective_date" value="{ef}"></label><label>Expiry date<input type="date" name="expiry_date" value="{ex}"></label><label>Notice period (days)<input type="number" min="0" max="3650" name="notice_days" value="{nd}"></label><label>Owner<select name="owner_id">{ow}</select></label></div>'
             '<div class="form-row"><label>Value (₹)<input name="value_amount" inputmode="decimal" value="{va}"></label><label>Billing<select name="billing_cycle">{bc}</select></label><label>Payment terms<input name="payment_terms" value="{pt}" maxlength="120"></label><label>Paid by<input name="paid_by" value="{pb}" maxlength="80"></label></div>'
             '<div class="form-row"><label>Vendor signatory<input name="signatory" value="{sg}" maxlength="120"></label><label>SLA<input name="sla" value="{sl}" maxlength="300" placeholder="Such as 99.9% uptime, 4 hour response"></label></div>'
             '<label class="check"><input type="checkbox" name="auto_renew" value="1"{ar}> Renews automatically</label><label class="check"><input type="checkbox" name="api_onboarded" value="1"{ob}> API onboarded</label>'
             '<label>Remarks<textarea name="remarks" rows="2">{rm}</textarea></label><button class="btn btn-primary btn-sm">{sub}</button></form>',
             act=action, c=csrf(req), t=g("title"), ty=opts(_pairs(AGR_TYPES), g("agreement_type", "Service agreement")), st=opts(_pairs(AGR_STATUS), g("status", "Not Started")),
             ef=g("effective_date"), ex=g("expiry_date"), nd=g("notice_days"), ow=opts(_people(req), g("owner_id", "")), va="" if a is None or a["value_amount"] is None else "{:g}".format(a["value_amount"]),
             bc=opts(_pairs(CYCLES), g("billing_cycle", "")), pt=g("payment_terms"), pb=g("paid_by"), sg=g("signatory"), sl=g("sla"),
             ar=Safe(" checked") if g("auto_renew", 0) else Safe(""), ob=Safe(" checked") if g("api_onboarded", 0) else Safe(""), rm=g("remarks"), sub=submit)


def _agreement_values(req):
    title = required(req, "title", "Agreement", 200)
    eff, exp = parse_date(req.form.get("effective_date"), "Effective date"), parse_date(req.form.get("expiry_date"), "Expiry date")
    if eff and exp and exp < eff:
        raise HttpError(400, "The expiry date cannot be before the effective date.")
    notice = req.form.get("notice_days", "")
    if notice and not re.fullmatch(r"\d{1,4}", notice):
        raise HttpError(400, "Notice period must be a whole number of days.")
    return (title, _choice(req, "agreement_type", AGR_TYPES, "agreement type"), _choice(req, "status", AGR_STATUS, "status"), _user(req, "owner_id"), eff, exp, int(notice) if notice else None,
            1 if req.form.get("auto_renew") else 0, _amount(req, "value_amount"), _choice(req, "billing_cycle", CYCLES, "billing cycle") or None, optional(req, "payment_terms", 120), optional(req, "paid_by", 80),
            optional(req, "sla", 300), optional(req, "signatory", 120), 1 if req.form.get("api_onboarded") else 0, optional(req, "remarks"))


def _contact_form(req, c, action, agr_pairs):
    g = lambda k, d="": c[k] if c is not None and c[k] is not None else d
    return H('<form method="post" action="{a}" class="form">{csrf}<div class="form-row"><label>Name<input name="name" value="{n}" required maxlength="120"></label><label>Designation<input name="designation" value="{d}" maxlength="120"></label><label>Role<select name="contact_type">{t}</select></label><label>Covers<select name="agreement_id">{ag}</select></label></div>'
             '<div class="form-row"><label>Phone<input name="phone" value="{p}" maxlength="40"></label><label>Email<input type="email" name="email" value="{e}" maxlength="150"></label><label>Time zone<input name="timezone" value="{z}" maxlength="40"></label></div><label class="check"><input type="checkbox" name="is_primary" value="1"{pr}> Primary contact</label><label>Remarks<input name="remarks" value="{r}" maxlength="300"></label><button class="btn btn-primary btn-sm">Save contact</button></form>',
             a=action, csrf=csrf(req), n=g("name"), d=g("designation"), t=opts(_pairs(CONTACT_TYPES), g("contact_type", "General")), ag=opts(agr_pairs, g("agreement_id", "")), p=g("phone"), e=g("email"), z=g("timezone"), pr=Safe(" checked") if g("is_primary", 0) else Safe(""), r=g("remarks"))


def _agreements_card(req, v, agreements, edit):
    def row(a):
        extra = H('<details class="step-edit"><summary>Edit</summary>{}<form method="post" action="/agreements/{id}/delete" class="inline" data-confirm="Delete this agreement record?">{c}<button class="btn btn-ghost btn-sm danger">Delete agreement</button></form></details>',
                  _agreement_fields(req, a, "/agreements/{}".format(a["id"]), "Save agreement"), id=a["id"], c=csrf(req)) if edit else Safe("")
        return H('<tr><td class="tl"><b>{t}</b><div class="muted small">{ty}{on}</div>{sla}{x}</td><td>{st}</td><td class="small nowrap">{ex}<div class="muted">{nd}{ar}</div></td><td class="small">{val}<div class="muted">{bc}</div><div class="muted">{pt}</div><div class="muted">Paid by {pb}</div></td><td class="small">{own}</td></tr>',
                 t=a["title"], ty=a["agreement_type"], on=" · API onboarded" if a["api_onboarded"] else "", sla=H('<div class="small">SLA: {}</div>', a["sla"]) if a["sla"] else Safe(""), x=extra, st=_agr_badge(a["status"]), ex=_expiry_label(a),
                 nd="{} d notice".format(a["notice_days"]) if a["notice_days"] is not None else "", ar=" · auto-renews" if a["auto_renew"] else "", val=_money(a["value_amount"]), bc=a["billing_cycle"] or "", pt=a["payment_terms"] or "", pb=a["paid_by"] or "—", own=a["owner"] or "—")
    add = H('<details class="raise"><summary>Add an agreement</summary>{}</details>', _agreement_fields(req, None, "/vendors/{}/agreements".format(v["id"]), "Add agreement")) if edit else Safe("")
    return H('<section class="card" id="agreements"><h2>Agreements ({})</h2><div class="table-wrap"><table><thead><tr><th>Agreement</th><th>Status</th><th>Expiry</th><th>Commercials</th><th>Owner</th></tr></thead><tbody>{}</tbody></table></div>{}</section>', len(agreements), J(row(a) for a in agreements), add)


def _contacts_card(req, v, agreements, edit):
    """Contacts sit under the vendor's agreements and stay behind their own permission."""
    conn = req.conn
    if not req.user["perm_contacts"]:
        n = conn.execute("SELECT COUNT(*) c FROM vm_contacts WHERE vendor_id=?", (v["id"],)).fetchone()["c"]
        return H('<section class="card" id="contacts"><h2>Contacts ({})</h2><p class="muted">Phone numbers and emails need separate permission from your administrator.</p></section>', n)
    contacts = conn.execute("SELECT c.*, a.title agr FROM vm_contacts c LEFT JOIN vm_agreements a ON a.id=c.agreement_id WHERE c.vendor_id=? ORDER BY c.is_primary DESC, c.contact_type, c.name", (v["id"],)).fetchall()
    req.audit("contacts.viewed", "vendor", v["id"])
    agr_pairs = [("", "Whole vendor")] + [(a["id"], a["title"]) for a in agreements]

    def row(c):
        x = H('<details class="step-edit"><summary>Edit</summary>{}<form method="post" action="/contacts/{id}/delete" class="inline" data-confirm="Delete this contact?">{c}<button class="btn btn-ghost btn-sm danger">Delete contact</button></form></details>',
              _contact_form(req, c, "/contacts/{}".format(c["id"]), agr_pairs), id=c["id"], c=csrf(req)) if edit else Safe("")
        return H('<tr><td class="tl"><b>{n}</b>{p}<div class="muted small">{d}</div>{x}</td><td>{ty}</td><td class="small">{ag}</td><td class="nowrap">{ph}</td><td>{em}</td></tr>',
                 n=c["name"], p=Safe(' <span class="tag">Primary</span>') if c["is_primary"] else Safe(""), d=c["designation"] or "", x=x, ty=c["contact_type"], ag=c["agr"] or "Whole vendor", ph=c["phone"] or "—", em=H('<a href="mailto:{e}">{e}</a>', e=c["email"]) if c["email"] else "—")
    add = H('<details class="raise"><summary>Add a contact</summary>{}</details>', _contact_form(req, None, "/vendors/{}/contacts".format(v["id"]), agr_pairs)) if edit else Safe("")
    table = H('<div class="table-wrap"><table><thead><tr><th>Name</th><th>Role</th><th>Covers</th><th>Phone</th><th>Email</th></tr></thead><tbody>{}</tbody></table></div>', J(row(c) for c in contacts)) if contacts else H('<p class="empty">No contacts on file.</p>')
    return H('<section class="card" id="contacts"><h2>Contacts ({})</h2><p class="muted small">Each view of contact details is recorded in the audit log.</p>{}{}</section>', len(contacts), table, add)


def _payments_card(req, v, agreements, edit):
    payments = req.conn.execute("SELECT p.*, a.title agr FROM vm_payments p LEFT JOIN vm_agreements a ON a.id=p.agreement_id WHERE p.vendor_id=? ORDER BY p.paid_on IS NOT NULL, p.due_date", (v["id"],)).fetchall()

    def row(p):
        state = _state("Paid {}".format(fmt_date(p["paid_on"])), "done") if p["paid_on"] else (_state("Overdue", "block") if p["due_date"] and p["due_date"] < date.today().isoformat() else _state("Due", "wait"))
        act = H('<form method="post" action="/payments/{}/paid" class="inline">{}<button class="btn btn-ghost btn-sm">Mark paid</button></form>', p["id"], csrf(req)) if (edit and not p["paid_on"]) else Safe("")
        return H('<tr><td class="tl">{}<div class="muted small">{}</div></td><td class="num">{}</td><td class="nowrap">{}</td><td>{}</td><td>{}</td></tr>', p["reference"], p["agr"] or "", _money(p["amount"]), fmt_date(p["due_date"]), state, act)
    add = H('<details class="raise"><summary>Add a payment</summary><form method="post" action="/vendors/{id}/payments" class="form-row">{c}<label>Invoice or reference<input name="reference" required maxlength="100"></label><label>Amount (₹)<input name="amount" inputmode="decimal"></label><label>Due date<input type="date" name="due_date"></label><label>Agreement<select name="agreement_id">{a}</select></label><button class="btn btn-sm">Add</button></form></details>',
            id=v["id"], c=csrf(req), a=opts([("", "Whole vendor")] + [(a["id"], a["title"]) for a in agreements])) if edit else Safe("")
    return H('<section class="card" id="payments"><h2>Payments ({})</h2>{}{}</section>', len(payments), H('<div class="table-wrap"><table><tbody>{}</tbody></table></div>', J(row(p) for p in payments)) if payments else H('<p class="empty">No payments recorded.</p>'), add)


def _documents_card(req, v, agreements, edit):
    docs = req.conn.execute("SELECT d.*, u.full_name who, a.title agr FROM vm_docs d JOIN users u ON u.id=d.user_id LEFT JOIN vm_agreements a ON a.id=d.agreement_id WHERE d.vendor_id=? ORDER BY d.id DESC", (v["id"],)).fetchall()
    rows = J(H('<li><a href="/vendor-docs/{id}">{n}</a> <span class="tag">{t}</span> <span class="muted small">{ag} · {who} · {when}</span>{rm}</li>', id=d["id"], n=d["orig_name"], t=d["doc_type"], ag=d["agr"] or "Whole vendor", who=d["who"], when=fmt_date(d["created_at"]),
               rm=H(' <form method="post" action="/vendor-docs/{}/delete" class="inline" data-confirm="Delete this document?">{}<button class="linkish danger">Delete</button></form>', d["id"], csrf(req)) if edit else Safe("")) for d in docs)
    add = H('<form method="post" action="/vendors/{id}/docs" enctype="multipart/form-data" class="form-row">{c}<label>Document type<select name="doc_type">{t}</select></label><label>Agreement<select name="agreement_id">{a}</select></label><label>File (PDF, image, Office; up to 15 MB)<input type="file" name="file" required accept=".pdf,.png,.jpg,.jpeg,.xlsx,.docx,.csv,.txt"></label><button class="btn btn-sm">Upload</button></form>',
            id=v["id"], c=csrf(req), t=opts(_pairs(DOC_TYPES)), a=opts([("", "Whole vendor")] + [(a["id"], a["title"]) for a in agreements])) if edit else Safe("")
    return H('<section class="card" id="documents"><h2>Documents ({})</h2>{}{}</section>', len(docs), H('<ul class="plain">{}</ul>', rows) if docs else H('<p class="empty">No documents uploaded.</p>'), add)


def _activity_card(req, v):
    acts = req.conn.execute("SELECT f.*, u.full_name who FROM vm_activity f JOIN users u ON u.id=f.user_id WHERE f.vendor_id=? ORDER BY f.activity_date DESC, f.id DESC LIMIT 40", (v["id"],)).fetchall()

    def row(f):
        follow = Safe("")
        if f["follow_up_date"]:
            follow = _state("Follow-up done", "done") if f["follow_up_done"] else H('{} <form method="post" action="/vendor-activity/{}/done" class="inline">{}<button class="linkish">Mark done</button></form>', _state("Follow-up {}".format(fmt_date(f["follow_up_date"])), "wait"), f["id"], csrf(req))
        return H('<li><span class="tag">{}</span> <b>{}</b> <span class="muted small">{}</span><div class="prewrap">{}</div>{}</li>', f["kind"], fmt_date(f["activity_date"]), f["who"], f["summary"], follow)
    add = H('<form method="post" action="/vendors/{id}/activity" class="form">{c}<div class="form-row"><label>Type<select name="kind">{k}</select></label><label>Date<input type="date" name="activity_date" value="{today}" required></label><label>Follow up by<input type="date" name="follow_up_date"></label></div><label>What happened or was agreed<textarea name="summary" rows="2" required maxlength="2000"></textarea></label><button class="btn btn-sm">Add to log</button></form>',
            id=v["id"], c=csrf(req), k=opts(_pairs(ACTIVITY)), today=date.today().isoformat())
    return H('<section class="card" id="activity"><h2>Activity and escalations</h2>{}<ul class="plain comments">{}</ul></section>', add, J(row(f) for f in acts))


def _scorecard_card(req, v, edit):
    reviews = req.conn.execute("SELECT r.*, u.full_name who FROM vm_reviews r JOIN users u ON u.id=r.user_id WHERE r.vendor_id=? ORDER BY r.id DESC LIMIT 12", (v["id"],)).fetchall()
    rating = opts([(i, str(i)) for i in range(5, 0, -1)], 3)
    add = H('<details class="raise"><summary>Add a review</summary><form method="post" action="/vendors/{id}/reviews" class="form">{c}<div class="form-row"><label>Period<input name="period" required maxlength="40" placeholder="Q3 FY26"></label><label>Quality<select name="quality">{r}</select></label><label>Timeliness<select name="timeliness">{r}</select></label><label>Support<select name="support">{r}</select></label></div><label>Comments<textarea name="comments" rows="2" maxlength="1000"></textarea></label><button class="btn btn-sm">Save review</button></form></details>',
            id=v["id"], c=csrf(req), r=rating) if edit else Safe("")
    rows = J(H('<tr><td>{}</td><td class="num">{}</td><td class="num">{}</td><td class="num">{}</td><td class="tl small">{}<div class="muted">{}</div></td></tr>', r["period"], r["quality"], r["timeliness"], r["support"], r["comments"] or "", r["who"]) for r in reviews)
    table = H('<div class="table-wrap"><table><thead><tr><th>Period</th><th class="num">Quality</th><th class="num">Time</th><th class="num">Support</th><th>Comments</th></tr></thead><tbody>{}</tbody></table></div>', rows) if reviews else H('<p class="empty">No reviews yet. Rate each vendor from 1 to 5 every quarter.</p>')
    return H('<section class="card" id="scorecard"><h2>Scorecard</h2>{}{}</section>', table, add)


@route("GET", r"/vendors/(\d+)")
def vendor_detail(req, vid):
    require(_can_vendors(req.user))
    v = _vendor(req, int(vid))
    conn, edit = req.conn, _can_edit_vendors(req.user)
    agreements = conn.execute("SELECT a.*, u.full_name owner FROM vm_agreements a LEFT JOIN users u ON u.id=a.owner_id WHERE a.vendor_id=? ORDER BY a.title", (v["id"],)).fetchall()
    apis = conn.execute("SELECT * FROM apis WHERE vendor_id=? ORDER BY module", (v["id"],)).fetchall()
    api_card = H('<section class="card" id="apis"><h2>APIs and services ({})</h2>{}</section>', len(apis),
                 H('<div class="table-wrap"><table><thead><tr><th>Function</th><th>Role</th><th>Stage</th></tr></thead><tbody>{}</tbody></table></div>',
                   J(H('<tr><td class="tl">{l}</td><td>{r}</td><td>{s}</td></tr>', l=H('<a href="/apis/{}">{}</a>', a["id"], a["module"]) if _can_apis(req) else a["module"], r=a["vendor_role"], s=a["stage"]) for a in apis)) if apis else H('<p class="empty">No APIs linked.</p>'))
    linked = visible_tasks(req, "(t.id IN (SELECT task_id FROM task_vendors WHERE vendor_id=?) OR t.id IN (SELECT task_id FROM pendencies WHERE pending_vendor_id=? AND resolved_at IS NULL))", [v["id"], v["id"]], all_projects=True)
    pend = {r["task_id"]: r["reason"] for r in conn.execute("SELECT task_id,reason FROM pendencies WHERE pending_vendor_id=? AND resolved_at IS NULL", (v["id"],))}
    task_card = H('<section class="card" id="tasks"><h2>Linked tasks ({})</h2>{}</section>', len(linked),
                  H('<ul class="plain">{}</ul>', J(H('<li>{} <a href="/tasks/{}">{} · {}</a>{}</li>', badge(t["status"]), t["id"], t["code"], t["title"], H('<div class="small late">Pending with vendor: {}</div>', pend[t["id"]]) if t["id"] in pend else Safe("")) for t in linked)) if linked else H('<p class="empty">No tasks linked. Link a vendor from any task page.</p>'))
    jump = H('<div class="tabs">{}</div>', J(H('<a href="#{}">{}</a>', k, l) for k, l in (("overview", "Overview"), ("agreements", "Agreements"), ("contacts", "Contacts"), ("apis", "APIs"), ("tasks", "Tasks"), ("payments", "Payments"), ("documents", "Documents"), ("activity", "Activity"), ("scorecard", "Scorecard"))))
    summary = H('<dl class="kv grid-kv"><dt>Status</dt><dd>{st}</dd><dt>Criticality</dt><dd>{cr}</dd><dt>Category</dt><dd>{cat}</dd><dt>Owner</dt><dd>{ow}</dd><dt>Department</dt><dd>{dp}</dd><dt>Data access</dt><dd>{da}</dd><dt>Security review</dt><dd>{sr}</dd><dt>Website</dt><dd>{w}</dd></dl>{ex}',
                st=_vendor_badge(v["status"]), cr=v["criticality"], cat=v["category"] or "—", ow=v["owner"] or "—", dp=v["dept"] or "—", da=v["data_access"] or "—", sr=v["security_review"] or "—",
                w=H('<a href="{u}" rel="noopener noreferrer" target="_blank">{u}</a>', u=v["website"]) if v["website"] else "—", ex=H('<p class="note"><b>Exit plan:</b> {}</p>', v["exit_plan"]) if v["exit_plan"] else Safe(""))
    edit_form = H('<details class="raise"><summary>Edit vendor</summary>{}</details>', _overview_form(req, v)) if edit else Safe("")
    over = H('<section class="card" id="overview">{}{}</section>', summary, edit_form)
    body = J([H('<p><a href="/vendors">← All vendors</a></p>'), jump, over, _agreements_card(req, v, agreements, edit), _contacts_card(req, v, agreements, edit),
              H('<div class="cols"><div>{}{}{}</div><div>{}{}{}</div></div>', api_card, _payments_card(req, v, agreements, edit), _activity_card(req, v), task_card, _documents_card(req, v, agreements, edit), _scorecard_card(req, v, edit))])
    return page(req, v["name"], body, "vend")


def _edit_guard(req):
    require(_can_edit_vendors(req.user))


def _agreement_for(req, vendor_id):
    aid = opt_int(req.form.get("agreement_id"))
    if aid is not None and not req.conn.execute("SELECT 1 FROM vm_agreements WHERE id=? AND vendor_id=?", (aid, vendor_id)).fetchone():
        raise HttpError(400, "That agreement belongs to another vendor.")
    return aid


@route("POST", r"/vendors/(\d+)")
def vendor_save(req, vid):
    _edit_guard(req)
    v = _vendor(req, int(vid))
    name = required(req, "name", "Vendor name", 120)
    gstin = req.form.get("gstin", "").upper()
    if gstin and not re.fullmatch(r"\d{2}[A-Z0-9]{13}", gstin):
        raise HttpError(400, "GSTIN must be 15 characters, such as 22AAAAA0000A1Z5.")
    website = req.form.get("website", "")
    if website and not re.match(r"https?://", website):
        raise HttpError(400, "Website must start with https://.")
    category = req.form.get("category", "")
    if category and category not in CATEGORIES:
        raise HttpError(400, "Choose a valid category.")
    dept = opt_int(req.form.get("department_id"))
    if dept is not None and not req.conn.execute("SELECT 1 FROM departments WHERE id=?", (dept,)).fetchone():
        raise HttpError(400, "Choose a valid department.")
    if req.conn.execute("SELECT 1 FROM vm_vendors WHERE name=? AND id<>?", (name, v["id"])).fetchone():
        raise HttpError(400, "Another vendor already has that name.")
    req.conn.execute("UPDATE vm_vendors SET name=?,legal_name=?,gstin=?,category=?,status=?,criticality=?,owner_id=?,department_id=?,website=?,data_access=?,security_review=?,security_review_date=?,address=?,exit_plan=?,notes=?,updated_at=? WHERE id=?",
                     (name, optional(req, "legal_name", 200), gstin or None, category or None, _choice(req, "status", STATUSES, "status"), _choice(req, "criticality", CRITICALITY, "criticality"), _user(req, "owner_id"), dept, website or None,
                      _choice(req, "data_access", [""] + DATA_ACCESS, "data access") or None, _choice(req, "security_review", [""] + SECURITY, "security review") or None, parse_date(req.form.get("security_review_date")), optional(req, "address", 300), optional(req, "exit_plan"), optional(req, "notes"), db.now(), v["id"]))
    req.audit("vendor.updated", "vendor", v["id"], name)
    req.flash("Vendor saved.")
    return redirect("/vendors/{}".format(v["id"]))


@route("POST", r"/vendors/(\d+)/agreements")
def agreement_add(req, vid):
    _edit_guard(req)
    v = _vendor(req, int(vid))
    ts = db.now()
    req.conn.execute("INSERT INTO vm_agreements(title,agreement_type,status,owner_id,effective_date,expiry_date,notice_days,auto_renew,value_amount,billing_cycle,payment_terms,paid_by,sla,signatory,api_onboarded,remarks,vendor_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     _agreement_values(req) + (v["id"], ts, ts))
    req.audit("agreement.created", "vendor", v["id"], req.form.get("title"))
    req.flash("Agreement added.")
    return redirect("/vendors/{}#agreements".format(v["id"]))


def _load_agreement(req, aid):
    a = req.conn.execute("SELECT * FROM vm_agreements WHERE id=?", (aid,)).fetchone()
    if a is None:
        raise HttpError(404, "Agreement not found.")
    return a


@route("POST", r"/agreements/(\d+)")
def agreement_save(req, aid):
    _edit_guard(req)
    a = _load_agreement(req, int(aid))
    values = _agreement_values(req)
    req.conn.execute("UPDATE vm_agreements SET title=?,agreement_type=?,status=?,owner_id=?,effective_date=?,expiry_date=?,notice_days=?,auto_renew=?,value_amount=?,billing_cycle=?,payment_terms=?,paid_by=?,sla=?,signatory=?,api_onboarded=?,remarks=?,updated_at=? WHERE id=?", values + (db.now(), a["id"]))
    req.audit("agreement.updated", "vendor", a["vendor_id"], "{}: {} -> {}".format(a["title"], a["status"], values[2]))
    req.flash("Agreement saved.")
    return redirect("/vendors/{}#agreements".format(a["vendor_id"]))


@route("POST", r"/agreements/(\d+)/delete")
def agreement_delete(req, aid):
    _edit_guard(req)
    a = _load_agreement(req, int(aid))
    req.conn.execute("DELETE FROM vm_agreements WHERE id=?", (a["id"],))
    req.audit("agreement.deleted", "vendor", a["vendor_id"], a["title"])
    return redirect("/vendors/{}#agreements".format(a["vendor_id"]))


def _contact_values(req, vendor_id):
    require(req.user["perm_contacts"], "Vendor contacts need separate permission from your administrator.")
    email = req.form.get("email", "")
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HttpError(400, "Enter a valid email address.")
    return (required(req, "name", "Name", 120), optional(req, "designation", 120), _choice(req, "contact_type", CONTACT_TYPES, "role"), _agreement_for(req, vendor_id), optional(req, "phone", 40), email or None, optional(req, "timezone", 40), 1 if req.form.get("is_primary") else 0, optional(req, "remarks", 300))


@route("POST", r"/vendors/(\d+)/contacts")
def contact_add(req, vid):
    _edit_guard(req)
    v = _vendor(req, int(vid))
    values = _contact_values(req, v["id"])
    if values[7]:
        req.conn.execute("UPDATE vm_contacts SET is_primary=0 WHERE vendor_id=?", (v["id"],))
    cur = req.conn.execute("INSERT INTO vm_contacts(name,designation,contact_type,agreement_id,phone,email,timezone,is_primary,remarks,vendor_id,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", values + (v["id"], db.now()))
    req.audit("contact.created", "vendor", v["id"], "contact {}".format(cur.lastrowid))
    req.flash("Contact added.")
    return redirect("/vendors/{}#contacts".format(v["id"]))


def _load_contact(req, cid):
    require(req.user["perm_contacts"], "Vendor contacts need separate permission from your administrator.")
    c = req.conn.execute("SELECT * FROM vm_contacts WHERE id=?", (cid,)).fetchone()
    if c is None:
        raise HttpError(404, "Contact not found.")
    return c


@route("POST", r"/contacts/(\d+)")
def contact_save(req, cid):
    _edit_guard(req)
    c = _load_contact(req, int(cid))
    values = _contact_values(req, c["vendor_id"])
    if values[7]:
        req.conn.execute("UPDATE vm_contacts SET is_primary=0 WHERE vendor_id=?", (c["vendor_id"],))
    req.conn.execute("UPDATE vm_contacts SET name=?,designation=?,contact_type=?,agreement_id=?,phone=?,email=?,timezone=?,is_primary=?,remarks=? WHERE id=?", values + (c["id"],))
    req.audit("contact.updated", "vendor", c["vendor_id"], "contact {}".format(c["id"]))
    return redirect("/vendors/{}#contacts".format(c["vendor_id"]))


@route("POST", r"/contacts/(\d+)/delete")
def contact_delete(req, cid):
    _edit_guard(req)
    c = _load_contact(req, int(cid))
    req.conn.execute("DELETE FROM vm_contacts WHERE id=?", (c["id"],))
    req.audit("contact.deleted", "vendor", c["vendor_id"], "contact {}".format(c["id"]))
    return redirect("/vendors/{}#contacts".format(c["vendor_id"]))


@route("POST", r"/vendors/(\d+)/payments")
def payment_add(req, vid):
    _edit_guard(req)
    v = _vendor(req, int(vid))
    req.conn.execute("INSERT INTO vm_payments(vendor_id,agreement_id,reference,amount,due_date,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                     (v["id"], _agreement_for(req, v["id"]), required(req, "reference", "Reference", 100), _amount(req, "amount"), parse_date(req.form.get("due_date"), "Due date"), req.user["id"], db.now()))
    req.audit("payment.added", "vendor", v["id"], req.form.get("reference"))
    return redirect("/vendors/{}#payments".format(v["id"]))


@route("POST", r"/payments/(\d+)/paid")
def payment_paid(req, pid):
    _edit_guard(req)
    p = req.conn.execute("SELECT * FROM vm_payments WHERE id=?", (int(pid),)).fetchone()
    if p is None:
        raise HttpError(404, "Not found.")
    req.conn.execute("UPDATE vm_payments SET paid_on=? WHERE id=?", (date.today().isoformat(), p["id"]))
    req.audit("payment.paid", "vendor", p["vendor_id"], p["reference"])
    return redirect("/vendors/{}#payments".format(p["vendor_id"]))


@route("POST", r"/vendors/(\d+)/activity")
def activity_add(req, vid):
    require(_can_vendors(req.user))
    v = _vendor(req, int(vid))
    kind = _choice(req, "kind", ACTIVITY, "type")
    req.conn.execute("INSERT INTO vm_activity(vendor_id,kind,summary,activity_date,follow_up_date,user_id,created_at) VALUES(?,?,?,?,?,?,?)",
                     (v["id"], kind, required(req, "summary", "Summary", 2000), parse_date(req.form.get("activity_date"), "Date") or date.today().isoformat(), parse_date(req.form.get("follow_up_date"), "Follow up"), req.user["id"], db.now()))
    req.audit("vendor.activity", "vendor", v["id"], kind)
    return redirect("/vendors/{}#activity".format(v["id"]))


@route("POST", r"/vendor-activity/(\d+)/done")
def activity_done(req, aid):
    require(_can_vendors(req.user))
    f = req.conn.execute("SELECT * FROM vm_activity WHERE id=?", (int(aid),)).fetchone()
    if f is None:
        raise HttpError(404, "Not found.")
    req.conn.execute("UPDATE vm_activity SET follow_up_done=1 WHERE id=?", (f["id"],))
    return redirect("/vendors/{}#activity".format(f["vendor_id"]))


@route("POST", r"/vendors/(\d+)/reviews")
def review_add(req, vid):
    _edit_guard(req)
    v = _vendor(req, int(vid))
    scores = []
    for field in ("quality", "timeliness", "support"):
        value = req.form.get(field, "")
        if value not in ("1", "2", "3", "4", "5"):
            raise HttpError(400, "Scores must be from 1 to 5.")
        scores.append(int(value))
    req.conn.execute("INSERT INTO vm_reviews(vendor_id,period,quality,timeliness,support,comments,user_id,created_at) VALUES(?,?,?,?,?,?,?,?)",
                     (v["id"], required(req, "period", "Period", 40), scores[0], scores[1], scores[2], optional(req, "comments", 1000), req.user["id"], db.now()))
    req.audit("vendor.reviewed", "vendor", v["id"], req.form.get("period"))
    return redirect("/vendors/{}#scorecard".format(v["id"]))


@route("POST", r"/vendors/(\d+)/docs")
def doc_add(req, vid):
    _edit_guard(req)
    v = _vendor(req, int(vid))
    doc_type = _choice(req, "doc_type", DOC_TYPES, "document type")
    agreement = _agreement_for(req, v["id"])
    name, stored, size, sha = store_upload(req)
    req.conn.execute("INSERT INTO vm_docs(vendor_id,agreement_id,doc_type,orig_name,stored_name,size,sha256,user_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)", (v["id"], agreement, doc_type, name, stored, size, sha, req.user["id"], db.now()))
    req.audit("vendor.doc_added", "vendor", v["id"], name)
    req.flash("Document uploaded.")
    return redirect("/vendors/{}#documents".format(v["id"]))


@route("GET", r"/vendor-docs/(\d+)")
def doc_get(req, did):
    require(_can_vendors(req.user))
    d = req.conn.execute("SELECT * FROM vm_docs WHERE id=?", (int(did),)).fetchone()
    if d is None:
        raise HttpError(404, "Not found.")
    with open(attachment_path(d["stored_name"]), "rb") as f:
        data = f.read()
    req.audit("vendor.doc_downloaded", "vendor", d["vendor_id"], d["orig_name"])
    return Response(data, ctype="application/octet-stream", headers=[("Content-Disposition", 'attachment; filename="{}"'.format(d["orig_name"]))])


@route("POST", r"/vendor-docs/(\d+)/delete")
def doc_delete(req, did):
    _edit_guard(req)
    d = req.conn.execute("SELECT * FROM vm_docs WHERE id=?", (int(did),)).fetchone()
    if d is None:
        raise HttpError(404, "Not found.")
    req.conn.execute("DELETE FROM vm_docs WHERE id=?", (d["id"],))
    path = attachment_path(d["stored_name"])
    if os.path.exists(path):
        os.remove(path)
    req.audit("vendor.doc_deleted", "vendor", d["vendor_id"], d["orig_name"])
    return redirect("/vendors/{}#documents".format(d["vendor_id"]))


def _coverage_risk(items):
    live = sum(1 for i in items if i["stage"] == "Live")
    if not live:
        return (1, _state("Not live", "new"))
    if len(items) == 1:
        return (0, _state("Single vendor", "block"))
    if live == 1:
        return (2, _state("Backup not live", "wait"))
    return (3, _state("Covered", "done"))


@route("GET", "/coverage")
def coverage(req):
    """Which functions rely on one vendor, and which have a working fallback."""
    require(_can_apis(req))
    rows = req.conn.execute("SELECT a.*, COALESCE(v.name,a.vendor) vname FROM apis a LEFT JOIN vm_vendors v ON v.id=a.vendor_id WHERE a.vendor_role<>'Retired' ORDER BY lower(a.module), a.vendor_role").fetchall()
    groups = {}
    for r in rows:
        groups.setdefault(r["module"].strip().lower(), []).append(r)
    sole = sum(1 for items in groups.values() if len(items) == 1)
    trs = J(H('<tr><td class="tl"><b>{}</b></td><td class="num">{}</td><td class="tl">{}</td><td>{}</td></tr>', items[0]["module"], len(items),
              J(J([H('<a href="/apis/{}">{}</a> <span class="muted small">{} · {}</span>', i["id"], i["vname"], i["vendor_role"], i["stage"]), Safe("<br>")]) for i in items), _coverage_risk(items)[1])
            for key, items in sorted(groups.items(), key=lambda kv: (_coverage_risk(kv[1])[0], kv[0])))
    tiles = H('<section class="tiles">{}</section>', J([tile("Functions", len(groups)), tile("With more than one vendor", len(groups) - sole, cls="t-done"), tile("Relying on one vendor", sole, "no fallback listed", cls="t-block" if sole else "")]))
    note = H('<p class="muted small">Functions group by exact name, so rename a function on its API page if the same service is listed under two names.</p>')
    table = H('<div class="table-wrap"><table><thead><tr><th>Function</th><th class="num">Vendors</th><th>Vendors, role and stage</th><th>Risk</th></tr></thead><tbody>{}</tbody></table></div>', trs)
    return page(req, "Multi-vendor coverage", J([_vendor_tabs(req, "c"), tiles, note, table]), "vend")


@route("POST", r"/apis/(\d+)/edit")
def api_edit(req, aid):
    require(_can_edit_apis(req))
    a = req.conn.execute("SELECT * FROM apis WHERE id=?", (int(aid),)).fetchone()
    if a is None:
        raise HttpError(404, "API not found.")
    module = required(req, "module", "Function", 100)
    vendor_name = required(req, "vendor", "Vendor", 100)
    role = _choice(req, "vendor_role", ROLES, "role")
    if req.conn.execute("SELECT 1 FROM apis WHERE module=? COLLATE NOCASE AND vendor=? COLLATE NOCASE AND id<>?", (module, vendor_name, a["id"])).fetchone():
        raise HttpError(400, "That API is already listed for this vendor.")
    if role == "Primary":
        req.conn.execute("UPDATE apis SET vendor_role='Backup' WHERE lower(module)=lower(?) AND vendor_role='Primary' AND id<>?", (module, a["id"]))
    req.conn.execute("UPDATE apis SET module=?,vendor=?,vendor_id=?,vendor_role=? WHERE id=?", (module, vendor_name, db.vendor_id_for(req.conn, vendor_name), role, a["id"]))
    req.audit("api.edited", "api", a["id"], "{}/{} role {}".format(module, vendor_name, role))
    req.flash("API saved.")
    return redirect("/apis/{}".format(a["id"]))
