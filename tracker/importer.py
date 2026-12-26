"""One-time import of the Excel tracker. Reads named sheets only.

Never read: Credentials (secrets), Employee Details and Contacts (personal or template data).
Not imported: Risks, Change Log, Call Notes and Project Timelines, which hold template sample content.
"""
import re
import xml.etree.ElementTree as ET
import zipfile

from . import db

_M = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
SHEETS = ["Project Check List", "All Journey API Check list", "Marketing Checklist ", "Master Dashboard",
          "Milestones Phase 1", "Vendor agreements ", "API Dependency", "Employee Tracker"]

DEPARTMENTS = ["PMO", "IT Development", "IT Deployment", "IT Implementations", "Compliance", "Finance & Accounts",
               "Marketing", "Product", "HR & Admin", "Legal", "Sanctions", "Customer Care", "Collections", "Operations"]

DEPT_ALIASES = {"Finance": "Finance & Accounts", "IT Team": "IT Development", "IT": "IT Development",
                "Accounts": "Finance & Accounts", "Accounts and IT": "Finance & Accounts", "HR": "HR & Admin", "Admin": "HR & Admin",
                "Networking": "IT Deployment", "Account Head": "Finance & Accounts", "Closing": "Operations",
                "Complaince": "Compliance", "Sanction": "Sanctions", "Disbursement": "Finance & Accounts",
                "Audit": "Compliance", "Collection": "Collections", "MIS": "Operations", "Pantry": "HR & Admin"}

# Proposed implementation steps per kind of work. Owners adjust them on the task page.
TEMPLATES = {
    "document": ["Confirm document requirement and signatory", "Prepare and file the application or collect the document",
                 "Upload the evidence", "Compliance review"],
    "infra": ["Confirm requirements and account owner", "Provision and configure", "Verify access and security settings",
              "Record the owner and move any credentials to the secrets manager"],
    "domain": ["Confirm name and registrar account", "Purchase or issue", "Configure and map", "Verify from outside the office network"],
    "design": ["Collect the brief", "Prepare the draft", "Review with stakeholders", "Finalise and hand over"],
    "dev": ["Confirm requirements and journey", "Build", "QA and UAT testing", "Deploy to pre-production", "Release to production and verify"],
    "store": ["Prepare company documents for the store", "Create and verify the account", "Assign team access and record the owner"],
    "bank": ["Confirm bank and account type", "Submit documents and KYC", "Account activated", "Test transaction and reconcile"],
    "vendor": ["Confirm vendor and agreement status", "Obtain UAT access (credentials go to the secrets manager)",
               "Integrate and configure", "UAT testing", "Production go-live and verification"],
    "register": ["Prepare the registration documents", "Submit the registration", "Approval received", "Upload the evidence"],
    "account": ["Prepare the business documents", "Create and verify the account", "Connect required tools and access", "Confirm working and record the owner"],
    "creative": ["Prepare the draft", "Compliance and brand review", "Submit to the platform", "Approval received"],
    "tracking": ["Define what to track", "Install and configure", "Test events end to end", "Sign off with the marketing owner"],
    "website": ["Prepare the content", "Compliance review if applicable", "Publish on pre-production", "Verify on production"],
    "hire": ["Approve the job description and budget", "Source candidates", "Interview and select", "Offer accepted", "Joined and onboarded"],
    "setup": ["Confirm scope and access", "Install and configure", "Test the end-to-end flow", "Release and hand over"],
    "docs_finance": ["Confirm the requirement", "Collect the documents", "Share through the approved secure channel", "Finance head verification"],
}

# Section number on Project Check List -> (category, department, template, evidence required)
SECTIONS = {
    1: ("Company Registration & Legal", "Compliance", "document", 1),
    2: ("Domain & SSL", "IT Deployment", "domain", 0),
    3: ("IT Infrastructure & Security", "IT Deployment", "infra", 0),
    4: ("Brand & Design", "Marketing", "design", 0),
    5: ("Development", "IT Development", "dev", 0),
    6: ("Mobile Application", "IT Development", "dev", 0),
    7: ("Banking & Payments", "Finance & Accounts", "bank", 1),
    8: ("Communication & Third-Party Services", "PMO", "vendor", 0),
    9: ("Marketing Accounts", "Marketing", "account", 0),
    10: ("Products", "IT Deployment", "setup", 0),
    11: ("Hiring", "HR & Admin", "hire", 0),
}
TEMPLATE_OVERRIDES = {
    "dltregistration": ("register", 1), "playstoreaccount": ("store", 0), "applestoreaccount": ("store", 0),
    "authorizedsignatorypanaadhar": ("document", 1), "dlaregistrationonrbi": ("register", 1),
}
KEY_ALIASES = {"camflowsetup": "camflosetup", "serversetup": "serversetup"}
CONFIDENTIAL_KEYS = {"authorizedsignatorypanaadhar", "authorizedsignatoryletter"}

OWNERS = {"Praveen": "IT Development", "Pooja": "Finance & Accounts", "Jitender": "Compliance", "Mohit": "Marketing"}

DEPENDENCIES = [("domainconfiguration", "domainpurchase"), ("sslcertificate", "domainpurchase"), ("ssldeploymentmapping", "sslcertificate"),
                ("serversetup", "awsaccountsetup"), ("cloudinfrastructure", "awsaccountsetup"), ("apppublishing", "playstoreaccount"),
                ("apppublishing", "applestoreaccount"), ("smsapi", "dltregistration")]


def clean(v):
    return re.sub(r"\s+", " ", str(v).replace("\xa0", " ")).strip() if v is not None else ""


def key(s):
    k = re.sub(r"[^a-z0-9]", "", s.lower())
    return KEY_ALIASES.get(k, k)


def read_sheets(path):
    z = zipfile.ZipFile(path)
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")):
            shared.append("".join(t.text or "" for t in si.iter(_M + "t")))
    rels = {r.get("Id"): r.get("Target") for r in ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
    out = {}
    for s in ET.fromstring(z.read("xl/workbook.xml")).find(_M + "sheets"):
        if s.get("name") not in SHEETS:
            continue
        target = rels[s.get(_R + "id")].lstrip("/")
        target = target if target.startswith("xl/") else "xl/" + target
        rows = []
        for row in ET.fromstring(z.read(target)).iter(_M + "row"):
            cells = {}
            for c in row:
                col = 0
                for ch in re.match(r"[A-Z]+", c.get("r")).group():
                    col = col * 26 + ord(ch) - 64
                v, kind = c.find(_M + "v"), c.get("t")
                if kind == "inlineStr":
                    val = "".join(x.text or "" for x in c.iter(_M + "t"))
                elif v is None:
                    continue
                else:
                    val = shared[int(v.text)] if kind == "s" else v.text
                val = clean(val)
                if val:
                    cells[col - 1] = val
            if cells:
                rows.append((int(row.get("r")), cells))
        out[s.get("name")] = rows
    return out


def collect_tasks(sheets):
    tasks, order = {}, []

    def add(title, category, dept, template, evidence=0, source="", **extra):
        k = key(title)
        if k in tasks:
            tasks[k].update({a: b for a, b in extra.items() if b})
            return tasks[k]
        over = TEMPLATE_OVERRIDES.get(k)
        if over:
            template, evidence = over
        t = dict(title=title, category=category, dept=dept, template=template, evidence=evidence, source=source,
                 owner=None, priority="Medium", environment=None, notes=None, confidential=int(k in CONFIDENTIAL_KEYS))
        t.update({a: b for a, b in extra.items() if b})
        tasks[k] = t
        order.append(k)
        return t

    section = None
    for num, c in sheets["Project Check List"]:
        m = re.fullmatch(r"(\d+)\)", c.get(0, ""))
        if m:
            section = int(m.group(1))
            continue
        if section is None or 1 not in c or c.get(1) == "Checklist":
            continue
        category, dept, template, evidence = SECTIONS[section]
        title = c[1]
        if section == 11:
            title = "Hire: " + title
        add(title, category, dept, template, evidence, "Project Check List row {}".format(num))

    header_seen = False
    for num, c in sheets["Milestones Phase 1"]:
        if c.get(0) == "Milestone Name":
            header_seen = True
            continue
        if not header_seen:
            continue
        name, sub = c.get(0, ""), c.get(1, "")
        note = None
        if not name or name in ("AWS Account", "DEVELOPMENT"):
            name, sub = sub, ""
        elif sub:
            note = sub
        parts = re.split(r"\s*-\s+", name, maxsplit=1)
        if len(parts) == 2:
            name, note = parts
        dept_name = c.get(11) or c.get(10) or "PMO"
        dept_name = DEPT_ALIASES.get(dept_name, dept_name)
        owner = c.get(3)
        extra = dict(owner=owner if owner in OWNERS else None, priority=c.get(4, "Medium").strip().title(),
                     environment=c.get(6),
                     notes="From workbook, please confirm status: " + note if note else None)
        category = "Development" if dept_name == "IT Development" else "Milestones"
        template = "dev" if key(name) in ("creditmantrawebsite", "mobileapplicationsetup") else "setup"
        source = "Milestones Phase 1 row {}".format(num)
        t = add(name, category, dept_name, template, source=source, **extra)
        # The milestone sheet names the accountable department, so it wins over the checklist's section default.
        t["dept"] = dept_name
        if source not in t["source"]:
            t["source"] += "; " + source

    group, sub = "", ""
    for num, c in sheets["Marketing Checklist "]:
        if c.get(1) == "Category":
            continue
        group = c.get(0, group)
        title = c.get(2)
        if not title:
            continue
        sub = c.get(1, sub)
        dep = c.get(3) or {"Sanction": "Sanctions"}.get(group, "Marketing")
        dept = DEPT_ALIASES.get(dep, dep)
        confidential = 0
        notes = None
        if re.search(r"pass(w)?o+rd", title, re.I):
            # The checklist asks for logins. Track that access exists; the login itself never enters this system.
            title = re.sub(r"\s*user id and pass\w+", " access arranged", title, flags=re.I)
            notes = "Do not record the user ID or password in this tracker. Keep it in the secrets manager."
            confidential = 1
        if group == "Accounts":
            template, confidential = ("docs_finance", 1) if sub == "Rerquired Documents" else ("bank" if sub == "Bank Account" else "vendor", confidential)
        elif sub == "Website":
            template = "website"
        elif sub == "Tracking":
            template = "tracking"
        elif sub in ("Creatives", "Communication"):
            template = "creative"
        elif group == "Sanction":
            template = "setup"
        else:
            template = "account"
        category = "{} · {}".format(group, sub.replace("Rerquired", "Required").replace("Youtbe", "YouTube")) if sub else group
        add(title, category, dept, template, 1 if confidential else 0, "Marketing Checklist row {}".format(num), notes=notes, confidential=confidential)

    add("Set up a secrets manager for API credentials", "IT Infrastructure & Security", "IT Deployment", "infra",
        source="Workbook review", priority="Critical", confidential=1,
        notes="The workbook's Credentials sheet lists API names with empty UAT and Prod cells. Store those credentials in a secrets manager rather than filling in the sheet.")
    return [tasks[k] for k in order], order


def run_import(path):
    sheets = read_sheets(path)
    conn = db.connect()
    if conn.execute("SELECT COUNT(*) c FROM tasks").fetchone()["c"]:
        conn.close()
        raise SystemExit("The tracker already has tasks; import runs only on an empty database.")
    ts = db.now()
    for name in DEPARTMENTS:
        conn.execute("INSERT OR IGNORE INTO departments(name) VALUES(?)", (name,))
    dept_id = {r["name"]: r["id"] for r in conn.execute("SELECT id,name FROM departments")}

    # People named in the workbook get accounts with no password. An admin activates them.
    owners = dict(OWNERS)
    user_id = {}
    for name, dept in owners.items():
        cur = conn.execute("INSERT INTO users(username,full_name,role,department_id,is_active,created_at) VALUES(?,?,?,?,0,?)",
                           (name.lower(), name, "employee", dept_id[dept], ts))
        user_id[name] = cur.lastrowid
    pmo_head = next((c[1] for _, c in sheets["Master Dashboard"] if c.get(0) == "PMO Head:" and 1 in c), None)
    if pmo_head:
        conn.execute("INSERT INTO users(username,full_name,role,department_id,is_active,created_at) VALUES(?,?,'pm',?,0,?)",
                     (pmo_head.split()[0].lower(), pmo_head, dept_id["PMO"], ts))

    tasks, keys = collect_tasks(sheets)
    ids = {}
    for i, (t, k) in enumerate(zip(tasks, keys), 1):
        owner = user_id.get(t["owner"])
        dep = t["dept"] if t["dept"] in dept_id else "PMO"
        priority = t["priority"] if t["priority"] in ("Critical", "High", "Medium", "Low") else "Medium"
        cur = conn.execute(
            "INSERT INTO tasks(code,title,project_id,kind,category,department_id,assignee_id,priority,environment,evidence_required,confidential,source,notes,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("CM-{:03d}".format(i), t["title"], conn.execute("SELECT MIN(id) FROM projects").fetchone()[0], t["template"], t["category"], dept_id[dep], owner, priority, t["environment"], t["evidence"], t["confidential"],
             t["source"], t["notes"], ts, ts))
        ids[k] = cur.lastrowid
        for seq, step in enumerate(TEMPLATES[t["template"]], 1):
            conn.execute("INSERT INTO steps(task_id,seq,title,assignee_id) VALUES(?,?,?,?)", (cur.lastrowid, seq, step, owner))
    for a, b in DEPENDENCIES:
        if a in ids and b in ids:
            conn.execute("INSERT OR IGNORE INTO task_deps VALUES(?,?)", (ids[a], ids[b]))

    vendor = None
    vendors = 0
    for num, c in sheets["Vendor agreements "]:
        if num <= 2:
            continue
        vendor = c.get(0, vendor)
        conn.execute("INSERT INTO vm_agreements(vendor_id,title,payment_terms,paid_by,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                     (db.vendor_id_for(conn, vendor), c.get(1) or "General services", c.get(2), c.get(3), ts, ts))
        vendors += 1

    contacts = 0
    module = None
    seen_apis = {}

    def add_api(function, provider, api_type, source):
        # The two sheets spell the same pair differently (e-KYC / E-KYC), so match on a normalised key.
        pair = (key(function), key(provider))
        if pair in seen_apis:
            if api_type:
                conn.execute("UPDATE apis SET api_type=? WHERE id=?", (api_type, seen_apis[pair]))
            return
        seen_apis[pair] = conn.execute("INSERT INTO apis(module,vendor,vendor_id,api_type,source) VALUES(?,?,?,?,?)",
                                       (function, provider, db.vendor_id_for(conn, provider) if provider != "—" else None, api_type, source)).lastrowid

    for num, c in sheets["All Journey API Check list"]:
        if num == 1:
            continue
        module = c.get(0, module)
        name = {"Aaadhaar-ocr": "Aadhaar-ocr"}.get(module, module)
        add_api(name, c.get(1, "—"), None, "All Journey API Check list")
    for num, c in sheets["API Dependency"]:
        if num == 1:
            continue
        add_api(c.get(1, "—"), c.get(0, "—"), c.get(2), "API Dependency")
        for base in (6, 12, 19, 25):
            name, phone, mail = c.get(base), c.get(base + 2), c.get(base + 3)
            found = re.search(r"[\w.+-]+@[\w.-]+", mail or "")
            mail = found.group() if found else None
            phone = phone if phone and re.search(r"\d{7}", phone) else None
            if not name and mail:
                name = mail.split("@")[0]
            if name in (None, "-", "Online") or not (phone or mail or name):
                continue
            vid = db.vendor_id_for(conn, c.get(0))
            if conn.execute("SELECT 1 FROM vm_contacts WHERE vendor_id=? AND name=? AND phone IS ? AND email IS ?", (vid, name, phone, mail)).fetchone():
                continue
            first = not conn.execute("SELECT 1 FROM vm_contacts WHERE vendor_id=?", (vid,)).fetchone()
            conn.execute("INSERT INTO vm_contacts(vendor_id,name,designation,phone,email,is_primary,created_at) VALUES(?,?,?,?,?,?,?)",
                         (vid, name, c.get(base + 1), phone, mail, 1 if first else 0, ts))
            contacts += 1

    function, required_total = None, 0
    dept_raw = None
    for num, c in sheets["Employee Tracker"]:
        if num == 1:
            continue
        dept_raw = c.get(0, dept_raw)
        if dept_raw == "Total":
            continue
        needed = int(float(c.get(2, 0) or 0))
        if not needed:
            continue
        name = DEPT_ALIASES.get(dept_raw, dept_raw)
        conn.execute("INSERT INTO hiring(department_id,function_label,position,required) VALUES(?,?,?,?)",
                     (dept_id[name], dept_raw if dept_raw != name else None, c.get(1), needed))
        required_total += needed

    db.audit(conn, None, "local", "import.workbook", detail="{} tasks".format(len(tasks)))
    conn.commit()
    summary = dict(tasks=len(tasks),
                   steps=conn.execute("SELECT COUNT(*) c FROM steps").fetchone()["c"],
                   vendors=vendors, apis=conn.execute("SELECT COUNT(*) c FROM apis").fetchone()["c"],
                   contacts=contacts, hiring_required=required_total,
                   unassigned=conn.execute("SELECT COUNT(*) c FROM tasks WHERE assignee_id IS NULL").fetchone()["c"])
    conn.close()
    return summary
