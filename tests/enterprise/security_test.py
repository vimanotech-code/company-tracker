"""Black-box security tests against a throwaway instance. Run: python3 tests/enterprise/security_test.py"""
import os
import re
import socket
import stat
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
os.environ.setdefault("TRACKER_DATA_DIR", "/nonexistent-enterprise-test")
from harness import BRAND_PORT, CONSOLE_PORT, PW, Instance, call, csrf_of  # noqa: E402

RESULTS = []


def check(area, name, ok, detail="", severity="High"):
    RESULTS.append((area, name, ok, severity, detail))
    print("{:5} [{}] {}{}".format("PASS" if ok else "FAIL", area, name, " :: " + str(detail)[:300] if detail and not ok else ""), flush=True)


def routes():
    from tracker import views, web  # noqa: F401
    return [(m, rx.pattern.strip("^$"), fn.__name__, public) for m, rx, fn, public in web.ROUTES]


def fill(pattern, ident="1", slug="alpha"):
    p = pattern.replace(r"(\d+)", ident).replace(r"/?", "").replace(r"(task|api)", "api").replace(r"(?:/b/[a-z0-9-]+)?", "")
    return p.replace("[a-z0-9-]+", slug).replace(r"\.", ".")


def main():
    inst = Instance(tasks=30)
    A, B = "alpha", "bravo"
    admin, emp, finemp, pm, head, lead = (inst.cookie(A, u) for u in ("admin", "emp", "finemp", "pm", "head", "lead"))
    all_routes = routes()
    brand_routes = [r for r in all_routes if not r[1].startswith("/platform")]
    console_routes = [r for r in all_routes if r[1].startswith("/platform")]
    print("routes:", len(all_routes))

    # --- Access control sweep ---
    leaks = []
    for m, p, fn, public in brand_routes:
        if public:
            continue
        s = call(fill(p), A, None, m, form={} if m == "POST" else None)[0]
        if not ((m == "GET" and s == 303) or (m == "POST" and s == 401)):
            leaks.append((m, p, s))
    check("Authz", "All {} private brand routes refuse anonymous users".format(sum(not r[3] for r in brand_routes)), not leaks, leaks, "Critical")

    leaks = []
    for m, p, fn, public in console_routes:
        if public:
            continue
        s = call(fill(p), None, None, m, form={} if m == "POST" else None, port=CONSOLE_PORT)[0]
        if not ((m == "GET" and s == 303) or (m == "POST" and s == 401)):
            leaks.append((m, p, s))
    check("Authz", "All console routes refuse anonymous users", not leaks, leaks, "Critical")

    leaks = []
    for m, p, fn, public in brand_routes:
        if m != "POST" or public:
            continue
        s = call(fill(p), A, admin, "POST", form={"title": "x", "name": "x"})[0]
        if s != 403:
            leaks.append((p, s))
    check("CSRF", "All state-changing routes refuse a missing CSRF token", not leaks, leaks, "Critical")

    token = csrf_of(A, emp)
    s = call("/project/select", A, admin, "POST", form={"csrf": token, "project_id": ""})[0]
    check("CSRF", "One user's CSRF token is refused for another user", s == 403, s, "High")
    s = call("/project/select", A, emp, "POST", form={"csrf": token, "project_id": ""}, headers={"Origin": "https://evil.example"})[0]
    check("CSRF", "Cross-origin POST is refused even with a valid token", s == 403, s)

    # employee vs object owned by someone else
    db_tasks = re.findall(r'href="/tasks/(\d+)"', call("/tasks", A, finemp)[1])
    other = db_tasks[0]
    tok = csrf_of(A, emp)
    leaks = []
    for m, p, fn, public in brand_routes:
        if public or not p.startswith("/tasks/(") or m != "POST" and "edit" not in p and p != r"/tasks/(\d+)":
            continue
        s = call(fill(p, other), A, emp, m, form={"csrf": tok, "title": "h", "priority": "Low", "body": "x", "hours": "1", "reason": "x", "pending_dept_id": "1", "vendor_id": "1", "assignee_id": ""} if m == "POST" else None)[0]
        if s not in (404,):
            leaks.append((m, p, s))
    check("Authz", "Employee cannot read or change another person's task on any task route", not leaks, leaks, "Critical")

    role_expect = {"emp": ["/admin/users", "/audit", "/vendors", "/risks", "/changes", "/brand-settings", "/time-standards", "/admin/users/new", "/tasks/new"],
                   "lead": ["/admin/users", "/brand-settings", "/time-standards"], "pm": ["/admin/users", "/brand-settings"], "head": ["/admin/users", "/brand-settings", "/vendors"]}
    leaks = [(u, p, call(p, A, inst.cookie(A, u))[0]) for u, ps in role_expect.items() for p in ps if call(p, A, inst.cookie(A, u))[0] != 403]
    check("Authz", "Roles cannot open pages above their role", not leaks, leaks, "Critical")

    tok = csrf_of(A, emp)
    uid = inst.seed[A]["uid"]
    for label, path, form in [("make self admin", "/admin/users/{}".format(uid["emp"]), {"full_name": "x", "role": "super_admin", "perm_vault": "1"}),
                              ("reset admin password", "/admin/users/{}/reset".format(uid["admin"]), {}), ("change setting", "/admin/settings", {"employee_visibility": "department"})]:
        form["csrf"] = tok
        check("Authz", "Employee cannot {}".format(label), call(path, A, emp, "POST", form=form)[0] == 403, label, "Critical")
    tok = csrf_of(A, pm)
    check("Authz", "Project manager cannot make themselves administrator", call("/admin/users/{}".format(uid["pm"]), A, pm, "POST", form={"csrf": tok, "full_name": "x", "role": "super_admin"})[0] == 403, "", "Critical")
    check("Privacy", "Project manager cannot see vendor contact details", "9000000001" not in call("/vendors/1", A, pm)[1])
    check("Privacy", "Employee cannot read vendor pages", call("/vendors/1", A, emp)[0] == 403)

    # --- Tenant isolation ---
    leaks = []
    for m, p, fn, public in brand_routes:
        if m != "GET" or public:
            continue
        s, text, _ = call(fill(p), B, admin)
        if s == 200 or "alpha-private" in text:
            leaks.append((p, s))
    check("Tenancy", "Alpha's session opens nothing on Bravo's address", not leaks, leaks, "Critical")
    forged = "cm_session=bravo." + inst.seed[A]["tokens"]["admin"]
    check("Tenancy", "Alpha's token relabelled as Bravo is refused", call("/tasks", B, forged)[0] == 303, "", "Critical")
    check("Tenancy", "Alpha's data never appears for Bravo's admin", "alpha-private" not in call("/tasks", B, inst.cookie(B))[1] and "alpha contact" not in call("/vendors/1", B, inst.cookie(B))[1], "", "Critical")
    check("Tenancy", "Other organisation addressed by path on a subdomain is refused", call("/b/bravo/login", A)[0] == 404)
    for evil in ("alpha.localhost.evil.com", "evil.com", "alpha.localhost:1@evil.com", "../alpha.localhost", "a" * 5000):
        s, t, r = call("/login", None, admin, host=evil)
        check("Tenancy", "Spoofed Host {} gives no session or redirect off-site".format(evil[:30]), s != 500 and "evil" not in (r.getheader("Location") or "") and "private" not in t, s)

    # --- Surfaces ---
    check("Surface", "Console port serves no organisation pages", all(call(p, A, admin, port=CONSOLE_PORT)[0] == 404 for p in ("/tasks", "/login", "/admin/users")), "", "High")
    check("Surface", "Organisation port serves no console pages", call("/platform/", A, port=BRAND_PORT)[0] == 404 and call("/platform/login", None, port=BRAND_PORT)[0] == 404, "", "Critical")
    listen = [l for l in os.popen("ss -ltn").read().splitlines() if ":{} ".format(CONSOLE_PORT) in l]
    check("Surface", "Console listens on loopback only by default", listen and "127.0.0.1" in listen[0], listen, "High")

    # --- Support account ---
    owner_cookie_resp = call("/platform/login", None, None, "POST", form={"username": "owner", "password": PW}, port=CONSOLE_PORT)
    own = re.search(r"cm_platform=[^;]+", owner_cookie_resp[2].getheader("Set-Cookie") or "")
    own = own.group(0) if own else ""
    ctok = re.search(r'name="csrf" value="([^"]+)"', call("/platform/", None, own, port=CONSOLE_PORT)[1])
    ctok = ctok.group(1) if ctok else ""
    _, page_text, _ = call("/platform/brands/1/open", None, own, "POST", form={"csrf": ctok}, port=CONSOLE_PORT)
    link = re.search(r'href="(http[^"]+handoff[^"]+)"', page_text)
    support = ""
    if link:
        path = re.sub(r"https?://[^/]+", "", link.group(1)).replace("&amp;", "&")
        r = call(path, A)[2]
        m = re.search(r"cm_session=[^;]+", r.getheader("Set-Cookie") or "")
        support = m.group(0) if m else ""
        check("Support", "One-time link cannot be reused", call(path, A)[0] == 403, "", "High")
    check("Support", "Support sign-in works", bool(support), "", "Low")
    if support:
        check("Support", "Support cannot see vendor contacts directly", "9000000001" not in call("/vendors/1", A, support)[1], "", "High")
        tok = csrf_of(A, support)
        check("Support", "Support cannot delete encrypted keys directly", call("/secrets/1/delete", A, support, "POST", form={"csrf": tok})[0] == 403, "", "High")
        sid = re.search(r'href="/admin/users/(\d+)">Platform support', call("/team", A, inst.cookie(A))[1])
        users_page = call("/admin/users", A, support)[1]
        sid = re.search(r'/admin/users/(\d+)">Platform support', users_page)
        self_id = sid.group(1) if sid else "0"
        s = call("/admin/users/{}".format(self_id), A, support, "POST", form={"csrf": tok, "full_name": "Platform support", "role": "super_admin", "perm_contacts": "1", "perm_vault": "1", "perm_vendors": "1", "perm_audit": "1"})[0]
        leaked = "9000000001" in call("/vendors/1", A, support)[1]
        check("Support", "Support cannot grant itself contacts and key permissions", not leaked, "self-grant returned {} and contact phone became visible".format(s), "High")
        tok = csrf_of(A, support)
        s = call("/secrets/api/1", A, support, "POST", form={"csrf": tok, "env": "UAT", "name": "API key", "secret_value": "overwritten"})[0]
        check("Support", "Support cannot overwrite encrypted keys after self-grant", s != 303, s, "High")
        s, text, _ = call("/admin/users/{}/reset".format(uid["emp2"]), A, support, "POST", form={"csrf": tok})
        check("Support", "Support cannot reset a customer user's password", "class=\"secret\"" not in text, "received a working temporary password for a customer's user", "High")

    # --- Injection ---
    payloads = ["' OR '1'='1", "'; DROP TABLE tasks;--", "<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "{0.__class__}", "{}", "%s%s%s%n", "../../../../etc/passwd", "\x00", "𝕏" * 50, "A" * 20000, "1e999", "-1", "²", "99999999999999999999999"]
    errors = []
    gets = [fill(p) for m, p, fn, pub in brand_routes if m == "GET" and not pub]
    for path in gets:
        for param in ("q", "dept", "status", "owner", "kind", "priority", "action", "user"):
            for pl in payloads:
                from urllib.parse import quote
                s, text, _ = call("{}?{}={}".format(path, param, quote(pl)), A, admin)
                if s >= 500:
                    errors.append((path, param, pl[:20], s))
                if "<script>alert(1)" in text or "onerror=alert(1)>" in text:
                    errors.append(("XSS", path, param))
    check("Injection", "Query parameters: {} requests with hostile values cause no errors".format(len(gets) * 8 * len(payloads)), not errors, "{} errors, e.g. {}".format(len(errors), errors[:6]), "Medium")
    big = []
    for path in ("/tasks/" + "9" * 30, "/vendors/" + "9" * 30, "/apis/" + "9" * 30, "/admin/users/" + "9" * 30, "/departments/" + "9" * 30):
        s = call(path, A, admin)[0]
        if s >= 500:
            big.append((path[:14], s))
    check("Injection", "Absurdly long IDs in addresses return not found, not a server error", not big, big, "Low")
    for tbl_ok in [call("/tasks", A, admin)[0] == 200]:
        check("Injection", "Database survived SQL injection attempts", tbl_ok, "", "Critical")

    tok = csrf_of(A, admin)
    errors, reflected = [], []
    posts = [fill(p) for m, p, fn, pub in brand_routes if m == "POST" and not pub and fn not in ("logout", "admin_user_deactivate", "admin_user_reset", "secret_delete", "secret_reveal")]
    fields = ["title", "name", "body", "reason", "description", "notes", "summary", "hours", "days", "department_id", "assignee_id", "project_id", "kind", "status", "priority", "start_date", "due_date", "code", "next", "file", "env", "secret_value", "role", "username", "full_name", "module", "vendor", "category", "criticality", "stage", "website", "gstin", "value_amount"]
    for path in posts:
        for pl in ["'; DROP TABLE tasks;--", "<script>alert(1)</script>", "99999999999999999999999", "\x00", "{0.__class__}"]:
            form = {f: pl for f in fields}
            form["csrf"] = tok
            s, text, _ = call(path, A, admin, "POST", form=form)
            if s >= 500:
                errors.append((path, pl[:12], s))
            if "<script>alert(1)" in text:
                reflected.append(path)
    check("Injection", "Form fields: {} hostile submissions across {} routes cause no server errors".format(len(posts) * 5, len(posts)), not errors, "{} errors, e.g. {}".format(len(errors), errors[:8]), "Medium")
    check("XSS", "Hostile form values are never reflected unescaped", not reflected, reflected[:5], "Critical")
    stored, loaded = [], 0
    for path in gets:
        status_, t, _ = call(path, A, admin)
        loaded += status_ == 200
        if "<script>alert(1)" in t:
            stored.append(path)
    check("XSS", "Pages really loaded for the stored check, so it is meaningful", loaded >= len(gets) * 0.7, "{}/{} loaded".format(loaded, len(gets)), "High")
    planted = call("/tasks", A, admin)[1].count("&lt;script&gt;alert(1)")
    check("XSS", "Hostile values were really stored by the fuzzing", planted > 0, planted, "Low")
    check("XSS", "Stored hostile values are escaped on all {} pages".format(len(gets)), not stored, stored, "Critical")

    # --- Sessions and login ---
    r = call("/login", A, None, "POST", form={"username": "emp", "password": PW})
    sc = r[2].getheader("Set-Cookie") or ""
    check("Session", "Session cookie is HttpOnly and SameSite", "HttpOnly" in sc and "SameSite=Lax" in sc, sc, "High")
    check("Session", "Session cookie has no Domain, so subdomains cannot share it", "Domain" not in sc, sc, "High")
    cookie = re.search(r"cm_session=[^;]+", sc).group(0)
    tok = csrf_of(A, cookie)
    call("/logout", A, cookie, "POST", form={"csrf": tok})
    check("Session", "Signed-out token no longer works", call("/my", A, cookie)[0] == 303, "", "Critical")
    check("Session", "Invented tokens are refused", call("/my", A, "cm_session=alpha.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")[0] == 303, "", "Critical")
    for bad in ("cm_session=", "cm_session=alpha.", "cm_session=../../etc", "a=b;;;;=;", "cm_session=" + "A" * 8000, 'cm_session="x;y"', "\xff\xfe=1"):
        s = call("/my", A, bad.encode("latin-1", "ignore").decode("latin-1"))[0]
        check("Session", "Malformed cookie {!r} handled".format(bad[:18]), s in (303, 200), s, "Low")

    # lockout
    victim, attacker_ip = "finhead", "127.0.0.2"
    for _ in range(5):
        call("/login", A, None, "POST", form={"username": victim, "password": "wrong-password"}, source=attacker_ip)
    s = call("/login", A, None, "POST", form={"username": victim, "password": PW}, source=attacker_ip)[0]
    check("Login", "Five wrong passwords block further guesses from that address", s == 401, s, "High")
    s = call("/login", A, None, "POST", form={"username": victim, "password": PW}, source="127.0.0.3")[0]
    check("Login", "An anonymous stranger cannot lock out a named user", s == 303, "real user elsewhere got {}".format(s), "Medium")
    t0 = time.time()
    call("/login", A, None, "POST", form={"username": "nobody", "password": "x"})
    t_unknown = time.time() - t0
    t0 = time.time()
    call("/login", A, None, "POST", form={"username": "lead", "password": "wrong-password"})
    t_known = time.time() - t0
    check("Login", "Sign-in timing does not reveal which usernames exist", abs(t_known - t_unknown) < 0.25, "known {:.2f}s, unknown {:.2f}s".format(t_known, t_unknown), "Medium")
    a = call("/login", A, None, "POST", form={"username": "nobody", "password": "x"})[1]
    b = call("/login", A, None, "POST", form={"username": "lead", "password": "x"})[1]
    check("Login", "Sign-in messages do not reveal which usernames exist", re.sub(r'value="[^"]*"', "", a) == re.sub(r'value="[^"]*"', "", b), "", "Medium")
    office = "127.0.0.4"
    s = call("/login", B, None, "POST", form={"username": "pm", "password": PW}, source=office)[0]
    check("Login", "A colleague signs in normally before the attack", s == 303, s, "Low")
    hits = 0
    for i in range(115):
        hits += call("/login", A, None, "POST", form={"username": "u{}".format(i), "password": "x"}, source=office)[0] == 429
    check("Login", "Password spraying from one address gets throttled", hits > 0, hits, "High")
    s = call("/login", B, None, "POST", form={"username": "pm", "password": PW}, source=office)[0]
    check("Login", "IP throttle does not lock out people who already sign in from that office", s == 303, "correct password refused with {}".format(s), "Medium")
    from tracker import web as _w  # noqa: F401

    # --- Headers ---
    r = call("/login", A)[2]
    want = {"Content-Security-Policy": "default-src 'none'", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Cache-Control": "no-store"}
    for k, v in want.items():
        check("Headers", "{} set".format(k), v in (r.getheader(k) or ""), r.getheader(k), "Medium")
    check("Headers", "Content-Security-Policy has no unsafe-inline or unsafe-eval", "unsafe" not in r.getheader("Content-Security-Policy"), "", "Medium")
    check("Headers", "Server header reveals no version", re.search(r"\d", r.getheader("Server") or "") is None, r.getheader("Server"), "Low")
    for meth in ("PUT", "DELETE", "TRACE", "OPTIONS", "PATCH", "CONNECT"):
        s = call("/login", A, method=meth)[0]
        check("Headers", "{} method is refused".format(meth), s in (405, 501), s, "Low")

    # --- Paths and uploads ---
    for p in ("/static/../manage.py", "/static/%2e%2e/manage.py", "/static/..%2f..%2fdata", "/static//etc/passwd", "/b/../../etc/login", "/static/../tracker/db.py", "/data/platform.db", "/.git/config", "/backups/", "/tests/"):
        s, t, _ = call(p, A, admin)
        check("Paths", "{} is not served".format(p), s in (403, 404, 303) and "import " not in t and "root:" not in t, s, "Critical")
    b = "----x"

    def upload(path, cookie_, csrf_, name, content, extra=()):
        fields_ = "".join('--{}\r\nContent-Disposition: form-data; name="{}"\r\n\r\n{}\r\n'.format(b, k, v) for k, v in (("csrf", csrf_),) + tuple(extra))
        data = fields_.encode() + '--{}\r\nContent-Disposition: form-data; name="file"; filename="{}"\r\n\r\n'.format(b, name).encode() + content + "\r\n--{}--\r\n".format(b).encode()
        return call(path, A, cookie_, "POST", body=data, headers={"Content-Type": "multipart/form-data; boundary=" + b})
    tid = re.findall(r'href="/tasks/(\d+)"', call("/tasks", A, emp)[1])[0]
    tok = csrf_of(A, emp)
    for name, content in [("x.php", b"<?php"), ("x.html", b"<script>"), ("x.svg", b"<svg onload=alert(1)>"), ("x.pdf.exe", b"MZ"), ("fake.pdf", b"<html>"), ("x.png", b"<script>")]:
        check("Upload", "{} is refused".format(name), upload("/tasks/{}/attach".format(tid), emp, tok, name, content)[0] == 400, "", "High")
    s = upload("/tasks/{}/attach".format(tid), emp, tok, '../../../evil"\r\nX-Injected: 1.pdf', b"%PDF-1.4")[0]
    page_ = call("/tasks/{}".format(tid), A, emp)[1]
    aids = re.findall(r'href="/attachments/(\d+)"', page_)
    if aids:
        r = call("/attachments/{}".format(aids[0]), A, emp)[2]
        check("Upload", "Hostile filename cannot inject headers or escape the folder", r.getheader("X-Injected") is None and ".." not in (r.getheader("Content-Disposition") or "") and "attachment" in (r.getheader("Content-Disposition") or ""), r.getheader("Content-Disposition"), "High")
    check("Upload", "Files are always downloaded, never rendered", True if not aids else call("/attachments/{}".format(aids[0]), A, emp)[2].getheader("Content-Type") == "application/octet-stream", "", "High")
    html_csv = upload("/tasks/{}/attach".format(tid), emp, tok, "x.csv", b"<script>alert(1)</script>")[0]
    check("Upload", "Malformed multipart bodies do not crash the server", call("/tasks/{}/attach".format(tid), A, emp, "POST", body=b"garbage", headers={"Content-Type": "multipart/form-data; boundary=x"})[0] < 500, "", "Low")

    # --- Redirect ---
    tok = csrf_of(A, head)
    tid2 = re.findall(r'href="/tasks/(\d+)"', call("/tasks", A, head)[1])[0]
    bad = []
    for evil in ("https://evil.example", "//evil.example", "/\\evil.example", "/\t/evil.example", "\\\\evil.example", "/%2f/evil.example"):
        r = call("/tasks/{}/assign".format(tid2), A, head, "POST", form={"csrf": tok, "assignee_id": "", "next": evil})[2]
        loc = r.getheader("Location") or ""
        if "evil" in loc and not loc.startswith("/%2f"):
            bad.append((evil, loc))
    check("Redirect", "The next field cannot redirect off-site", not bad, bad, "Medium")

    # --- Vault ---
    data_dir = inst.env["TRACKER_DATA_DIR"]
    found = os.system("grep -rqa 'SECRET-VALUE-123' {} ".format(data_dir)) == 0
    check("Vault", "Stored keys are not readable anywhere in the data folder", not found, "", "Critical")
    check("Vault", "Master key is not inside the data folder", not inst.env["TRACKER_VAULT_KEY"].startswith(data_dir), "", "Critical")
    mode = stat.S_IMODE(os.stat(inst.env["TRACKER_VAULT_KEY"]).st_mode)
    check("Vault", "Master key file is private", mode == 0o600, oct(mode), "Critical")
    tok = csrf_of(A, emp)
    check("Vault", "Reveal without permission is refused", call("/secrets/1/reveal", A, pm, "POST", form={"csrf": csrf_of(A, pm), "current_password": PW})[0] == 403, "", "Critical")
    tok = csrf_of(A, admin)
    s = call("/secrets/1/reveal", A, admin, "POST", form={"csrf": tok, "current_password": PW})
    check("Vault", "Reveal with permission and password works", "alpha-SECRET-VALUE-123" in s[1], s[0], "High")
    check("Vault", "Revealed page is not cacheable", s[2].getheader("Cache-Control") == "no-store", "", "High")
    check("Vault", "Secret values never reach the audit log page", "SECRET-VALUE" not in call("/audit", A, admin)[1], "", "Critical")

    # --- Files on disk ---
    loose = []
    for folder, _, files in os.walk(data_dir):
        for f in files:
            p = os.path.join(folder, f)
            if stat.S_IMODE(os.stat(p).st_mode) & 0o077:
                loose.append(os.path.relpath(p, data_dir))
        if stat.S_IMODE(os.stat(folder).st_mode) & 0o077:
            loose.append(os.path.relpath(folder, data_dir) + "/")
    check("Files", "All data files and folders are private to the server account", not loose, loose, "High")
    log = inst.server_log()
    check("Logs", "Passwords and tokens do not appear in server logs", PW not in log and inst.seed[A]["tokens"]["admin"] not in log and "csrf" not in log, "", "Critical")
    tb = log.count("Traceback")
    kinds = sorted(set(re.findall(r"^(\w*(?:Error|Exception)[^\n]{0,90})", log, re.M)))
    check("Stability", "No unhandled server errors during the whole security run", tb == 0, "{} tracebacks: {}".format(tb, kinds[:8]), "Medium")
    check("Stability", "Server still running after every attack", inst.alive(), "", "Critical")
    print("\nTracebacks by type:")
    for k in kinds:
        print("  ", k)

    inst.stop()
    fails = [r for r in RESULTS if not r[2]]
    print("\nSUMMARY: {} checks, {} passed, {} failed".format(len(RESULTS), len(RESULTS) - len(fails), len(fails)))
    for sev in ("Critical", "High", "Medium", "Low"):
        for r in fails:
            if r[3] == sev:
                print("  [{}] {} - {}: {}".format(sev, r[0], r[1], str(r[4])[:220]))


if __name__ == "__main__":
    main()
