"""End-to-end tests against a real server on a throwaway database. Run: python3 -m unittest discover tests"""
import http.client
import io
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import socket
import threading
import time
import unittest
from urllib.parse import urlencode

TMP = tempfile.mkdtemp(prefix="tracker-test-")
os.environ["TRACKER_DATA_DIR"] = TMP
os.environ["TRACKER_SCRYPT_N"] = "16384"
os.environ["TRACKER_VAULT_KEY"] = os.path.join(TMP + "-key", "vault.key")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker import db, security, views, web  # noqa: E402

PW = "Str0ng-test-pass"
PORT = 18931
PDF = b"%PDF-1.4 test"


class Client:
    def __init__(self):
        self.cookie = None
        self.csrf = None

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = "cm_session=" + self.cookie
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        m = re.search(r"cm_session=([^;]*);", r.getheader("Set-Cookie") or "")
        if m:
            self.cookie = m.group(1) or None
        return r.status, data.decode("utf-8", "replace"), r

    def get(self, path):
        status, text, r = self.req("GET", path)
        m = re.search(r'name="csrf" value="([^"]+)"', text)
        if m:
            self.csrf = m.group(1)
        return status, text

    def post(self, path, headers=None, csrf=True, **form):
        if csrf and self.csrf:
            form.setdefault("csrf", self.csrf)
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        h.update(headers or {})
        status, text, _ = self.req("POST", path, urlencode(form), h)
        return status, text

    def upload(self, path, name, data):
        b = "----bound"
        body = ("--{b}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{c}\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{n}\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").format(b=b, c=self.csrf, n=name).encode() + data + "\r\n--{}--\r\n".format(b).encode()
        status, text, _ = self.req("POST", path, body, {"Content-Type": "multipart/form-data; boundary=" + b})
        return status, text

    def login(self, username, password=PW):
        status, text = self.post("/b/testbrand/login", csrf=False, username=username, password=password)
        if status == 303:
            self.get("/my") if username != "fresh" else self.get("/password")
        return status, text


def seed():
    db.init_db()
    db.create_brand_storage("testbrand", "Test Brand", "TB")
    db.use_brand("testbrand")
    conn = db.connect()
    conn.execute("DELETE FROM departments")
    for name in ("IT Development", "Finance & Accounts", "HR & Admin"):
        conn.execute("INSERT INTO departments(name) VALUES(?)", (name,))
    ids = {r["name"]: r["id"] for r in conn.execute("SELECT * FROM departments")}
    h = security.hash_password(PW)
    people = [("admin", "super_admin", None), ("pm", "pm", None), ("ithead", "dept_head", "IT Development"), ("itlead", "team_lead", "IT Development"),
              ("emp", "employee", "IT Development"), ("emp2", "employee", "IT Development"), ("finhead", "dept_head", "Finance & Accounts"), ("finemp", "employee", "Finance & Accounts")]
    uid = {}
    for u, r, d in people:
        uid[u] = conn.execute("INSERT INTO users(username,full_name,role,department_id,pw_hash,must_change_password,created_at) VALUES(?,?,?,?,?,0,?)",
                              (u, u.title(), r, ids.get(d), h, db.now())).lastrowid
    conn.execute("UPDATE users SET perm_audit=1, perm_vendors=1, perm_contacts=1 WHERE username='admin'")
    conn.execute("INSERT INTO users(username,full_name,role,department_id,pw_hash,must_change_password,created_at) VALUES('fresh','Fresh','employee',?,?,1,?)", (ids["IT Development"], h, db.now()))
    vid = db.vendor_id_for(conn, "Acme")
    conn.execute("INSERT INTO vm_agreements(vendor_id,title,created_at,updated_at) VALUES(?,'SMS','2026-01-01','2026-01-01')", (vid,))
    conn.execute("INSERT INTO vm_contacts(vendor_id,name,phone,email,created_at) VALUES(?,'Vendor Person','9999999999','v@example.test','2026-01-01')", (vid,))
    conn.commit()
    conn.close()
    return uid, ids


def new_task(conn, code, dept, owner, steps=2, **kw):
    ts = db.now()
    tid = conn.execute("INSERT INTO tasks(code,title,department_id,assignee_id,evidence_required,confidential,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                       (code, kw.get("title", code), dept, owner, kw.get("evidence", 0), kw.get("confidential", 0), ts, ts)).lastrowid
    for i in range(steps):
        conn.execute("INSERT INTO steps(task_id,seq,title,assignee_id) VALUES(?,?,?,?)", (tid, i + 1, "Step {}".format(i + 1), owner))
    conn.commit()
    return tid


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(Base, "server"):
            Base.uid, Base.dept = seed()
            Base.server = web.Server(("127.0.0.1", PORT), web.Handler)
            threading.Thread(target=Base.server.serve_forever, daemon=True).start()
        db.use_brand("testbrand")
        cls.conn = db.connect()
        web.reset_login_guard()
        views.TASK_PAGE_SIZE = 100000

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    n = 0

    def task(self, dept="IT Development", owner="emp", **kw):
        Base.n += 1
        self.conn.commit()
        return new_task(self.conn, "T-{}".format(Base.n), self.dept[dept], self.uid[owner] if owner else None, **kw)

    def steps(self, tid):
        return [r["id"] for r in self.conn.execute("SELECT id FROM steps WHERE task_id=? ORDER BY seq", (tid,))]

    def as_(self, name):
        c = Client()
        self.assertEqual(c.login(name)[0], 303)
        return c

    def status(self, tid):
        self.conn.commit()
        return self.conn.execute("SELECT status,progress FROM task_v WHERE id=?", (tid,)).fetchone()


class Auth(Base):
    def test_anonymous_redirected_and_no_data(self):
        status, text = Client().get("/tasks")
        self.assertEqual(status, 303)
        self.assertEqual(Client().post("/tasks/1/submit", csrf=False)[0], 401)

    def test_wrong_password_generic_and_lockout(self):
        c = Client()
        for _ in range(5):
            status, text = c.login("emp2", "wrong-password")
            self.assertEqual(status, 401)
            self.assertIn("Incorrect username or password", text)
        status, text = c.login("emp2")
        self.assertEqual(status, 401)
        self.assertIn("locked", text)
        web.reset_login_guard()
        self.assertEqual(Client().login("emp2")[0], 303)

    def test_unknown_user_same_message(self):
        self.assertIn("Incorrect username or password", Client().login("nobody", "x")[1])

    def test_forced_password_change(self):
        c = Client()
        c.login("fresh")
        status, _ = c.get("/tasks")
        self.assertEqual(status, 303)
        c.get("/password")
        self.assertEqual(c.post("/password", current_password=PW, new_password="short", confirm_password="short")[0], 400)
        self.assertEqual(c.post("/password", current_password=PW, new_password="Another-G00d-pass", confirm_password="Another-G00d-pass")[0], 303)
        self.assertEqual(c.get("/tasks")[0], 200)

    def test_session_token_hashed_and_cookie_flags(self):
        c = Client()
        c.post("/b/testbrand/login", csrf=False, username="emp", password=PW)
        self.assertIsNone(self.conn.execute("SELECT 1 FROM sessions WHERE token_hash=?", (c.cookie,)).fetchone())
        _, _, r = Client().req("POST", "/b/testbrand/login", urlencode(dict(username="emp", password=PW)), {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        self.assertIn("SameSite=Lax", r.getheader("Set-Cookie"))

    def test_idle_session_expires(self):
        c = self.as_("emp")
        self.conn.execute("UPDATE sessions SET last_seen='2020-01-01 00:00:00'")
        self.conn.commit()
        self.assertEqual(c.get("/my")[0], 303)

    def test_logout_invalidates_token(self):
        c = self.as_("emp")
        token = c.cookie
        c.post("/logout")
        c.cookie = token
        self.assertEqual(c.get("/my")[0], 303)

    def test_csrf_and_origin_enforced(self):
        tid = self.task()
        c = self.as_("emp")
        self.assertEqual(c.post("/tasks/{}/comment".format(tid), csrf=False, body="x")[0], 403)
        self.assertEqual(c.post("/tasks/{}/comment".format(tid), body="x", headers={"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(c.post("/tasks/{}/comment".format(tid), body="ok")[0], 303)

    def test_security_headers(self):
        _, _, r = Client().req("GET", "/login")
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")

    def test_static_traversal(self):
        for p in ("/static/../tracker/db.py", "/static/..%2f..%2fmanage.py", "/static/../../data/tracker.db"):
            self.assertEqual(Client().req("GET", p)[0], 404, p)


class Workflow(Base):
    def test_progress_approval_and_completion(self):
        tid = self.task()
        a, b = self.steps(tid)
        c = self.as_("emp")
        self.assertEqual(self.status(tid)["status"], "Not Started")
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 400)
        self.assertEqual(c.post("/steps/{}/toggle".format(a), hours="2.5")[0], 303)
        s = self.status(tid)
        self.assertEqual((s["status"], s["progress"]), ("In Progress", 50))
        self.assertEqual(c.post("/steps/{}/toggle".format(b))[0], 303)
        s = self.status(tid)
        self.assertEqual((s["status"], s["progress"]), ("In Progress", 100))
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 303)
        self.assertEqual(self.status(tid)["status"], "Awaiting Approval")
        self.assertEqual(c.post("/tasks/{}/approve".format(tid))[0], 403)
        lead = self.as_("itlead")
        self.assertEqual(lead.post("/tasks/{}/approve".format(tid))[0], 403)
        fin = self.as_("finhead")
        self.assertEqual(fin.post("/tasks/{}/approve".format(tid))[0], 404)
        head = self.as_("ithead")
        status, page_text = head.get("/tasks/{}".format(tid))
        self.assertIn("Approve and complete", page_text)
        self.assertEqual(head.post("/tasks/{}/approve".format(tid))[0], 303)
        self.assertEqual(self.status(tid)["status"], "Completed")
        status, text = c.get("/tasks/{}".format(tid))
        self.assertIn("st-done", text)
        self.assertIn("st-fill-done", text)
        self.assertEqual(c.post("/steps/{}/toggle".format(a))[0], 400)
        logged = self.conn.execute("SELECT SUM(hours) h FROM time_logs WHERE task_id=?", (tid,)).fetchone()["h"]
        self.assertEqual(logged, 2.5)

    def test_cannot_approve_own_task_even_as_head(self):
        tid = self.task(owner="ithead", steps=1)
        c = self.as_("ithead")
        c.get("/tasks/{}".format(tid))
        c.post("/steps/{}/toggle".format(self.steps(tid)[0]))
        c.post("/tasks/{}/submit".format(tid))
        self.assertEqual(c.post("/tasks/{}/approve".format(tid))[0], 403)
        self.assertEqual(self.as_("pm").post("/tasks/{}/approve".format(tid))[0], 303)

    def test_undo_cancels_submission_and_sendback(self):
        tid = self.task(steps=1)
        step = self.steps(tid)[0]
        c = self.as_("emp")
        c.post("/steps/{}/toggle".format(step))
        c.post("/tasks/{}/submit".format(tid))
        c.post("/steps/{}/toggle".format(step))
        self.assertEqual(self.status(tid)["status"], "Not Started")
        c.post("/steps/{}/toggle".format(step))
        c.post("/tasks/{}/submit".format(tid))
        self.assertEqual(self.as_("ithead").post("/tasks/{}/reject".format(tid), reason="Evidence is unclear")[0], 303)
        self.assertEqual(self.status(tid)["status"], "In Progress")

    def test_pendency_blocks_and_shows_to_named_person(self):
        tid = self.task(steps=1)
        other = self.as_("finemp")
        self.assertEqual(other.get("/tasks/{}".format(tid))[0], 404)
        c = self.as_("emp")
        self.assertEqual(c.post("/tasks/{}/pendency".format(tid), pending_dept_id=self.dept["Finance & Accounts"], pending_user_id=self.uid["finemp"], reason="Need bank letter", is_blocking="1")[0], 303)
        self.assertEqual(self.status(tid)["status"], "Blocked")
        status, text = other.get("/my")
        self.assertIn("Need bank letter", text)
        self.assertEqual(other.get("/tasks/{}".format(tid))[0], 200)
        c.post("/steps/{}/toggle".format(self.steps(tid)[0]))
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 400)
        pid = self.conn.execute("SELECT id FROM pendencies WHERE task_id=?", (tid,)).fetchone()["id"]
        self.conn.commit()
        self.assertEqual(self.as_("emp2").post("/pendency/{}/resolve".format(pid), resolution="x")[0], 404)
        self.assertEqual(other.post("/pendency/{}/resolve".format(pid), resolution="Shared")[0], 303)
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 303)

    def test_dependency_must_complete_and_no_cycle(self):
        a, b = self.task(steps=1), self.task(steps=1)
        code_a = self.conn.execute("SELECT code FROM tasks WHERE id=?", (a,)).fetchone()["code"]
        code_b = self.conn.execute("SELECT code FROM tasks WHERE id=?", (b,)).fetchone()["code"]
        self.conn.commit()
        head = self.as_("ithead")
        self.assertEqual(head.post("/tasks/{}/deps".format(b), code=code_a)[0], 303)
        self.assertEqual(head.post("/tasks/{}/deps".format(a), code=code_b)[0], 400)
        c = self.as_("emp")
        c.post("/steps/{}/toggle".format(self.steps(b)[0]))
        self.assertEqual(c.post("/tasks/{}/submit".format(b))[0], 400)

    def test_evidence_required_and_validation(self):
        tid = self.task(steps=1, evidence=1)
        c = self.as_("emp")
        c.post("/steps/{}/toggle".format(self.steps(tid)[0]))
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 400)
        self.assertEqual(c.upload("/tasks/{}/attach".format(tid), "x.exe", b"MZ")[0], 400)
        self.assertEqual(c.upload("/tasks/{}/attach".format(tid), "fake.pdf", b"<script>")[0], 400)
        self.assertEqual(c.upload("/tasks/{}/attach".format(tid), "../../proof.pdf", PDF)[0], 303)
        row = self.conn.execute("SELECT * FROM attachments WHERE task_id=?", (tid,)).fetchone()
        self.conn.commit()
        self.assertNotIn("/", row["orig_name"])
        path = os.path.join(db.attachments_dir(), row["stored_name"])
        self.assertEqual(oct(os.stat(path).st_mode)[-3:], "600")
        status, body, r = c.req("GET", "/attachments/{}".format(row["id"]))
        self.assertEqual(status, 200)
        self.assertIn("attachment", r.getheader("Content-Disposition"))
        self.assertEqual(r.getheader("Content-Type"), "application/octet-stream")
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 303)

    def test_invalid_input_rejected(self):
        tid = self.task()
        c = self.as_("emp")
        self.assertEqual(c.post("/tasks/{}/time".format(tid), hours="99", log_date="2026-01-01")[0], 400)
        self.assertEqual(c.post("/tasks/{}/time".format(tid), hours="-1", log_date="2026-01-01")[0], 400)
        self.assertEqual(c.post("/tasks/{}/time".format(tid), hours="nan", log_date="2026-01-01")[0], 400)
        self.assertEqual(c.post("/tasks/{}/time".format(tid), hours="1", log_date="2999-01-01")[0], 400)
        self.assertEqual(c.post("/tasks/{}/time".format(tid), hours="1", log_date="junk")[0], 400)

    def test_dashboard_pages_render_for_every_role(self):
        self.task()
        pages = ["/", "/my", "/tasks", "/departments", "/pendency", "/approvals", "/resources", "/timeline", "/password", "/export/tasks.csv"]
        for name in ("admin", "pm", "ithead", "itlead", "emp"):
            c = self.as_(name)
            for p in pages:
                self.assertEqual(c.get(p)[0], 200, (name, p))
        admin = self.as_("admin")
        for p in ("/admin/users", "/admin/users/new", "/audit", "/vendors", "/vendors/1", "/coverage", "/apis", "/risks", "/changes", "/tasks/new", "/time-standards", "/brand-settings"):
            self.assertEqual(admin.get(p)[0], 200, p)


class Privacy(Base):
    def test_employee_sees_only_assigned(self):
        mine, colleague = self.task(), self.task(owner="emp2", title="Colleague secret task")
        c = self.as_("emp")
        self.assertEqual(c.get("/tasks/{}".format(mine))[0], 200)
        self.assertEqual(c.get("/tasks/{}".format(colleague))[0], 404)
        self.assertNotIn("Colleague secret task", c.get("/tasks")[1])
        self.assertNotIn("Colleague secret task", c.get("/")[1])
        self.assertNotIn("Colleague secret task", c.req("GET", "/export/tasks.csv")[1])

    def test_idor_on_every_task_action(self):
        tid = self.task(owner="emp2")
        step = self.steps(tid)[0]
        c = self.as_("emp")
        c.get("/my")
        for path, form in [("/steps/{}/toggle".format(step), {}), ("/steps/{}/update".format(step), {"title": "x"}), ("/steps/{}/delete".format(step), {}),
                           ("/tasks/{}/steps".format(tid), {"title": "x"}), ("/tasks/{}/time".format(tid), {"hours": "1"}), ("/tasks/{}/pendency".format(tid), {"reason": "x", "pending_dept_id": "1"}),
                           ("/tasks/{}/comment".format(tid), {"body": "x"}), ("/tasks/{}/submit".format(tid), {}), ("/tasks/{}/approve".format(tid), {}),
                           ("/tasks/{}/edit".format(tid), {"title": "x", "priority": "Low"}), ("/tasks/{}/reopen".format(tid), {"reason": "x"})]:
            self.assertEqual(c.post(path, **form)[0], 404, path)
        self.assertEqual(self.status(tid)["progress"], 0)

    def test_head_limited_to_department(self):
        it, fin = self.task(), self.task(dept="Finance & Accounts", owner="finemp")
        head = self.as_("ithead")
        self.assertEqual(head.get("/tasks/{}".format(it))[0], 200)
        self.assertEqual(head.get("/tasks/{}".format(fin))[0], 404)
        self.assertEqual(head.post("/tasks/{}/edit".format(it), title="Moved", priority="Low", department_id=self.dept["Finance & Accounts"])[0], 303)
        self.conn.commit()
        self.assertEqual(self.conn.execute("SELECT department_id d FROM tasks WHERE id=?", (it,)).fetchone()["d"], self.dept["IT Development"])
        self.assertEqual(head.post("/tasks/{}/edit".format(it), title="X", priority="Low", assignee_id=self.uid["finemp"])[0], 403)

    def test_department_visibility_setting(self):
        tid = self.task(owner="emp2")
        c = self.as_("emp")
        self.assertEqual(c.get("/tasks/{}".format(tid))[0], 404)
        admin = self.as_("admin")
        self.assertEqual(admin.post("/admin/settings", employee_visibility="department")[0], 303)
        self.assertEqual(c.get("/tasks/{}".format(tid))[0], 200)
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 403)
        admin.post("/admin/settings", employee_visibility="assigned")

    def test_confidential_attachment(self):
        tid = self.task(steps=1, confidential=1)
        owner = self.as_("emp")
        owner.get("/tasks/{}".format(tid))
        owner.upload("/tasks/{}/attach".format(tid), "kyc.pdf", PDF)
        aid = self.conn.execute("SELECT id FROM attachments WHERE task_id=?", (tid,)).fetchone()["id"]
        self.conn.commit()
        lead = self.as_("itlead")
        self.assertEqual(lead.get("/tasks/{}".format(tid))[0], 200)
        self.assertNotIn("kyc.pdf", lead.get("/tasks/{}".format(tid))[1])
        self.assertEqual(lead.req("GET", "/attachments/{}".format(aid))[0], 404)
        self.assertEqual(self.as_("ithead").req("GET", "/attachments/{}".format(aid))[0], 200)
        self.assertEqual(owner.req("GET", "/attachments/{}".format(aid))[0], 200)

    def test_secrets_refused_in_text(self):
        tid = self.task()
        c = self.as_("emp")
        for bad in ("password: Hunter2!", "the password is Hunter2", "api_key=abcd1234", "AKIAIOSFODNN7EXAMPLE", "PAN ABCDE1234F", "Aadhaar 2345 6789 0123", "-----BEGIN RSA PRIVATE KEY-----"):
            self.assertEqual(c.post("/tasks/{}/comment".format(tid), body=bad)[0], 422, bad)
        self.assertEqual(c.post("/tasks/{}/comment".format(tid), body="Income tax login password is with the CFO")[0], 303)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) c FROM comments WHERE task_id=?", (tid,)).fetchone()["c"], 1)
        self.conn.commit()

    def test_xss_escaped(self):
        tid = self.task()
        c = self.as_("emp")
        c.post("/tasks/{}/comment".format(tid), body='<script>alert(1)</script>"><img src=x>')
        text = c.get("/tasks/{}".format(tid))[1]
        self.assertNotIn("<script>alert", text)
        self.assertNotIn("<img src=x", text)
        self.assertIn("&lt;script&gt;", text)

    def test_csv_formula_neutralised(self):
        self.task(owner="emp", title="=HYPERLINK(\"http://evil\")")
        self.assertIn("'=HYPERLINK", self.as_("emp").req("GET", "/export/tasks.csv")[1].replace('""', '"'))

    def test_role_gates(self):
        c = self.as_("emp")
        for p in ("/admin/users", "/admin/users/new", "/audit", "/vendors", "/vendors/1", "/risks", "/changes", "/tasks/new", "/time-standards", "/brand-settings"):
            self.assertEqual(c.get(p)[0], 403, p)
        c2 = self.as_("pm")
        self.assertEqual(c2.get("/admin/users")[0], 403)
        self.assertEqual(c2.get("/vendors")[0], 200)
        self.assertEqual(c2.post("/admin/users/{}".format(self.uid["emp"]), full_name="x", role="super_admin", department_id="1")[0], 403)
        self.assertNotIn("9999999999", self.as_("pm").get("/vendors/1")[1])

    def test_employee_cannot_see_resources_of_others(self):
        text = self.as_("emp").get("/resources")[1]
        self.assertNotIn("Finemp", text)
        self.assertNotIn("Hiring plan", text)

    def test_contacts_with_permission_are_audited(self):
        self.assertIn("9999999999", self.as_("admin").get("/vendors/1")[1])
        self.assertTrue(self.conn.execute("SELECT 1 FROM audit_log WHERE action='contacts.viewed'").fetchone())
        self.conn.commit()


class Admin(Base):
    def test_user_lifecycle(self):
        admin = self.as_("admin")
        admin.get("/admin/users/new")
        status, text = admin.post("/admin/users/new", username="newbie", full_name="New Bie", role="employee", department_id=self.dept["HR & Admin"])
        self.assertEqual(status, 200)
        temp = re.search(r'class="secret">([^<]+)<', text).group(1)
        row = self.conn.execute("SELECT * FROM users WHERE username='newbie'").fetchone()
        self.conn.commit()
        self.assertNotIn(temp, row["pw_hash"])
        self.assertEqual(self.as_("admin").post("/admin/users/new", username="newbie", full_name="Dup", role="employee", department_id="1")[0], 400)
        u = Client()
        self.assertEqual(u.login("newbie", temp)[0], 303)
        self.assertEqual(u.get("/my")[0], 303)
        self.assertEqual(admin.post("/admin/users/{}/deactivate".format(row["id"]))[0], 303)
        self.assertEqual(u.get("/password")[0], 303)
        self.assertEqual(Client().login("newbie", temp)[0], 401)

    def test_cannot_remove_self_or_last_admin(self):
        admin = self.as_("admin")
        self.assertEqual(admin.post("/admin/users/{}/deactivate".format(self.uid["admin"]))[0], 400)
        self.assertEqual(admin.post("/admin/users/{}".format(self.uid["admin"]), full_name="A", role="employee", department_id=self.dept["HR & Admin"])[0], 400)

    def test_role_change_ends_sessions(self):
        target = self.as_("emp2")
        admin = self.as_("admin")
        admin.post("/admin/users/{}".format(self.uid["emp2"]), full_name="Emp2", role="team_lead", department_id=self.dept["IT Development"])
        self.assertEqual(target.get("/my")[0], 303)
        admin.post("/admin/users/{}".format(self.uid["emp2"]), full_name="Emp2", role="employee", department_id=self.dept["IT Development"])

    def test_audit_is_append_only(self):
        self.as_("emp")
        for sql in ("DELETE FROM audit_log", "UPDATE audit_log SET action='x'"):
            with self.assertRaises(sqlite3.DatabaseError):
                self.conn.execute(sql)
        self.conn.rollback()

    def test_change_request_self_approval_blocked(self):
        pm = self.as_("pm")
        pm.get("/changes")
        pm.post("/changes/new", title="Scope", department_id=self.dept["IT Development"])
        cid = self.conn.execute("SELECT MAX(id) i FROM changes").fetchone()["i"]
        self.conn.commit()
        self.assertEqual(pm.post("/changes/{}".format(cid), decision="Approved")[0], 403)
        self.assertEqual(self.as_("admin").post("/changes/{}".format(cid), decision="Approved")[0], 303)


class Robustness(Base):
    def test_concurrent_step_updates(self):
        tids = [self.task(steps=1) for _ in range(30)]
        users = [self.as_("emp") for _ in range(6)]
        results = []

        def work(c, chunk):
            for tid in chunk:
                results.append(c.post("/tasks/{}/time".format(tid), hours="1", log_date="2026-01-01")[0])
        threads = [threading.Thread(target=work, args=(users[i], tids[i::6])) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(results, [303] * 30)

    def test_oversized_body_refused(self):
        c = self.as_("emp")
        status, _, _ = c.req("POST", "/tasks/1/comment", b"x", {"Content-Length": str(web.MAX_BODY + 1), "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 413)

    def test_backup_restores_cleanly(self):
        out = tempfile.mkdtemp()
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "manage.py", "backup", "--dir", out], cwd=root, capture_output=True, text=True, env=dict(os.environ))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Verified: integrity ok", r.stdout)
        shutil.rmtree(out)

    def test_network_bind_requires_tls(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "manage.py", "serve", "--host", "0.0.0.0"], cwd=root, capture_output=True, text=True, env=dict(os.environ), timeout=20)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Refusing", r.stderr)


class Details(Base):
    GOOD = dict(d_vendor="Signzy", d_endpoint_uat="https://uat.vendor.com/v1", d_domain="uat.vendor.com", d_auth_method="API key",
                d_key_name="signzy-uat", d_secret_ref="aws-sm://creditmantra/signzy/uat")

    def api_task(self):
        tid = self.task(steps=1)
        self.conn.execute("UPDATE tasks SET kind='vendor' WHERE id=?", (tid,))
        self.conn.commit()
        return tid

    def test_required_details_block_submission(self):
        tid = self.api_task()
        c = self.as_("emp")
        c.post("/steps/{}/toggle".format(self.steps(tid)[0]))
        status, text = c.post("/tasks/{}/submit".format(tid))
        self.assertEqual(status, 400)
        self.assertIn("UAT endpoint", text)
        self.assertEqual(c.post("/tasks/{}/details".format(tid), **self.GOOD)[0], 303)
        self.assertIn("uat.vendor.com", c.get("/tasks/{}".format(tid))[1])
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 303)

    def test_no_auth_needs_no_key(self):
        tid = self.api_task()
        c = self.as_("emp")
        c.post("/steps/{}/toggle".format(self.steps(tid)[0]))
        c.post("/tasks/{}/details".format(tid), d_vendor="V", d_endpoint_uat="https://a.io/x", d_domain="a.io", d_auth_method="None")
        self.assertEqual(c.post("/tasks/{}/submit".format(tid))[0], 303)

    def test_real_keys_and_bad_values_refused(self):
        tid = self.api_task()
        c = self.as_("emp")
        for field, bad in [("d_key_name", "AbCdEf123456GhIjKl789012MnOp"), ("d_secret_ref", "0123456789abcdef0123456789abcdef"),
                           ("d_endpoint_uat", "javascript:alert(1)"), ("d_endpoint_uat", "https://user:pw@vendor.com/"), ("d_domain", "https://a.io"), ("d_auth_method", "Magic")]:
            self.assertEqual(c.post("/tasks/{}/details".format(tid), **{field: bad})[0], 400, bad)
        self.assertEqual(c.post("/tasks/{}/details".format(tid), d_endpoint_uat="https://a.io/?api_key=abc123")[0], 422)
        self.assertIsNone(self.conn.execute("SELECT 1 FROM details WHERE entity='task' AND entity_id=?", (tid,)).fetchone())
        self.conn.commit()

    def test_details_permissions(self):
        tid = self.api_task()
        other = self.as_("finemp")
        other.get("/my")
        self.assertEqual(other.post("/tasks/{}/details".format(tid), **self.GOOD)[0], 404)
        conf = self.task(steps=1, confidential=1)
        self.conn.execute("UPDATE tasks SET kind='bank' WHERE id=?", (conf,))
        self.conn.execute("INSERT INTO details VALUES('task',?,'bank_name','HiddenBank',NULL,'2026-01-01')", (conf,))
        self.conn.commit()
        lead = self.as_("itlead")
        self.assertNotIn("HiddenBank", lead.get("/tasks/{}".format(conf))[1])
        self.assertEqual(lead.post("/tasks/{}/details".format(conf), d_bank_name="X")[0], 403)
        self.assertIn("HiddenBank", self.as_("ithead").get("/tasks/{}".format(conf))[1])

    def test_api_page_add_details_and_live_gate(self):
        head = self.as_("ithead")
        head.get("/apis")
        self.assertEqual(head.post("/apis/new", module="PAN check", vendor="Acme", api_type="RE API")[0], 303)
        self.conn.commit()
        aid = self.conn.execute("SELECT id FROM apis WHERE module='PAN check'").fetchone()["id"]
        self.conn.commit()
        self.assertEqual(head.post("/apis/{}".format(aid), stage="Live")[0], 400)
        good = {k: v for k, v in self.GOOD.items() if k != "d_vendor"}
        self.assertEqual(head.post("/apis/{}/details".format(aid), **good)[0], 303)
        self.assertEqual(head.post("/apis/{}".format(aid), stage="Live")[0], 400)
        good["d_endpoint_prod"] = "https://api.vendor.com/v1"
        head.post("/apis/{}/details".format(aid), **good)
        self.assertEqual(head.post("/apis/{}".format(aid), stage="Live")[0], 303)
        emp = self.as_("emp")
        self.assertIn("uat.vendor.com", emp.get("/apis/{}".format(aid))[1])
        self.assertEqual(emp.post("/apis/{}/details".format(aid), **good)[0], 403)
        self.assertEqual(self.as_("finemp").get("/apis/{}".format(aid))[0], 403)

    def test_new_task_uses_type_steps(self):
        pm = self.as_("pm")
        pm.get("/tasks/new")
        self.assertEqual(pm.post("/tasks/new", title="Typed task", kind="domain", priority="Low", department_id=self.dept["IT Development"])[0], 303)
        self.conn.commit()
        tid = self.conn.execute("SELECT id FROM tasks WHERE title='Typed task'").fetchone()["id"]
        self.assertEqual(len(self.steps(tid)), 4)
        self.conn.commit()

    def test_every_kind_renders(self):
        admin = self.as_("admin")
        for kind in views.kinds.KINDS:
            tid = self.task()
            self.conn.execute("UPDATE tasks SET kind=? WHERE id=?", (kind, tid))
            self.conn.commit()
            self.assertEqual(admin.get("/tasks/{}".format(tid))[0], 200, kind)
        for kind, steps in views.TEMPLATES.items():
            self.assertIn(kind, views.kinds.KINDS)


class Vault(Base):
    SECRET = "sk-Very-Real-Key-9f8e7d6c5b4a"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not os.path.exists(views.vault.key_path()):
            views.vault.write_new_key(views.vault.key_path())
        cls.conn.execute("UPDATE users SET perm_vault=1 WHERE username IN ('ithead','emp')")
        cls.conn.commit()

    def new_api(self):
        Base.n += 1
        aid = self.conn.execute("INSERT INTO apis(module,vendor) VALUES(?,'V')", ("M{}".format(Base.n),)).lastrowid
        self.conn.commit()
        return aid

    def stored(self, c=None):
        aid = self.new_api()
        c = c or self.as_("ithead")
        self.assertEqual(c.post("/secrets/api/{}".format(aid), env="UAT", name="API key", secret_value=self.SECRET)[0], 303)
        self.conn.commit()
        return aid, self.conn.execute("SELECT id FROM secrets WHERE entity_id=? AND entity='api'", (aid,)).fetchone()["id"], c

    def test_encrypted_at_rest_and_never_logged(self):
        aid, sid, c = self.stored()
        self.conn.commit()
        for name in ("tracker.db", "tracker.db-wal"):
            path = os.path.join(db.brand_dir("testbrand"), name)
            if os.path.exists(path):
                # A separate process: opening the file in this one would drop SQLite's locks and corrupt it.
                found = subprocess.run(["grep", "-qa", self.SECRET, path]).returncode == 0
                self.assertFalse(found, name)
        self.assertFalse(self.conn.execute("SELECT 1 FROM audit_log WHERE detail LIKE ?", ("%" + self.SECRET + "%",)).fetchone())
        self.assertNotIn(self.SECRET, c.get("/apis/{}".format(aid))[1])
        self.assertNotIn(self.SECRET, c.req("GET", "/export/tasks.csv")[1])
        self.conn.commit()

    def test_reveal_needs_password_and_is_audited(self):
        aid, sid, c = self.stored()
        c.get("/apis/{}".format(aid))
        status, text = c.post("/secrets/{}/reveal".format(sid), current_password="wrong-password")
        self.assertEqual(status, 303)
        self.assertNotIn(self.SECRET, text)
        status, text = c.post("/secrets/{}/reveal".format(sid), current_password=PW)
        self.assertEqual(status, 200)
        self.assertIn(self.SECRET, text)
        actions = [r["action"] for r in self.conn.execute("SELECT action FROM audit_log WHERE entity='api' AND entity_id=? ORDER BY id", (aid,))]
        self.assertEqual(actions, ["secret.saved", "secret.reveal_denied", "secret.revealed"])
        self.conn.commit()

    def test_repeated_wrong_password_ends_session(self):
        aid, sid, c = self.stored()
        victim = self.as_("emp")
        victim.get("/apis/{}".format(aid))
        for _ in range(5):
            victim.post("/secrets/{}/reveal".format(sid), current_password="wrong-password")
        self.assertEqual(victim.get("/my")[0], 303)
        self.conn.execute("UPDATE users SET locked_until=NULL, failed_logins=0 WHERE username='emp'")
        self.conn.commit()

    def test_permission_required_everywhere(self):
        aid, sid, c = self.stored()
        for name in ("admin", "pm", "itlead"):
            u = self.as_(name)
            text = u.get("/apis/{}".format(aid))[1]
            self.assertNotIn("Reveal", text, name)
            self.assertEqual(u.post("/secrets/{}/reveal".format(sid), current_password=PW)[0], 403, name)
            self.assertEqual(u.post("/secrets/api/{}".format(aid), env="UAT", name="API key", secret_value="x")[0], 403, name)
            self.assertEqual(u.post("/secrets/{}/delete".format(sid))[0], 403, name)
        emp = self.as_("emp")
        emp.get("/apis/{}".format(aid))
        self.assertEqual(emp.post("/secrets/{}/reveal".format(sid), current_password=PW)[0], 200)
        self.assertEqual(emp.post("/secrets/{}/delete".format(sid))[0], 403)

    def test_vault_permission_does_not_open_other_tasks(self):
        tid = self.task(owner="finemp", dept="Finance & Accounts")
        self.conn.execute("UPDATE tasks SET kind='infra' WHERE id=?", (tid,))
        self.conn.commit()
        emp = self.as_("emp")
        self.assertEqual(emp.post("/secrets/task/{}".format(tid), env="UAT", name="API key", secret_value="x")[0], 404)

    def test_tampered_or_moved_ciphertext_refused(self):
        aid, sid, c = self.stored()
        other = self.new_api()
        self.conn.execute("UPDATE secrets SET entity_id=? WHERE id=?", (other, sid))
        self.conn.commit()
        status, text = c.post("/secrets/{}/reveal".format(sid), current_password=PW)
        self.assertEqual(status, 503)
        self.assertNotIn(self.SECRET, text)

    def test_secret_sets_location_and_delete_clears_it(self):
        aid, sid, c = self.stored()
        get = lambda: self.conn.execute("SELECT value FROM details WHERE entity='api' AND entity_id=? AND field='secret_ref'", (aid,)).fetchone()
        self.assertEqual(get()["value"], "tracker-vault")
        self.conn.commit()
        c.post("/secrets/{}/delete".format(sid))
        self.assertIsNone(get())
        self.conn.commit()

    def test_guard_still_blocks_keys_elsewhere(self):
        aid, _, c = self.stored()
        self.assertEqual(c.post("/apis/{}/details".format(aid), d_key_name="AbCdEf123456GhIjKl789012MnOp")[0], 400)

    def test_missing_master_key_fails_safely(self):
        path = views.vault.key_path()
        aid, sid, c = self.stored()
        os.rename(path, path + ".away")
        try:
            self.assertEqual(c.post("/secrets/{}/reveal".format(sid), current_password=PW)[0], 503)
            self.assertEqual(c.post("/secrets/api/{}".format(aid), env="Prod", name="API key", secret_value="x")[0], 503)
        finally:
            os.rename(path + ".away", path)

    def test_rotation_keeps_values_readable(self):
        aid, sid, c = self.stored()
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "manage.py", "vault-rotate"], cwd=root, capture_output=True, text=True, env=dict(os.environ))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.SECRET, c.post("/secrets/{}/reveal".format(sid), current_password=PW)[1])

    def test_backup_holds_no_master_key(self):
        import tarfile
        self.stored()
        out = tempfile.mkdtemp()
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "manage.py", "backup", "--dir", out], cwd=root, check=True, capture_output=True, env=dict(os.environ))
        archive = [f for f in os.listdir(out)][0]
        with tarfile.open(os.path.join(out, archive)) as tar:
            self.assertFalse([m for m in tar.getnames() if "vault" in m])
        shutil.rmtree(out)


class VendorManagement(Base):
    def vendor(self, name="Multi Co"):
        admin = self.as_("admin")
        admin.get("/vendors")
        Base.n += 1
        full = "{} {}".format(name, Base.n)
        self.assertEqual(admin.post("/vendors/new", name=full, category="Software", criticality="High")[0], 303)
        self.conn.commit()
        vid = self.conn.execute("SELECT id FROM vm_vendors WHERE name=?", (full,)).fetchone()["id"]
        self.conn.commit()
        return vid, admin

    def agr(self, **kw):
        base = dict(title="MSA", agreement_type="MSA", status="Draft", billing_cycle="")
        base.update(kw)
        return base

    def test_one_vendor_many_agreements_and_contacts(self):
        vid, a = self.vendor()
        for t in ("SMS", "WhatsApp"):
            self.assertEqual(a.post("/vendors/{}/agreements".format(vid), **self.agr(title=t))[0], 303)
        self.assertEqual(a.post("/vendors/{}/contacts".format(vid), name="Sales Person", contact_type="Sales", is_primary="1")[0], 303)
        self.assertEqual(a.post("/vendors/{}/contacts".format(vid), name="Tech Person", contact_type="Technical", is_primary="1")[0], 303)
        text = a.get("/vendors/{}".format(vid))[1]
        for expected in ("SMS", "WhatsApp", "Sales Person", "Tech Person"):
            self.assertIn(expected, text)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) c FROM vm_contacts WHERE vendor_id=? AND is_primary=1", (vid,)).fetchone()["c"], 1)
        self.conn.commit()

    def test_contact_permission_blocks_view_and_edit(self):
        vid, a = self.vendor()
        a.post("/vendors/{}/contacts".format(vid), name="Hidden Person", phone="9123456780", contact_type="Sales")
        pm = self.as_("pm")
        text = pm.get("/vendors/{}".format(vid))[1]
        self.assertNotIn("9123456780", text)
        self.assertNotIn("Hidden Person", text)
        self.assertEqual(pm.post("/vendors/{}/contacts".format(vid), name="X", contact_type="Sales")[0], 403)
        self.assertNotIn("9123456780", pm.req("GET", "/vendors/export.csv")[1])

    def test_expiry_alert_and_validation(self):
        vid, a = self.vendor()
        soon = (views.date.today() + views.timedelta(days=10)).isoformat()
        a.post("/vendors/{}/agreements".format(vid), **self.agr(title="Renew me", expiry_date=soon))
        self.assertIn("Renew me expires in 10 d", a.get("/vendors")[1])
        self.assertEqual(a.post("/vendors/{}/agreements".format(vid), **self.agr(effective_date="2026-02-01", expiry_date="2026-01-01"))[0], 400)
        self.assertEqual(a.post("/vendors/{}/agreements".format(vid), **self.agr(status="Nope"))[0], 400)

    def test_agreement_from_other_vendor_refused(self):
        v1, a = self.vendor()
        v2, _ = self.vendor()
        a.post("/vendors/{}/agreements".format(v1), **self.agr(title="Mine"))
        aid = self.conn.execute("SELECT id FROM vm_agreements WHERE vendor_id=?", (v1,)).fetchone()["id"]
        self.conn.commit()
        self.assertEqual(a.post("/vendors/{}/contacts".format(v2), name="X", contact_type="Sales", agreement_id=aid)[0], 400)

    def test_coverage_flags_single_vendor(self):
        v1, a = self.vendor()
        for module, vendor in (("Only One", "A1"), ("Has Two", "A2"), ("Has Two", "A3")):
            self.conn.execute("INSERT INTO apis(module,vendor,stage) VALUES(?,?,'Live')", (module, vendor))
        self.conn.commit()
        text = a.get("/coverage")[1]
        self.assertIn("Single vendor", text)
        self.assertIn("Covered", text)

    def test_vendor_pendency_shows_on_vendor_page(self):
        vid, a = self.vendor()
        tid = self.task()
        c = self.as_("emp")
        self.assertEqual(c.post("/tasks/{}/pendency".format(tid), pending_dept_id=self.dept["IT Development"], pending_vendor_id=vid, reason="Waiting for vendor keys", is_blocking="1")[0], 303)
        self.assertIn("vendor:", c.get("/tasks/{}".format(tid))[1])
        self.assertIn("Waiting for vendor keys", a.get("/vendors/{}".format(vid))[1])
        self.assertEqual(c.post("/tasks/{}/vendors".format(tid), vendor_id=vid)[0], 303)

    def test_document_upload_and_permission(self):
        vid, a = self.vendor()
        b = "----x"
        def body(name, content):
            fields = "".join("--{}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n".format(b, k, v) for k, v in (("csrf", a.csrf), ("doc_type", "NDA")))
            return fields.encode() + "--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n\r\n".format(b, name).encode() + content + "\r\n--{}--\r\n".format(b).encode()
        head = {"Content-Type": "multipart/form-data; boundary=" + b}
        self.assertEqual(a.req("POST", "/vendors/{}/docs".format(vid), body("bad.exe", b"MZ"), head)[0], 400)
        self.assertEqual(a.req("POST", "/vendors/{}/docs".format(vid), body("nda.pdf", PDF), head)[0], 303)
        did = self.conn.execute("SELECT id FROM vm_docs WHERE vendor_id=?", (vid,)).fetchone()["id"]
        self.conn.commit()
        self.assertEqual(self.as_("emp").req("GET", "/vendor-docs/{}".format(did))[0], 403)
        self.assertEqual(a.req("GET", "/vendor-docs/{}".format(did))[0], 200)


class TimeControl(Base):
    def test_who_can_set_time(self):
        tid = self.task(steps=2)
        for name, expected in (("emp", 403), ("itlead", 403), ("finhead", 404)):
            c = self.as_(name)
            c.get("/my")
            self.assertEqual(c.post("/tasks/{}/time-target".format(tid), hours="5", days="1")[0], expected, name)
        head = self.as_("ithead")
        head.get("/my")
        self.assertEqual(head.post("/tasks/{}/time-target".format(tid), hours="5", days="2", note="Small job")[0], 303)
        self.conn.commit()
        row = self.conn.execute("SELECT target_hours,target_set_by FROM tasks WHERE id=?", (tid,)).fetchone()
        self.assertEqual((row["target_hours"], row["target_set_by"]), (5, self.uid["ithead"]))
        self.conn.commit()
        self.assertEqual(self.as_("pm").post("/tasks/{}/time-target".format(tid), use_suggested="1")[0], 303)

    def test_department_standard_overrides_suggestion(self):
        tid = self.task(steps=2)
        self.conn.execute("UPDATE tasks SET kind='domain' WHERE id=?", (tid,))
        self.conn.commit()
        head = self.as_("ithead")
        self.assertIn("Suggested for this task type", head.get("/tasks/{}".format(tid))[1])
        self.assertEqual(head.post("/time-standards", kind="domain", hours="11", days="3")[0], 303)
        self.assertIn("IT Development standard", head.get("/tasks/{}".format(tid))[1])
        self.assertEqual(head.post("/tasks/{}/time-target".format(tid), use_suggested="1")[0], 303)
        self.conn.commit()
        self.assertEqual(self.conn.execute("SELECT target_hours h FROM tasks WHERE id=?", (tid,)).fetchone()["h"], 11)
        steps = self.conn.execute("SELECT est_hours e FROM steps WHERE task_id=?", (tid,)).fetchall()
        self.assertEqual(sum(s["e"] for s in steps), 11)
        self.conn.commit()
        head.post("/time-standards", kind="domain", hours="", days="")

    def test_head_cannot_change_other_department_standard(self):
        head = self.as_("finhead")
        head.get("/time-standards")
        head.post("/time-standards", kind="infra", hours="7", days="2", dept=self.dept["IT Development"])
        self.conn.commit()
        row = self.conn.execute("SELECT department_id d FROM time_standards WHERE kind='infra' AND hours=7").fetchone()
        self.assertEqual(row["d"], self.dept["Finance & Accounts"])
        self.conn.commit()

    def test_bulk_apply_leaves_existing_alone_and_deadline_follows(self):
        keep = self.task(owner="finemp", dept="Finance & Accounts")
        self.conn.execute("UPDATE tasks SET target_hours=99, target_days=9 WHERE id=?", (keep,))
        fresh = self.task(owner="finemp", dept="Finance & Accounts")
        self.conn.execute("UPDATE tasks SET start_date='2026-11-02' WHERE id=?", (fresh,))
        self.conn.commit()
        head = self.as_("finhead")
        head.get("/time-standards")
        self.assertEqual(head.post("/time-standards/apply")[0], 303)
        self.conn.commit()
        self.assertEqual(self.conn.execute("SELECT target_hours h FROM tasks WHERE id=?", (keep,)).fetchone()["h"], 99)
        row = self.conn.execute("SELECT target_hours h,due_date d FROM tasks WHERE id=?", (fresh,)).fetchone()
        self.assertEqual((row["h"], row["d"]), (8, "2026-11-04"))
        self.conn.commit()


class PlatformClient(Client):
    """Platform requests use their own cookie, kept apart from any brand session."""
    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = "cm_platform=" + self.cookie
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        m = re.search(r"cm_platform=([^;]*);", r.getheader("Set-Cookie") or "")
        if m:
            self.cookie = m.group(1) or None
        return r.status, data.decode("utf-8", "replace"), r

    def login_owner(self):
        return self.post("/platform/login", csrf=False, username="owner", password=PW)[0]


def _in_brand(slug, sql, params=()):
    previous = db.current_brand()
    db.use_brand(slug)
    conn = db.connect()
    value = conn.execute(sql, params).fetchone()[0]
    conn.close()
    db.use_brand(previous or "testbrand")
    return value


def _first_dept(slug):
    return _in_brand(slug, "SELECT MIN(id) FROM departments")


class Brands(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        db.use_platform()
        conn = db.connect()
        if not conn.execute("SELECT 1 FROM users WHERE username='owner'").fetchone():
            conn.execute("INSERT INTO users(username,full_name,role,pw_hash,must_change_password,created_at) VALUES('owner','Owner','super_admin',?,0,?)", (security.hash_password(PW), db.now()))
            conn.commit()
        conn.close()
        db.use_brand("testbrand")

    def make_brand(self, slug):
        c = PlatformClient()
        self.assertEqual(c.login_owner(), 303)
        c.get("/platform/")
        status, text = c.post("/platform/brands/new", name=slug.title(), slug=slug, task_prefix="X", user_limit="3", contact_name="Boss")
        self.assertEqual(status, 200, text[:400])
        return c, re.search(r'class="secret">([^<]+)<', text).group(1)

    def brand_client(self, slug, password):
        c = Client()
        status, _ = c.post("/b/{}/login".format(slug), csrf=False, username="admin", password=password)
        self.assertEqual(status, 303)
        c.get("/password")
        new = "Brand-Owner-Pass-99"
        self.assertEqual(c.post("/password", current_password=password, new_password=new, confirm_password=new)[0], 303)
        c.get("/my")
        return c

    def test_brands_are_fully_isolated(self):
        _, pw_a = self.make_brand("alpha-co")
        _, pw_b = self.make_brand("beta-co")
        a, b = self.brand_client("alpha-co", pw_a), self.brand_client("beta-co", pw_b)
        self.assertEqual(a.post("/tasks/new", title="Alpha secret plan", priority="Low", kind="domain", department_id=_first_dept("alpha-co"))[0], 303)
        self.assertIn("Alpha secret plan", a.get("/tasks")[1])
        self.assertNotIn("Alpha secret plan", b.get("/tasks")[1])
        self.assertEqual(b.get("/tasks/1")[0], 404)
        # A session from one brand is worthless in another, even with the brand name swapped.
        forged = Client()
        forged.cookie = a.cookie.replace("alpha-co.", "beta-co.")
        self.assertEqual(forged.get("/tasks")[0], 303)
        # On another brand's URL, this brand's session does not sign anyone in.
        cross = Client()
        cross.cookie = a.cookie
        self.assertIn('name="password"', cross.get("/b/beta-co/login")[1])
        # A brand's user cannot use those details on the platform console.
        self.assertEqual(Client().post("/platform/login", csrf=False, username="admin", password="Brand-Owner-Pass-99")[0], 401)
        self.assertEqual(_in_brand("beta-co", "SELECT COUNT(*) FROM tasks"), 0)

    def test_vault_key_differs_per_brand(self):
        if not os.path.exists(views.vault.key_path()):
            views.vault.write_new_key(views.vault.key_path())
        db.use_brand("testbrand")
        nonce, cipher = views.vault.encrypt("api", 1, "UAT", "API key", "s3cret")
        self.assertEqual(views.vault.decrypt("api", 1, "UAT", "API key", nonce, cipher), "s3cret")
        self.make_brand("gamma-co")
        db.use_brand("gamma-co")
        with self.assertRaises(views.vault.VaultError):
            views.vault.decrypt("api", 1, "UAT", "API key", nonce, cipher)
        db.use_brand("testbrand")

    def test_platform_needs_platform_login(self):
        self.assertEqual(Client().req("GET", "/platform/")[0], 303)
        self.assertEqual(self.as_("admin").req("GET", "/platform/")[0], 303)
        self.assertEqual(Client().req("GET", "/b/testbrand/brand.css")[0], 200)
        self.assertEqual(Client().req("GET", "/b/no-such-brand/login")[0], 404)
        self.assertEqual(Client().req("GET", "/b/../../etc/login")[0], 404)

    def test_suspend_blocks_everyone_then_restores(self):
        c, pw = self.make_brand("delta-co")
        d = self.brand_client("delta-co", pw)
        bid = db.get_brand("delta-co")["id"]
        c.get("/platform/brands/{}".format(bid))
        self.assertEqual(c.post("/platform/brands/{}".format(bid), name="Delta", status="Suspended", user_limit="3")[0], 303)
        self.assertEqual(d.get("/tasks")[0], 403)
        self.assertEqual(Client().get("/b/delta-co/login")[0], 403)
        self.assertEqual(c.post("/platform/brands/{}/open".format(bid))[0], 400)
        c.post("/platform/brands/{}".format(bid), name="Delta", status="Active", user_limit="3")
        self.assertEqual(d.get("/tasks")[0], 200)

    def test_support_access_is_visible_and_can_be_turned_off(self):
        c, pw = self.make_brand("eps-co")
        bid = db.get_brand("eps-co")["id"]
        status, _, r = c.req("POST", "/platform/brands/{}/open".format(bid), urlencode({"csrf": c.csrf}), {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200)
        link = re.search(r'data-autofollow href="([^"]+)"', _).group(1).replace("&amp;", "&")
        support = Client()
        self.assertEqual(support.req("GET", link)[0], 303)
        self.assertEqual(Client().req("GET", link)[0], 403, "a link works only once")
        self.assertEqual(Client().req("GET", "/b/eps-co/handoff?code=made-up")[0], 403)
        status, text = support.get("/")
        self.assertEqual(status, 200)
        self.assertIn("Platform support", text)
        self.assertEqual(support.post("/secrets/api/1", env="UAT", name="API key", secret_value="x")[0], 403)
        admin = self.brand_client("eps-co", pw)
        self.assertIn("support.opened", admin.get("/audit")[1])
        sid = _in_brand("eps-co", "SELECT id FROM users WHERE username=?", (db.SUPPORT_USER,))
        self.assertEqual(admin.post("/admin/users/{}/reset".format(sid))[0], 400)
        self.assertEqual(admin.post("/admin/users/{}".format(sid), full_name="S", role="super_admin", perm_contacts="1")[0], 400, "permissions are fixed even for the organisation's admin")
        target = _in_brand("eps-co", "SELECT id FROM users WHERE username='admin'")
        support.get("/my")
        for path, form in (("/admin/users/{}".format(sid), dict(full_name="S", role="super_admin", perm_contacts="1", perm_vault="1")), ("/admin/users/{}/reset".format(target), {}), ("/admin/users/{}/deactivate".format(target), {}),
                           ("/admin/users/new", dict(username="back", full_name="B", role="super_admin")), ("/admin/settings", dict(employee_visibility="department")), ("/secrets/api/1", dict(env="UAT", name="API key", secret_value="x"))):
            self.assertEqual(support.post(path, **form)[0], 403, path)
        self.assertEqual(_in_brand("eps-co", "SELECT perm_contacts+perm_vault FROM users WHERE id=?", (sid,)), 0)
        self.assertEqual(admin.post("/admin/users/{}/deactivate".format(sid))[0], 303)
        self.assertEqual(support.get("/")[0], 303)
        self.assertEqual(c.post("/platform/brands/{}/open".format(bid))[0], 403)
        self.assertEqual(admin.post("/admin/users/{}/support-on".format(sid))[0], 303)
        self.assertEqual(c.post("/platform/brands/{}/open".format(bid))[0], 200, "the organisation can turn it back on")

    def test_user_limit_enforced(self):
        c, pw = self.make_brand("zeta-co")
        admin = self.brand_client("zeta-co", pw)
        admin.get("/admin/users/new")
        dept = _first_dept("zeta-co")
        for i, expected in ((1, 200), (2, 200), (3, 400)):
            self.assertEqual(admin.post("/admin/users/new", username="u{}".format(i), full_name="U", role="employee", department_id=dept)[0], expected, i)

    def test_white_label_settings(self):
        c, pw = self.make_brand("eta-co")
        admin = self.brand_client("eta-co", pw)
        admin.get("/brand-settings")
        self.assertEqual(admin.post("/brand-settings", brand_name="Eta <b>Finance</b>", tagline="We lend", description="About Eta", primary_color="#aa0000", task_prefix="ETA")[0], 303)
        text = admin.get("/")[1]
        self.assertIn("Eta &lt;b&gt;Finance&lt;/b&gt;", text)
        self.assertIn("About Eta", text)
        self.assertNotIn("CreditMantra", text)
        self.assertIn("We lend", Client().get("/b/eta-co/login")[1])
        self.assertIn("--accent:#aa0000", Client().req("GET", "/b/eta-co/brand.css")[1])
        self.assertEqual(admin.post("/brand-settings", brand_name="X", primary_color="red;}body{display:none", task_prefix="ETA")[0], 400)
        self.assertEqual(admin.upload("/brand-settings/logo", "logo.svg", b"<svg onload=alert(1)>")[0], 400)
        self.assertEqual(admin.upload("/brand-settings/logo", "logo.png", b"\x89PNG\r\n")[0], 303)
        status, _, r = Client().req("GET", "/b/eta-co/logo")
        self.assertEqual((status, r.getheader("Content-Type")), (200, "image/png"))
        admin.post("/tasks/new", title="Prefixed", priority="Low", kind="domain", department_id=_first_dept("eta-co"))
        self.assertIn("ETA-001", admin.get("/tasks")[1])
        emp = self.as_("emp")
        emp.get("/my")
        self.assertEqual(emp.post("/brand-settings", brand_name="Hack", task_prefix="H")[0], 403)

    def test_reserved_and_duplicate_slugs(self):
        c = PlatformClient()
        c.login_owner()
        c.get("/platform/")
        for bad in ("platform", "../x", "A B", "ab"):
            self.assertEqual(c.post("/platform/brands/new", name="N", slug=bad, user_limit="0")[0], 400, bad)
        self.assertEqual(c.post("/platform/brands/new", name="N", slug="testbrand", user_limit="0")[0], 400)

    def test_legacy_single_database_migrates(self):
        root = tempfile.mkdtemp()
        script = (
            "import os,sqlite3,sys\nos.environ['TRACKER_DATA_DIR']=sys.argv[1]\nsys.path.insert(0,sys.argv[2])\n"
            "c=sqlite3.connect(os.path.join(sys.argv[1],'tracker.db'))\n"
            "c.executescript(\"CREATE TABLE vendors(id INTEGER PRIMARY KEY,name TEXT,service TEXT,payment_due TEXT,paid_by TEXT,draft INT DEFAULT 0,signed INT DEFAULT 0,countersigned INT DEFAULT 0,onboarded INT DEFAULT 0,remarks TEXT);"
            "CREATE TABLE vendor_contacts(id INTEGER PRIMARY KEY,vendor TEXT,name TEXT,designation TEXT,phone TEXT,email TEXT);"
            "INSERT INTO vendors(name,service,signed) VALUES('Smart Ping','SMS',1),('Smartping','Email',0);"
            "INSERT INTO vendor_contacts(vendor,name,phone) VALUES('Smartping','Satya','98');\")\nc.commit();c.close()\n"
            "from tracker import db\ndb.init_db();db.init_db();db.use_brand('creditmantra');c=db.connect()\n"
            "print(c.execute('select count(*) from vm_vendors').fetchone()[0],c.execute('select count(*) from vm_agreements').fetchone()[0],c.execute('select count(*) from vm_contacts').fetchone()[0],c.execute(\"select count(*) from sqlite_master where name='vendors'\").fetchone()[0],c.execute(\"select value from settings where key='brand_name'\").fetchone()[0])\n"
        )
        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "-c", script, root, project], capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "1 2 1 0 CreditMantra", r.stderr)
        shutil.rmtree(root)


class TaskFilters(Base):
    def test_owner_filter_includes_unassigned(self):
        self.task(owner=None, title="Nobody owns this")
        self.task(owner="emp", title="Emp owns this")
        pm = self.as_("pm")
        text = pm.get("/tasks")[1]
        self.assertIn('<option value="none">Unassigned</option>', text)
        text = pm.get("/tasks?owner=none")[1]
        self.assertIn("Nobody owns this", text)
        self.assertNotIn("Emp owns this", text)
        self.assertIn('<option value="none" selected>Unassigned</option>', text)
        text = pm.get("/tasks?owner={}".format(self.uid["emp"]))[1]
        self.assertIn("Emp owns this", text)
        self.assertNotIn("Nobody owns this", text)

    def test_owner_filter_lists_only_visible_people(self):
        self.task(owner="finemp", dept="Finance & Accounts")
        self.assertNotIn(">Finemp</option>", self.as_("emp").get("/tasks")[1])


class Hardening(Base):
    def from_ip(self, ip, username, password):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20, source_address=(ip, 0))
        c.request("POST", "/b/testbrand/login", urlencode(dict(username=username, password=password)), {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_stranger_cannot_lock_out_a_user(self):
        web.reset_login_guard()
        for _ in range(7):
            self.from_ip("127.0.0.2", "itlead", "wrong-password")
        self.assertEqual(self.from_ip("127.0.0.2", "itlead", PW), 401, "the guessing address stays blocked")
        self.assertEqual(self.from_ip("127.0.0.3", "itlead", PW), 303, "the real user elsewhere still signs in")
        web.reset_login_guard()

    def test_spraying_is_throttled_but_known_colleagues_get_in(self):
        web.reset_login_guard()
        self.assertEqual(self.from_ip("127.0.0.4", "pm", PW), 303)
        for i in range(web.IP_LIMIT):
            web.login_failed("testbrand", "127.0.0.4", "user{}".format(i))
        self.assertEqual(self.from_ip("127.0.0.4", "someone-new", "x"), 429)
        self.assertEqual(self.from_ip("127.0.0.4", "pm", PW), 303)
        web.reset_login_guard()

    def test_many_guesses_across_addresses_lock_the_username(self):
        web.reset_login_guard()
        for i in range(web.USER_LIMIT):
            web.login_failed("testbrand", "10.0.0.{}".format(i), "itlead")
        self.assertEqual(self.from_ip("127.0.0.5", "itlead", PW), 401)
        web.reset_login_guard()

    def test_password_checks_are_bounded(self):
        real = security._SLOTS
        security._SLOTS = threading.BoundedSemaphore(1)
        security._SLOT_WAIT_SECONDS, wait = 0.01, security._SLOT_WAIT_SECONDS
        security._SLOTS.acquire()
        try:
            web.reset_login_guard()
            self.assertEqual(self.from_ip("127.0.0.6", "itlead", PW), 429)
        finally:
            security._SLOTS, security._SLOT_WAIT_SECONDS = real, wait

    def test_anonymous_large_body_refused_before_reading(self):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
        c.putrequest("POST", "/b/testbrand/login")
        c.putheader("Content-Length", str(web.MAX_ANONYMOUS_BODY + 1))
        c.putheader("Content-Type", "application/x-www-form-urlencoded")
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)
        c.close()

    def test_connection_limit_per_address(self):
        limit, web.MAX_CONNECTIONS_PER_IP = web.MAX_CONNECTIONS_PER_IP, 3
        socks = []
        try:
            for _ in range(3):
                s = socket.socket()
                s.bind(("127.0.0.7", 0))
                s.connect(("127.0.0.1", PORT))
                socks.append(s)
            time.sleep(0.2)
            extra = socket.socket()
            extra.bind(("127.0.0.7", 0))
            extra.connect(("127.0.0.1", PORT))
            extra.settimeout(2)
            extra.sendall(b"GET /login HTTP/1.0\r\n\r\n")
            self.assertEqual(extra.recv(10), b"", "refused")
            extra.close()
            self.assertEqual(Client().req("GET", "/login")[0], 200, "others are unaffected")
        finally:
            web.MAX_CONNECTIONS_PER_IP = limit
            for s in socks:
                s.close()

    def test_bad_ids_are_not_found_not_errors(self):
        a = self.as_("admin")
        for path in ("/tasks/" + "9" * 30, "/vendors/" + "9" * 30, "/admin/users/" + "9" * 30, "/departments/" + "9" * 30):
            self.assertEqual(a.get(path)[0], 404, path)
        for path in ("/tasks?dept=%C2%B2", "/tasks?owner=%C2%B2", "/tasks?dept=" + "9" * 30, "/tasks?owner=" + "9" * 30, "/pendency?dept=%C2%B2", "/tasks?page=" + "9" * 30, "/tasks?page=-1"):
            self.assertEqual(a.get(path)[0], 200, path)

    def test_task_list_pages(self):
        for _ in range(3):
            self.task(owner="emp", title="Paged task")
        views.TASK_PAGE_SIZE = 2
        try:
            a = self.as_("emp")
            one = a.get("/tasks")[1]
            self.assertIn("Next", one)
            self.assertIn("Page 1 of", one)
            self.assertEqual(len(re.findall(r'<td class="nowrap"><a href="/tasks/', one)), 2)
            self.assertIn("Page 2 of", a.get("/tasks?page=2")[1])
            self.assertIn("Previous", a.get("/tasks?page=2")[1])
            self.assertIn("Page ", a.get("/tasks?page=999")[1])
        finally:
            views.TASK_PAGE_SIZE = 100000


class QuickAssign(Base):
    def test_assign_from_list_to_department_person(self):
        tid = self.task(owner=None, title="Needs an owner")
        self.conn.execute("UPDATE steps SET assignee_id=NULL WHERE task_id=?", (tid,))
        self.conn.commit()
        head = self.as_("ithead")
        text = head.get("/tasks?owner=none")[1]
        self.assertIn("/tasks/{}/assign".format(tid), text)
        self.assertIn(">Emp</option>", text)
        self.assertNotIn(">Finemp</option>", text)
        status, _, r = head.req("POST", "/tasks/{}/assign".format(tid), urlencode(dict(csrf=head.csrf, assignee_id=self.uid["emp"], next="/tasks?owner=none")), {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual((status, r.getheader("Location")), (303, "/tasks?owner=none"))
        self.conn.commit()
        self.assertEqual(self.conn.execute("SELECT assignee_id a FROM tasks WHERE id=?", (tid,)).fetchone()["a"], self.uid["emp"])
        self.assertEqual({s["assignee_id"] for s in self.conn.execute("SELECT assignee_id FROM steps WHERE task_id=?", (tid,))}, {self.uid["emp"]})
        self.assertTrue(self.conn.execute("SELECT 1 FROM audit_log WHERE action='task.assigned' AND entity_id=?", (tid,)).fetchone())
        self.conn.commit()

    def test_assign_rules(self):
        tid = self.task(owner=None)
        pm = self.as_("pm")
        pm.get("/tasks")
        self.assertEqual(pm.post("/tasks/{}/assign".format(tid), assignee_id=self.uid["finemp"])[0], 400, "other department")
        self.assertEqual(pm.post("/tasks/{}/assign".format(tid), assignee_id="99999")[0], 400)
        for name, expected in (("emp", 404), ("finhead", 404)):
            c = self.as_(name)
            c.get("/my")
            self.assertEqual(c.post("/tasks/{}/assign".format(tid), assignee_id=self.uid["emp"])[0], expected, name)
        self.assertEqual(self.as_("itlead").post("/tasks/{}/assign".format(tid), assignee_id=self.uid["emp"])[0], 303)

    def test_employee_sees_no_assign_control_and_bad_next_is_ignored(self):
        tid = self.task(owner="emp")
        emp = self.as_("emp")
        self.assertNotIn("/assign", emp.get("/tasks")[1])
        pm = self.as_("pm")
        pm.get("/tasks")
        for evil in ("https://evil.example", "//evil.example", "/\\evil.example"):
            status, _, r = pm.req("POST", "/tasks/{}/assign".format(tid), urlencode(dict(csrf=pm.csrf, assignee_id=self.uid["emp"], next=evil)), {"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(r.getheader("Location"), "/tasks", evil)


class Projects(Base):
    def test_projects_scope_pages_and_stay_inside_organisation(self):
        pm = self.as_("pm")
        pm.get("/projects")
        self.assertEqual(pm.post("/projects/new", name="Second project", status="Active")[0], 303)
        self.conn.commit()
        second = self.conn.execute("SELECT id FROM projects WHERE name='Second project'").fetchone()["id"]
        self.conn.commit()
        self.assertEqual(pm.post("/tasks/new", title="In second", priority="Low", kind="domain", department_id=self.dept["IT Development"], project_id=second)[0], 303)
        self.assertIn("In second", pm.get("/tasks")[1])
        first = self.conn.execute("SELECT MIN(id) m FROM projects").fetchone()["m"]
        self.conn.commit()
        self.assertEqual(pm.post("/project/select", project_id=first)[0], 303)
        self.assertNotIn("In second", pm.get("/tasks")[1])
        self.assertEqual(pm.post("/project/select", project_id="")[0], 303)
        self.assertIn("In second", pm.get("/tasks")[1])
        self.assertEqual(pm.post("/project/select", project_id="99999")[0], 404)
        self.assertEqual(pm.post("/tasks/new", title="X", priority="Low", kind="domain", department_id=self.dept["IT Development"], project_id="99999")[0], 400)

    def test_only_managers_create_projects_and_employee_sees_own(self):
        emp = self.as_("emp")
        emp.get("/projects")
        self.assertEqual(emp.post("/projects/new", name="Nope")[0], 403)
        self.assertEqual(self.as_("ithead").post("/projects/new", name="Nope")[0], 403)
        self.assertEqual(emp.get("/projects")[0], 200)

    def test_team_scope(self):
        emp_page = self.as_("emp").get("/team")[1]
        self.assertIn("Emp2", emp_page)
        self.assertNotIn("Finemp", emp_page)
        self.assertNotIn("Open tasks", emp_page)
        self.assertIn("Finemp", self.as_("pm").get("/team")[1])


class Surfaces(Base):
    """The console and organisations listen on separate ports, and organisations live on subdomains."""
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.brand_srv = web.Server(("127.0.0.1", PORT + 1), type("B", (web.Handler,), {"surface": "brand"}))
        cls.console_srv = web.Server(("127.0.0.1", PORT + 2), type("P", (web.Handler,), {"surface": "platform"}))
        for srv in (cls.brand_srv, cls.console_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        web.BASE_DOMAIN, web.BRAND_PORT = "tracker.test", PORT + 1

    @classmethod
    def tearDownClass(cls):
        web.BASE_DOMAIN, web.BRAND_PORT = None, None
        cls.brand_srv.shutdown()
        cls.console_srv.shutdown()
        super().tearDownClass()

    def http(self, port, path, host, method="GET", body=None, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        h = {"Host": host}
        if body:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            h["Cookie"] = cookie
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, data, r

    def test_console_port_serves_only_console(self):
        self.assertEqual(self.http(PORT + 2, "/", "localhost")[2].getheader("Location"), "/platform/")
        self.assertEqual(self.http(PORT + 2, "/platform/login", "localhost")[0], 200)
        for path in ("/login", "/tasks", "/b/testbrand/login", "/vendors"):
            self.assertEqual(self.http(PORT + 2, path, "testbrand.tracker.test")[0], 404, path)

    def test_organisation_port_never_serves_console(self):
        for host in ("localhost", "testbrand.tracker.test"):
            self.assertEqual(self.http(PORT + 1, "/platform/login", host)[0], 404)
            self.assertEqual(self.http(PORT + 1, "/platform/", host)[0], 404)

    def test_subdomain_login_and_isolation(self):
        host = "testbrand.tracker.test"
        status, text, _ = self.http(PORT + 1, "/login", host)
        self.assertEqual(status, 200)
        self.assertIn('action="/login"', text)
        status, _, r = self.http(PORT + 1, "/login", host, "POST", urlencode(dict(username="pm", password=PW)))
        self.assertEqual(status, 303)
        cookie = re.search(r"cm_session=[^;]+", r.getheader("Set-Cookie")).group(0)
        self.assertEqual(self.http(PORT + 1, "/tasks", host, cookie=cookie)[0], 200)
        self.assertEqual(self.http(PORT + 1, "/tasks", "no-such-org.tracker.test")[0], 404)
        self.assertEqual(self.http(PORT + 1, "/b/other/login", host)[0], 404)
        # The bare address does not pick an organisation from a cookie.
        self.assertEqual(self.http(PORT + 1, "/tasks", "tracker.test", cookie=cookie)[2].getheader("Location"), "/login")
        self.assertNotIn('name="password"', self.http(PORT + 1, "/login", "tracker.test", cookie=cookie)[1])
        for evil in ("evil.com", "testbrand.tracker.test.evil.com", "a.b.tracker.test"):
            self.assertIn(self.http(PORT + 1, "/tasks", evil, cookie=cookie)[0], (303, 404), evil)
            self.assertNotEqual(self.http(PORT + 1, "/tasks", evil, cookie=cookie)[0], 200, evil)

    def test_old_address_moves_to_subdomain(self):
        r = self.http(PORT + 1, "/b/testbrand/login", "tracker.test")[2]
        self.assertEqual(r.getheader("Location"), "http://testbrand.tracker.test:{}/login".format(PORT + 1))


def tearDownModule():
    Base.server.shutdown()
    shutil.rmtree(TMP, ignore_errors=True)
    shutil.rmtree(TMP + "-key", ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
