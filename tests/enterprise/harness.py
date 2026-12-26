"""Starts a throwaway tracker on its own data folder and vault key. Never touches real data."""
import atexit
import http.client
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PW = "Str0ng-Enterprise-Test1"
BRAND_PORT, CONSOLE_PORT = 18080, 19000
BRANDS = ("alpha", "bravo")
ROLES = [("admin", "super_admin", None), ("pm", "pm", None), ("head", "dept_head", "IT"), ("lead", "team_lead", "IT"), ("emp", "employee", "IT"),
         ("emp2", "employee", "IT"), ("finhead", "dept_head", "Finance"), ("finemp", "employee", "Finance")]

SEED = r'''
import os, sys
sys.path.insert(0, sys.argv[1])
from tracker import db, security, vault
tasks, sessions = int(sys.argv[3]), int(sys.argv[4])
h = security.hash_password(sys.argv[2])
db.init_db()
db.use_platform(); c = db.connect()
c.execute("INSERT INTO users(username,full_name,role,pw_hash,must_change_password,created_at) VALUES('owner','Owner','super_admin',?,0,?)", (h, db.now())); c.commit(); c.close()
vault.write_new_key(vault.key_path())
ROLES = %r
out = {}
for slug in %r:
    db.create_brand_storage(slug, slug.title(), slug[:2].upper())
    db.use_brand(slug); c = db.connect()
    c.execute("DELETE FROM departments")
    d = {n: c.execute("INSERT INTO departments(name) VALUES(?)", (n,)).lastrowid for n in ("IT", "Finance")}
    uid = {}
    for u, r, dep in ROLES:
        uid[u] = c.execute("INSERT INTO users(username,full_name,role,department_id,pw_hash,must_change_password,perm_vendors,perm_contacts,perm_audit,perm_vault,created_at) VALUES(?,?,?,?,?,0,?,?,?,?,?)",
                           (u, slug + " " + u, r, d.get(dep), h, int(u == "admin"), int(u == "admin"), int(u == "admin"), int(u == "admin"), db.now())).lastrowid
    pid = c.execute("SELECT MIN(id) FROM projects").fetchone()[0]
    ts = db.now()
    for i in range(1, tasks + 1):
        owner = uid["emp"] if i %% 3 == 0 else uid["emp2"] if i %% 3 == 1 else uid["finemp"]
        dept = d["Finance"] if i %% 3 == 2 else d["IT"]
        t = c.execute("INSERT INTO tasks(code,title,project_id,kind,department_id,assignee_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                      ("%%s-%%05d" %% (slug[:2].upper(), i), "%%s-private-task-%%d" %% (slug, i), pid, "general", dept, owner, ts, ts)).lastrowid
        for s in range(4):
            c.execute("INSERT INTO steps(task_id,seq,title,assignee_id) VALUES(?,?,?,?)", (t, s, "Step %%d" %% s, owner))
    v = db.vendor_id_for(c, slug + " vendor")
    c.execute("INSERT INTO vm_agreements(vendor_id,title,created_at,updated_at) VALUES(?,'MSA',?,?)", (v, ts, ts))
    c.execute("INSERT INTO vm_contacts(vendor_id,name,phone,email,created_at) VALUES(?,?,'9000000001','contact@example.test',?)", (v, slug + " contact", ts))
    c.execute("INSERT INTO apis(module,vendor,vendor_id) VALUES('KYC',?,?)", (slug + " vendor", v))
    n, cipher = vault.encrypt("api", 1, "UAT", "API key", slug + "-SECRET-VALUE-123")
    c.execute("INSERT INTO secrets(entity,entity_id,env,name,nonce,ciphertext,updated_by,updated_at) VALUES('api',1,'UAT','API key',?,?,?,?)", (n, cipher, uid["admin"], ts))
    tok = {u: security.create_session(c, uid[u]) for u in uid}
    extra = [security.create_session(c, uid["emp" if i %% 2 else "emp2"]) for i in range(sessions)]
    csrf = {r["user_id"]: r["csrf"] for r in c.execute("SELECT user_id,csrf FROM sessions")}
    c.commit(); c.close()
    out[slug] = dict(tokens=tok, extra=extra, uid=uid, depts=d)
import json
print("SEEDJSON" + json.dumps(out))
''' % (ROLES, BRANDS)


class Instance:
    def __init__(self, tasks=100, sessions=0):
        for port in (BRAND_PORT, CONSOLE_PORT):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    raise SystemExit("Port {} is in use by a previous test run.".format(port))
        atexit.register(self.stop)
        self.dir = tempfile.mkdtemp(prefix="tracker-enterprise-")
        self.env = dict(os.environ, TRACKER_DATA_DIR=os.path.join(self.dir, "data"), TRACKER_VAULT_KEY=os.path.join(self.dir, "key", "vault.key"))
        import json
        r = subprocess.run([sys.executable, "-c", SEED, ROOT, PW, str(tasks), str(sessions)], env=self.env, capture_output=True, text=True, check=True)
        self.seed = json.loads(r.stdout.split("SEEDJSON")[1])
        self.log = os.path.join(self.dir, "server.log")
        self.proc = subprocess.Popen([sys.executable, "manage.py", "serve", "--port", str(BRAND_PORT), "--platform-port", str(CONSOLE_PORT)], cwd=ROOT, env=self.env,
                                     stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", BRAND_PORT), 1).close()
                socket.create_connection(("127.0.0.1", CONSOLE_PORT), 1).close()
                break
            except OSError:
                time.sleep(0.1)

    def cookie(self, brand, user="admin"):
        return "cm_session={}.{}".format(brand, self.seed[brand]["tokens"][user])

    def rss_mb(self):
        with open("/proc/{}/status".format(self.proc.pid)) as f:
            return int(re.search(r"VmRSS:\s+(\d+)", f.read()).group(1)) // 1024

    def threads(self):
        with open("/proc/{}/status".format(self.proc.pid)) as f:
            return int(re.search(r"Threads:\s+(\d+)", f.read()).group(1))

    def fds(self):
        return len(os.listdir("/proc/{}/fd".format(self.proc.pid)))

    def alive(self):
        return self.proc.poll() is None

    def server_log(self):
        with open(self.log, errors="replace") as f:
            return f.read()

    def stop(self):
        atexit.unregister(self.stop)
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


def call(path, brand=None, cookie=None, method="GET", form=None, port=BRAND_PORT, host=None, headers=None, body=None, timeout=30, source=None):
    """Returns (status, text, response). The Host header selects the organisation, as a browser would.
    source is a loopback address such as 127.0.0.2, used to act as a different computer."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout, source_address=(source, 0) if source else None)
    h = {"Host": host or ("{}.localhost:{}".format(brand, port) if brand else "localhost:{}".format(port))}
    if cookie:
        h["Cookie"] = cookie
    if form is not None:
        body = urlencode(form)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    h.update(headers or {})
    c.request(method, path, body, h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data.decode("utf-8", "replace"), r


def csrf_of(brand, cookie, path="/my"):
    m = re.search(r'name="csrf" value="([^"]+)"', call(path, brand, cookie)[1])
    return m.group(1) if m else ""
