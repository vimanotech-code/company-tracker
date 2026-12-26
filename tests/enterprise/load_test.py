"""Load, spike, soak, data-volume and hostile-traffic tests against a throwaway instance.
Run: python3 tests/enterprise/load_test.py [load|volume|logins|hostile|soak|all]
Clients run in separate processes so the test tool is not the bottleneck."""
import hashlib
import json
import multiprocessing as mp
import os
import random
import re
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import BRAND_PORT, PW, Instance, call, csrf_of  # noqa: E402

READS = ["/", "/tasks", "/my", "/departments", "/pendency", "/timeline", "/resources", "/projects", "/team"]


def pct(values, p):
    if not values:
        return 0
    v = sorted(values)
    return v[min(len(v) - 1, int(len(v) * p / 100))]


def worker(brand, cookie, duration, think, write_ratio, out, seed):
    """One simulated user: mostly reads, some writes, the mix of a working day."""
    rnd = random.Random(seed)
    results, leaks = [], 0
    other = "bravo" if brand == "alpha" else "alpha"
    end = time.time() + duration
    token, tasks = "", []
    try:
        token = csrf_of(brand, cookie)
        tasks = re.findall(r'href="/tasks/(\d+)"', call("/tasks", brand, cookie, timeout=60)[1])[:50]
    except Exception:
        pass
    while time.time() < end:
        started = time.time()
        kind = "read"
        try:
            if tasks and token and rnd.random() < write_ratio:
                kind = "write"
                s, text, _ = call("/tasks/{}/comment".format(rnd.choice(tasks)), brand, cookie, "POST", form={"csrf": token, "body": "load test"}, timeout=60)
            else:
                s, text, _ = call(rnd.choice(READS), brand, cookie, timeout=60)
                if other + "-private" in text:
                    leaks += 1
        except Exception as e:
            s, text = "conn:" + type(e).__name__, ""
        results.append((kind, s, time.time() - started))
        if think:
            time.sleep(rnd.uniform(think * 0.5, think * 1.5))
    out.put((results, leaks))


def run_stage(inst, users, duration, think=0, write_ratio=0.1, label=""):
    out = mp.Queue()
    procs = []
    cookies = {b: [inst.cookie(b, "admin"), inst.cookie(b, "pm")] + ["cm_session={}.{}".format(b, t) for t in inst.seed[b]["extra"]] for b in ("alpha", "bravo")}
    for i in range(users):
        brand = "alpha" if i % 2 else "bravo"
        pool = cookies[brand]
        p = mp.Process(target=worker, args=(brand, pool[i % len(pool)], duration, think, write_ratio, out, i))
        p.start()
        procs.append(p)
    peak = [0, 0]
    stop = threading.Event()

    def watch():
        while not stop.is_set():
            try:
                peak[0], peak[1] = max(peak[0], inst.rss_mb()), max(peak[1], inst.threads())
            except OSError:
                pass
            time.sleep(0.5)
    threading.Thread(target=watch, daemon=True).start()
    started = time.time()
    rows, leaks = [], 0
    for _ in procs:
        r, l = out.get(timeout=duration + 240)
        rows += r
        leaks += l
    for p in procs:
        p.join()
    took = time.time() - started
    stop.set()
    # A read answered with a redirect means the session was lost, so only writes may count 303 as success.
    good = lambda r: r[1] == 200 or (r[0] == "write" and r[1] == 303)
    ok = [r for r in rows if good(r)]
    bad = {}
    for r in rows:
        if not good(r):
            bad[str(r[1])] = bad.get(str(r[1]), 0) + 1
    reads = [r[2] for r in ok if r[0] == "read"]
    writes = [r[2] for r in ok if r[0] == "write"]
    line = dict(stage=label or "{} users".format(users), users=users, requests=len(rows), rps=round(len(rows) / took, 1), err_pct=round(100 * (len(rows) - len(ok)) / max(1, len(rows)), 2),
                read_p50=round(pct(reads, 50), 3), read_p95=round(pct(reads, 95), 3), read_p99=round(pct(reads, 99), 3), write_p95=round(pct(writes, 95), 3), rss_mb=peak[0], threads=peak[1], tenant_leaks=leaks, errors=bad)
    print(json.dumps(line), flush=True)
    return line


def load():
    inst = Instance(tasks=108, sessions=60)
    print("== capacity: no think time, 10% writes")
    for users in (1, 10, 25, 50, 100, 200):
        run_stage(inst, users, 25)
    print("== realistic: people pausing 5 seconds between clicks")
    for users in (50, 200, 500):
        run_stage(inst, users, 40, think=5, label="{} real users".format(users))
    print("== spike: from idle to 300 users at once")
    run_stage(inst, 300, 25, label="spike 300")
    print("recovery after spike:", [round(_timed(inst), 3) for _ in range(5)])
    print("log tracebacks:", inst.server_log().count("Traceback"), sorted(set(re.findall(r"^(\w+Error[^\n]{0,80})", inst.server_log(), re.M)))[:6])
    inst.stop()


def _timed(inst):
    t = time.time()
    call("/tasks", "alpha", inst.cookie("alpha"), timeout=60)
    return time.time() - t


def volume():
    print("== data volume: page time as tasks grow (single user, admin)")
    for size in (108, 1000, 5000, 20000):
        inst = Instance(tasks=size)
        cookie = inst.cookie("alpha")
        out = {}
        for path in ("/", "/tasks", "/my", "/timeline", "/departments", "/resources", "/projects", "/export/tasks.csv"):
            times = []
            for _ in range(3):
                t = time.time()
                s, text, _ = call(path, "alpha", cookie, timeout=120)
                times.append(time.time() - t)
            out[path] = (round(min(times), 3), s, len(text) // 1024)
        print(json.dumps(dict(tasks=size, rss_mb=inst.rss_mb(), pages=out)), flush=True)
        inst.stop()


def _login(user, out, source):
    t = time.time()
    try:
        s = call("/login", "alpha", None, "POST", form={"username": user, "password": "wrong-password-x"}, timeout=120, source=source)[0]
    except Exception as e:
        s = type(e).__name__
    out.put((s, time.time() - t))


def logins():
    print("== unauthenticated login storm: each attempt runs the deliberately slow password check")
    for n in (10, 50, 200, 500):
        inst = Instance(tasks=10)
        out = mp.Queue()
        # Every attempt from its own address and for its own username, the hardest case for per-address limits.
        ps = [mp.Process(target=_login, args=("user{}".format(i), out, "127.1.{}.{}".format(i // 250, i % 250 + 1))) for i in range(n)]
        peak = 0
        t0 = time.time()
        for p in ps:
            p.start()
        done = []
        while len(done) < n:
            try:
                peak = max(peak, inst.rss_mb())
            except OSError:
                break
            try:
                done.append(out.get(timeout=0.2))
            except Exception:
                if time.time() - t0 > 200 or not inst.alive():
                    break
        for p in ps:
            p.join(5)
            if p.is_alive():
                p.terminate()
        probe = time.time()
        try:
            call("/tasks", "alpha", inst.cookie("alpha"), timeout=60)
            probe = round(time.time() - probe, 3)
        except Exception as e:
            probe = type(e).__name__
        codes = {}
        for s, _ in done:
            codes[str(s)] = codes.get(str(s), 0) + 1
        print(json.dumps(dict(attempts=n, seconds=round(time.time() - t0, 1), peak_rss_mb=peak, alive=inst.alive(), codes=codes, max_wait=round(max([d[1] for d in done] or [0]), 2), other_user_page_after=probe)), flush=True)
        inst.stop()


def hostile():
    print("== hostile traffic")
    inst = Instance(tasks=50)
    cookie = inst.cookie("alpha")

    def health():
        t = time.time()
        try:
            s = call("/tasks", "alpha", cookie, timeout=25, source="127.0.0.9")[0]
            return s, round(time.time() - t, 3)
        except Exception as e:
            return type(e).__name__, round(time.time() - t, 3)

    print("baseline", health(), "threads", inst.threads(), "fds", inst.fds())
    # Slowloris: open many connections that never finish their headers.
    socks = []
    for i in range(3000):
        try:
            s = socket.create_connection(("127.0.0.1", BRAND_PORT), 2)
            s.send(b"GET /login HTTP/1.1\r\nHost: alpha.localhost\r\n")
            socks.append(s)
        except OSError:
            break
    time.sleep(2)
    print(json.dumps(dict(test="slowloris", opened=len(socks), threads=inst.threads(), fds=inst.fds(), rss_mb=inst.rss_mb(), legit_during=health())), flush=True)
    time.sleep(32)
    print(json.dumps(dict(test="slowloris after 30s timeout", threads=inst.threads(), legit=health())), flush=True)
    for s in socks:
        s.close()
    time.sleep(2)
    print(json.dumps(dict(test="slowloris closed", threads=inst.threads(), fds=inst.fds(), legit=health())), flush=True)

    # Connection flood past the file limit.
    socks = []
    err = None
    try:
        for i in range(8000):
            s = socket.socket()
            s.settimeout(2)
            s.connect(("127.0.0.1", BRAND_PORT))
            socks.append(s)
    except OSError as e:
        err = str(e)[:60]
    time.sleep(1)
    print(json.dumps(dict(test="connection flood", opened=len(socks), stopped_by=err, threads=inst.threads(), fds=inst.fds(), rss_mb=inst.rss_mb(), alive=inst.alive(), legit_during=health())), flush=True)
    for s in socks:
        s.close()
    time.sleep(3)
    print(json.dumps(dict(test="flood closed", alive=inst.alive(), threads=inst.threads(), legit=health())), flush=True)

    # Large anonymous bodies: the server reads them before checking who is asking.
    def big(n, out):
        s = socket.create_connection(("127.0.0.1", BRAND_PORT), 30)
        head = "POST /login HTTP/1.1\r\nHost: alpha.localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n".format(19 * 1024 * 1024)
        s.send(head.encode())
        chunk = b"a" * (1024 * 1024)
        try:
            for _ in range(19):
                s.sendall(chunk)
            s.settimeout(30)
            out.append(s.recv(64)[:15])
        except OSError as e:
            out.append(type(e).__name__)
        s.close()
    for n in (20, 100):
        before = inst.rss_mb()
        out = []
        ts = [threading.Thread(target=big, args=(i, out)) for i in range(n)]
        peak = 0
        for t in ts:
            t.start()
        while any(t.is_alive() for t in ts):
            peak = max(peak, inst.rss_mb())
            time.sleep(0.1)
        print(json.dumps(dict(test="anonymous 19 MB bodies", parallel=n, rss_before=before, rss_peak=peak, rss_after=inst.rss_mb(), alive=inst.alive(), legit=health(), sample=str(out[:2]))), flush=True)

    # Malformed protocol traffic.
    junk = [b"\x00\xff\xfe" * 500, b"GET / HTTP/9.9\r\n\r\n", b"GET " + b"/a" * 40000 + b" HTTP/1.1\r\n\r\n", b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n",
            b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n", b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 500\r\n\r\nhello",
            b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /admin/users HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET /login HTTP/1.1\r\n" + b"".join(b"X-%d: y\r\n" % i for i in range(5000)) + b"\r\n"]
    answers = []
    for j in junk:
        try:
            s = socket.create_connection(("127.0.0.1", BRAND_PORT), 5)
            s.sendall(j)
            s.settimeout(3)
            answers.append(s.recv(30).split(b"\r\n")[0].decode("latin-1"))
            s.close()
        except OSError as e:
            answers.append(type(e).__name__)
    print(json.dumps(dict(test="malformed protocol", answers=answers, alive=inst.alive(), legit=health())), flush=True)
    log = inst.server_log()
    print("tracebacks:", log.count("Traceback"), sorted(set(re.findall(r"^(\w+Error[^\n]{0,70})", log, re.M)))[:8])
    inst.stop()


def soak(minutes=4):
    print("== soak: {} minutes at a steady moderate load".format(minutes))
    inst = Instance(tasks=108, sessions=60)
    samples = []
    for i in range(minutes):
        line = run_stage(inst, 25, 60, think=0.2, label="minute {}".format(i + 1))
        samples.append((line["rss_mb"], line["threads"], inst.fds()))
    print("rss,threads,fds per minute:", samples)
    print("tracebacks:", inst.server_log().count("Traceback"))
    inst.stop()


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    print("machine: {} cores".format(os.cpu_count()))
    # Laptops throttle, so results are only comparable between runs with a similar reference time.
    started = time.perf_counter()
    hashlib.scrypt(b"x", salt=b"y" * 16, n=2 ** 16, r=8, p=2, maxmem=2 ** 28, dklen=32)
    print("machine speed reference: {:.2f} s per password check".format(time.perf_counter() - started))
    for name, fn in (("load", load), ("volume", volume), ("logins", logins), ("hostile", hostile), ("soak", soak)):
        if what in (name, "all"):
            fn()
