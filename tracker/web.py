"""Small HTTP layer over the standard library: routing, auto-escaping HTML, CSRF, security headers."""
import email.parser
import email.policy
import hmac
import html
import mimetypes
import os
import re
import socket
import ssl
import sys
import threading
import time
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from . import db, security

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")
MAX_BODY = 20 * 1024 * 1024
MAX_FORM_BODY = 1024 * 1024
MAX_ANONYMOUS_BODY = 16 * 1024
MAX_CONNECTIONS = 5000
# An office behind one address opens several connections per browser, so this must comfortably exceed a whole office.
MAX_CONNECTIONS_PER_IP = 1500
COOKIE = "cm_session"
PLATFORM_COOKIE = "cm_platform"
PASSWORD_FIELDS = {"password", "current_password", "new_password", "confirm_password", "secret_value"}
TLS_ENABLED = False
BASE_DOMAIN = None
BRAND_PORT = None

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


class Safe(str):
    """Text already escaped; everything else is escaped when interpolated."""


def esc(v):
    if isinstance(v, Safe):
        return v
    return Safe(html.escape("" if v is None else str(v), quote=True))


def H(template, *args, **kwargs):
    return Safe(template.format(*[esc(a) for a in args], **{k: esc(v) for k, v in kwargs.items()}))


def J(parts):
    return Safe("".join(esc(p) for p in parts))


class Response:
    def __init__(self, body=b"", status=200, ctype="text/html; charset=utf-8", headers=None):
        self.body = body.encode() if isinstance(body, str) else body
        self.status = status
        self.ctype = ctype
        self.headers = headers or []


def origin_for(req, slug):
    """The full address of an organisation: its subdomain, or /b/<name> when no domain is configured."""
    scheme = "https" if TLS_ENABLED else "http"
    if BASE_DOMAIN:
        return "{}://{}.{}:{}".format(scheme, slug, BASE_DOMAIN, BRAND_PORT)
    if BRAND_PORT:
        return "{}://{}:{}/b/{}".format(scheme, req.host, BRAND_PORT, slug)
    return "/b/{}".format(slug)


def redirect(location):
    return Response(b"", 303, headers=[("Location", location)])


class HttpError(Exception):
    def __init__(self, status, message=""):
        self.status = status
        self.message = message


class Req:
    def __init__(self):
        self.method = "GET"
        self.path = "/"
        self.query = {}
        self.form = {}
        self.files = {}
        self.user = None
        self.session = None
        self.token = None
        self.ip = ""
        self.conn = None
        self.new_cookie = None
        self.brand_cookie = None
        self.brand = None
        self.host = "localhost"
        self.host_brand = False
        self.redirect_to = None
        self.platform = False
        self.params = ()

    def flash(self, message, kind="ok"):
        if self.session:
            self.conn.execute("UPDATE sessions SET flash=? WHERE token_hash=?",
                              (kind + "|" + message, self.session["token_hash"]))

    def audit(self, action, entity=None, entity_id=None, detail=None):
        db.audit(self.conn, self.user, self.ip, action, entity, entity_id, detail)


ROUTES = []


def route(method, pattern, public=False):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), fn, public))
        return fn
    return deco


def _parse_multipart(ctype, body):
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
    form, files = {}, {}
    if not msg.is_multipart():
        return form, files
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename is not None:
            files[name] = (filename, payload)
        else:
            form[name] = payload.decode("utf-8", "replace")
    return form, files


WINDOW = 900
PAIR_LIMIT = 5
USER_LIMIT = 50
IP_LIMIT = 100
IP_LOGINS_AT_ONCE = 8
_guard_lock = threading.Lock()
_ip_failures = {}
_pair_failures = {}
_user_failures = {}
_known_good = {}
_ip_active = {}


def reset_login_guard():
    with _guard_lock:
        for table in (_ip_failures, _pair_failures, _user_failures, _known_good, _ip_active):
            table.clear()


def _recent(table, key, add=False):
    cutoff = time.time() - WINDOW
    hits = [t for t in table.get(key, []) if t > cutoff]
    if add:
        hits.append(time.time())
    if hits:
        table[key] = hits
    else:
        table.pop(key, None)
    return len(hits)


def _prune():
    # Random usernames must not grow these tables without limit.
    cutoff = time.time() - WINDOW
    for table in (_ip_failures, _pair_failures, _user_failures):
        if len(table) > 50000:
            for key in [k for k, v in table.items() if not v or v[-1] < cutoff]:
                del table[key]
    if len(_known_good) > 200000:
        _known_good.clear()


def login_block(scope, ip, username):
    """Returns (message, status) if this attempt must not proceed.

    Limits follow the address and username together, so a stranger elsewhere cannot lock anyone out, and an office
    sharing one address keeps working for people who have signed in from it before."""
    name = username.lower()
    with _guard_lock:
        if _recent(_pair_failures, (scope, ip, name)) >= PAIR_LIMIT or _recent(_user_failures, (scope, name)) >= USER_LIMIT:
            return "This account is temporarily locked after repeated failed attempts. Try again later.", 401
        if _recent(_ip_failures, ip) >= IP_LIMIT and (scope, ip, name) not in _known_good:
            return "Too many failed sign-in attempts from this network. Try again later.", 429
    return None


def login_failed(scope, ip, username):
    name = username.lower()
    with _guard_lock:
        _recent(_pair_failures, (scope, ip, name), add=True)
        _recent(_user_failures, (scope, name), add=True)
        _recent(_ip_failures, ip, add=True)
        _prune()


def login_succeeded(scope, ip, username):
    name = username.lower()
    with _guard_lock:
        _pair_failures.pop((scope, ip, name), None)
        _known_good[(scope, ip, name)] = True


class LoginSlot:
    """Stops one address holding every password check at once. Raises security.Busy when it already has its share."""
    def __init__(self, ip):
        self.ip = ip

    def __enter__(self):
        with _guard_lock:
            if _ip_active.get(self.ip, 0) >= IP_LOGINS_AT_ONCE:
                raise security.Busy()
            _ip_active[self.ip] = _ip_active.get(self.ip, 0) + 1

    def __exit__(self, *exc):
        with _guard_lock:
            _ip_active[self.ip] -= 1
            if not _ip_active[self.ip]:
                del _ip_active[self.ip]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Tracker"
    sys_version = ""
    timeout = 30
    surface = None

    def setup(self):
        super().setup()
        if isinstance(self.connection, ssl.SSLSocket):
            self.connection.do_handshake()

    def handle(self):
        try:
            super().handle()
        except (ssl.SSLError, socket.timeout, ConnectionError):
            self.close_connection = True

    def log_message(self, fmt, *args):
        # The query string can carry search terms, so only the path is logged.
        line = fmt % args
        sys.stderr.write("{} {} {}\n".format(self.address_string(), self.log_date_time_string(),
                                             re.sub(r"\?\S*", "", line)))

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _send(self, resp, req=None):
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.ctype)
        self.send_header("Content-Length", str(len(resp.body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        if TLS_ENABLED:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if not resp.ctype.startswith(("text/css", "text/javascript")):
            self.send_header("Cache-Control", "no-store")
        secure = "; Secure" if TLS_ENABLED else ""
        if req is not None and req.new_cookie is not None:
            name, path = (PLATFORM_COOKIE, "/platform") if req.platform else (COOKIE, "/")
            attrs = "HttpOnly; SameSite=Lax; Path={}{}".format(path, secure)
            if req.new_cookie == "":
                self.send_header("Set-Cookie", "{}=; Max-Age=0; {}".format(name, attrs))
            else:
                self.send_header("Set-Cookie", "{}={}; {}".format(name, req.new_cookie, attrs))
        if req is not None and req.brand_cookie:
            self.send_header("Set-Cookie", "{}={}; HttpOnly; SameSite=Lax; Path=/{}".format(COOKIE, req.brand_cookie, secure))
        for k, v in resp.headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(resp.body)

    def _read_body(self, req):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise HttpError(400, "Bad request.")
        ctype = self.headers.get("Content-Type", "")
        # Limits are checked before reading, so anonymous traffic cannot make the server hold large bodies in memory.
        limit = MAX_ANONYMOUS_BODY if req.user is None else (MAX_BODY if ctype.startswith("multipart/form-data") else MAX_FORM_BODY)
        if length > limit or length < 0:
            self.close_connection = True
            raise HttpError(413, "That upload is too large. The limit is 15 MB." if req.user else "That request is too large.")
        body = self.rfile.read(length)
        if ctype.startswith("multipart/form-data"):
            req.form, req.files = _parse_multipart(ctype, body)
        else:
            req.form = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
        req.form = {k: v.strip() if k not in PASSWORD_FIELDS else v for k, v in req.form.items()}

    def _static(self, name):
        path = os.path.normpath(os.path.join(STATIC_DIR, name))
        if not path.startswith(STATIC_DIR + os.sep) or not os.path.isfile(path):
            raise HttpError(404, "Not found.")
        with open(path, "rb") as f:
            data = f.read()
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if ctype == "application/javascript":
            ctype = "text/javascript"
        return Response(data, ctype=ctype, headers=[("Cache-Control", "max-age=300")])

    def _same_origin(self):
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return origin is None
        return urlsplit(origin).netloc == self.headers.get("Host")

    def _resolve_tenant(self, req, cookie):
        """Works out which organisation this request belongs to: its subdomain or custom domain, then its URL, then its cookie."""
        db.use_none()
        is_console = req.path == "/platform" or req.path.startswith("/platform/")
        # Each port serves one surface only, so an organisation's address can never reach the owner console.
        if (self.surface == "brand" and is_console) or (self.surface == "platform" and not is_console):
            raise HttpError(404, "Page not found.")
        if is_console:
            req.platform = True
            db.use_platform()
            req.token = cookie[PLATFORM_COOKIE].value if PLATFORM_COOKIE in cookie else None
            return
        host = req.host
        raw = cookie[COOKIE].value if COOKIE in cookie else ""
        cookie_slug, _, cookie_token = raw.partition(".")
        m = re.match(r"/b/([a-z0-9-]+)(/.*)?$", req.path)
        brand = db.get_brand_by_domain(host)
        if brand is None and BASE_DOMAIN and host.endswith("." + BASE_DOMAIN):
            label = host[:-len(BASE_DOMAIN) - 1]
            brand = db.get_brand(label) if db.SLUG_RE.fullmatch(label) else None
            if brand is None:
                raise HttpError(404, "Page not found.")
        if brand is not None:
            req.host_brand = True
            if m and m.group(1) != brand["slug"]:
                raise HttpError(404, "Page not found.")
        elif m:
            brand = db.get_brand(m.group(1))
            if brand is None:
                raise HttpError(404, "Page not found.")
            if BASE_DOMAIN and req.method == "GET":
                req.redirect_to = origin_for(req, brand["slug"]) + (m.group(2) or "/login")
                return
        elif not BASE_DOMAIN and cookie_slug and db.SLUG_RE.fullmatch(cookie_slug):
            brand = db.get_brand(cookie_slug)
        if brand is None:
            return
        if brand["status"] != "Active":
            raise HttpError(403, "This workspace is currently unavailable. Please contact your administrator.")
        req.brand = brand
        db.use_brand(brand["slug"])
        # A session only ever counts inside the organisation it was issued for.
        req.token = cookie_token if cookie_slug == brand["slug"] else None

    def _dispatch(self, method):
        from . import views
        req = Req()
        conn = None
        try:
            parts = urlsplit(self.path)
            req.method, req.path = method, parts.path
            req.query = dict(parse_qsl(parts.query))
            req.ip = self.client_address[0]
            if method == "GET" and req.path.startswith("/static/"):
                self._send(self._static(req.path[len("/static/"):]))
                return
            host = self.headers.get("Host", "").rsplit(":", 1)[0].lower() if not self.headers.get("Host", "").startswith("[") else ""
            req.host = host if re.fullmatch(r"[a-z0-9.-]{1,253}", host) else "localhost"
            if self.surface == "platform" and req.path == "/":
                self._send(redirect("/platform/"))
                return
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            self._resolve_tenant(req, cookie)
            if req.redirect_to:
                self._send(redirect(req.redirect_to))
                return
            if req.brand is not None or req.platform:
                conn = db.connect()
                req.conn = conn
                req.session, req.user = security.load_session(conn, req.token)
            if method == "POST":
                self._read_body(req)
                if not self._same_origin():
                    raise HttpError(403, "Request refused: it did not come from this site.")
            match = None
            for m, rx, fn, public in ROUTES:
                g = rx.match(req.path)
                if g and m == method:
                    match = (fn, public, g.groups())
                    break
            if match is None:
                raise HttpError(404, "Page not found.")
            fn, public, req.params = match
            # IDs too long for the database cannot exist.
            if any(p and p.isdigit() and len(p) > 18 for p in req.params):
                raise HttpError(404, "Page not found.")
            if not public:
                if req.user is None:
                    if method == "GET":
                        self._send(redirect("/platform/login" if req.platform else "/login"), req)
                        return
                    raise HttpError(401, "Your session has expired. Please sign in again.")
                if method == "POST" and not hmac.compare_digest(req.form.get("csrf", ""), req.session["csrf"]):
                    raise HttpError(403, "This form has expired. Go back, reload the page and try again.")
                password_path = "/platform/password" if req.platform else "/password"
                if req.user["must_change_password"] and req.path not in (password_path, "/logout", "/platform/logout"):
                    self._send(redirect(password_path), req)
                    return
            if method == "POST":
                for k, v in req.form.items():
                    if k in PASSWORD_FIELDS or k in ("csrf", "username"):
                        continue
                    found = security.sensitive_text(v)
                    if found:
                        raise HttpError(422, "Not saved: this looks like it contains {}. Keep passwords and "
                                             "secrets in Encrypted keys, and personal ID numbers only in "
                                             "confidential attachments.".format(found))
            resp = fn(req, *req.params)
            if conn:
                conn.commit()
            self._send(resp, req)
        except HttpError as e:
            if conn:
                conn.rollback()
            self._send(Response(views.error_page(req, e.status, e.message), e.status), req)
        except security.Busy:
            if conn:
                conn.rollback()
            self._send(Response(views.error_page(req, 503, "The server is busy. Please try again in a moment."), 503, headers=[("Retry-After", "15")]), req)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            if conn:
                conn.rollback()
            self.close_connection = True
            self._send(Response(views.error_page(req, 500, "Something went wrong. Nothing was saved."), 500), req)
        finally:
            if conn:
                conn.close()
            db.use_none()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *args, **kwargs):
        self._active = {}
        self._active_total = 0
        self._active_lock = threading.Lock()
        super().__init__(*args, **kwargs)

    def verify_request(self, request, client_address):
        # One thread per connection, so idle connections must not be allowed to pile up without limit.
        ip = client_address[0]
        with self._active_lock:
            if self._active_total >= MAX_CONNECTIONS or self._active.get(ip, 0) >= MAX_CONNECTIONS_PER_IP:
                return False
            self._active[ip] = self._active.get(ip, 0) + 1
            self._active_total += 1
        return True

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            ip = client_address[0]
            with self._active_lock:
                self._active[ip] -= 1
                self._active_total -= 1
                if not self._active[ip]:
                    del self._active[ip]

    def handle_error(self, request, client_address):
        # Failed TLS handshakes and dropped clients are routine on a network; anything else is a bug.
        if not isinstance(sys.exc_info()[1], (ssl.SSLError, socket.timeout, ConnectionError)):
            super().handle_error(request, client_address)


def _listener(host, port, surface, ctx):
    handler = type("{}Handler".format(surface.title()), (Handler,), {"surface": surface})
    server = Server((host, port), handler)
    if ctx:
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    return server


def serve(host, port, cert=None, key=None, platform_host="127.0.0.1", platform_port=9000, domain="localhost"):
    global TLS_ENABLED, BASE_DOMAIN, BRAND_PORT
    from . import views  # noqa: F401 - registers routes
    db.init_db()
    ctx = None
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        TLS_ENABLED = True
    BASE_DOMAIN = domain or None
    BRAND_PORT = port
    scheme = "https" if cert else "http"
    brands = _listener(host, port, "brand", ctx)
    console = _listener(platform_host, platform_port, "platform", ctx)
    threading.Thread(target=console.serve_forever, daemon=True).start()
    print("Owner console: {}://{}:{}/platform/".format(scheme, "localhost" if platform_host == "127.0.0.1" else platform_host, platform_port), flush=True)
    print("Organisations: {}://<name>.{}:{}/".format(scheme, domain, port) if domain else "Organisations: {}://{}:{}/b/<name>/login".format(scheme, host, port), flush=True)
    try:
        brands.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        brands.server_close()
        console.shutdown()
        console.server_close()
