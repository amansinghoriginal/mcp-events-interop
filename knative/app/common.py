"""Small stdlib helpers shared by the in-cluster demo services and host fixture tests.

Nothing here logs credentials. Secrets are read from mounted Kubernetes Secret files.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROTOCOL_VERSION = "2026-07-28"
EXT_ID = "io.modelcontextprotocol/events"
CE_GAP_TYPE = "io.modelcontextprotocol.events.gap"
CE_TERMINATED_TYPE = "io.modelcontextprotocol.events.terminated"
CE_STRUCTURED = "application/cloudevents+json"
WEBHOOK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def log(component, msg, **fields):
    extra = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"{time.strftime('%H:%M:%S')} {component} {msg} {extra}".rstrip(), file=sys.stderr, flush=True)


def read_secret(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def now_iso(ts=None):
    t = time.gmtime(time.time() if ts is None else ts)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", t)


# ---------------------------------------------------------------- Standard Webhooks (Beta)

def decode_whsec(value):
    """Return key bytes for a valid whsec_ secret (24..64 decoded bytes) or None."""
    if not isinstance(value, str) or not value.startswith("whsec_"):
        return None
    try:
        key = base64.b64decode(value[len("whsec_"):], validate=True)
    except (ValueError, TypeError):
        return None
    return key if 24 <= len(key) <= 64 else None


def sw_sign(key, msg_id, ts, body):
    mac = hmac.new(key, f"{msg_id}.{ts}.".encode() + body, hashlib.sha256).digest()
    return "v1," + base64.b64encode(mac).decode()


def sw_verify(keys, headers, body, now=None, tolerance=300):
    """Verify raw body before any parsing. Returns (ok, reason). headers: lower-case dict."""
    msg_id = headers.get("webhook-id", "")
    ts = headers.get("webhook-timestamp", "")
    sigs = headers.get("webhook-signature", "")
    if not WEBHOOK_ID_RE.match(msg_id) or not ts.isdigit() or not sigs:
        return False, "missing_headers"
    now = int(time.time() if now is None else now)
    if abs(now - int(ts)) > tolerance:
        return False, "timestamp_out_of_window"
    presented = [s for s in sigs.split(" ") if s.startswith("v1,")]
    for key in keys:
        expected = sw_sign(key, msg_id, ts, body).encode()
        for sig in presented:
            if hmac.compare_digest(expected, sig.encode()):
                return True, "ok"
    return False, "bad_signature"


def new_webhook_id(kind=None):
    rnd = secrets.token_urlsafe(18).replace("-", "x").replace("_", "y")
    return f"msg_{kind}_{rnd}" if kind else f"msg_{rnd}"


# ---------------------------------------------------------------- CloudEvents HTTP binding

def ce_from_http(headers, body):
    """Decode a CloudEvent from HTTP (structured or binary). headers: lower-case dict.
    Returns (mode, attrs dict incl. 'data') or raises ValueError."""
    ctype = headers.get("content-type", "")
    if ctype.split(";")[0].strip().lower() == CE_STRUCTURED:
        ev = json.loads(body)
        if not isinstance(ev, dict) or ev.get("specversion") != "1.0":
            raise ValueError("bad structured event")
        return "structured", ev
    if "ce-specversion" in headers:
        ev = {k[3:]: v for k, v in headers.items() if k.startswith("ce-")}
        if ctype:
            ev["datacontenttype"] = ctype
        if body:
            ev["data"] = json.loads(body) if "json" in ctype else body.decode("utf-8", "replace")
        return "binary", ev
    raise ValueError("not a CloudEvent")


def ce_binary_headers(ev):
    h = {"Content-Type": ev.get("datacontenttype", "application/json")}
    for k, v in ev.items():
        if k not in ("data", "datacontenttype") and v is not None:
            h["ce-" + k] = str(v)
    return h


# ---------------------------------------------------------------- tiny HTTP(S) servers

class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError)):
            return  # e.g. kubelet tcpSocket readiness probes on TLS ports
        log("http", "connection error", error=type(exc).__name__)


class JsonHandler(BaseHTTPRequestHandler):
    server_version = "demo"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    component = "http"

    def log_message(self, fmt, *args):  # replaced by explicit, credential-free logs
        pass

    def lower_headers(self):
        return {k.lower(): v for k, v in self.headers.items()}

    def read_body(self, limit=256 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise ValueError("body too large")
        return self.rfile.read(n) if n else b""

    def send_json(self, status, obj, headers=None):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_empty(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(handler, port, cert=None, key=None):
    srv = QuietServer(("0.0.0.0", port), handler)
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    log(handler.component, "listening", port=port, tls=bool(cert))
    srv.serve_forever()


def client_tls_context(cafile):
    ctx = ssl.create_default_context(cafile=cafile)  # CERT_REQUIRED + hostname/SAN check
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx
