"""Demo MCP server: minimal JSON-RPC subset of the Events extension (Beta webhook) plus the
PROPOSED opt-in `delivery.profile: "cloudevents"` from ext-events#35.

Not a published MCP feature. Omitted profile == today's Beta Standard Webhooks behaviour.
Only webhook delivery is implemented (no poll/push). In-memory, single process, no durability.
"""
import base64
import email.utils
import hashlib
import hmac
import http.client
import json
import os
import secrets
import ssl
import threading
import time
import urllib.parse

from common import (CE_GAP_TYPE, CE_STRUCTURED, CE_TERMINATED_TYPE, EXT_ID, PROTOCOL_VERSION,
                    JsonHandler, canonical_json, client_tls_context, decode_whsec, log,
                    new_webhook_id, now_iso, serve, sw_sign)

INVALID_PARAMS, NOT_FOUND, FORBIDDEN = -32602, -32023, -32024
UNSUPPORTED, CALLBACK_ERROR, HEADER_MISMATCH = -32026, -32027, -32020
UNSUPPORTED_PROTOCOL_VERSION = -32022
SEVERITIES = ["P1", "P2", "P3", "P4"]
EVENT_TYPES = {
    "incident.created": {
        "name": "incident.created",
        "cloudEventsType": "com.example.incident.created",
        "title": "Incident created",
        "description": "Fires when an incident is created (local fixture upstream)",
        "delivery": ["webhook"],
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "properties": {"severity": {"type": "string", "enum": SEVERITIES}}},
        "payloadSchema": {"type": "object", "required": ["incidentId", "severity"],
                          "properties": {"incidentId": {"type": "string"}, "title": {"type": "string"},
                                         "severity": {"type": "string", "enum": SEVERITIES}}},
    }
}
TTL_DEFAULT_S, TTL_MIN_S, TTL_MAX_S = 600, 60, 3600
MAX_ATTEMPTS, BACKOFF_S, RETRY_AFTER_CAP_S = 3, 0.2, 5
REQUESTED_RATE = 60                   # WebHook-Request-Rate sent in the OPTIONS fixture
OK_OUTCOMES = ("accepted", "acknowledged")
ISSUED_MAX = 64                       # current-generation cursors remembered per subscription


class RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data

    def to_json(self):
        err = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


def error_category(exc):
    if isinstance(exc, ssl.SSLError) or isinstance(exc, ssl.CertificateError):
        return "tls_error"
    if isinstance(exc, TimeoutError):
        return "timeout"
    return "connection_refused"


def parse_retry_after(value, now):
    """Retry-After as delta-seconds or HTTP-date -> absolute deadline, or None if unusable."""
    value = (value or "").strip()
    if value.isdigit():
        return now + int(value)
    try:
        dt = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    return max(now, dt.timestamp()) if dt is not None and dt.tzinfo is not None else None


def https_transport(cafile):
    """POST/OPTIONS over verified TLS. Never follows redirects (http.client has no redirect logic)."""
    ctx = client_tls_context(cafile)

    def send(method, url, headers, body=None, timeout=5.0):
        u = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
        try:
            conn.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""), body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(65536)
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()
    return send


class Sub:
    def __init__(self, sid, key, principal, tenant, url, name, args, profile):
        self.id, self.key, self.principal, self.tenant = sid, key, principal, tenant
        self.url, self.name, self.args, self.profile = url, name, args, profile
        self.secret_key = None
        self.expires = 0.0
        self.watermark = 0        # last upstream seq this subscription is safely past
        self.generation = 0       # committed generation: changes only on an accepted gap or a truncating reset
        self.proposed = 0         # highest generation ever staged, so every staged token is distinct
        self.nonce = secrets.token_hex(8)   # per incarnation: a resubscribe never reissues old cursors
        self.outstanding = False  # possible unreported loss (failed/deferred event or gap): watermark held
        self.issued = {}          # cursors issued in the current generation (ordered, bounded)
        self.sent = {}            # eventId -> cursor actually sent (for at-least-once redelivery)
        self.last_delivery_at = None
        self.last_error = None

    def matches(self, data):
        sev = self.args.get("severity")
        return sev is None or sev == data.get("severity")


class EventsServer:
    """Protocol + delivery logic. `transport` and `sleep` are injectable for host fixture tests."""

    def __init__(self, config, transport, sleep=time.sleep, clock=time.time):
        self.cfg, self.transport, self.sleep, self.clock = config, transport, sleep, clock
        self.lock = threading.RLock()
        self.subs = {}            # key tuple -> Sub
        self.verified = set()     # (principal, url) Beta challenge cache
        self.grants = {}          # (principal, url, sender origin) -> minimum interval between POSTs
        self.next_post = {}
        self.retired = set()      # (principal, url) CE destinations retired by 410
        self.revoked = set()      # subscription keys whose access was revoked (fixture)
        self.rate_limited = {}    # destination url -> deadline from a 429 Retry-After
        self.salt = secrets.token_bytes(16)   # per process: cursors never survive a restart
        self.seq = 0              # internal upstream sequence; never exposed
        self.history = {}         # eventId -> (seq, name, timestamp, data); in-memory only
        self.deliveries = []

    # ---------------------------------------------------------------- helpers
    def cursor(self, sub, seq=None, generation=None):
        """Opaque token bound to one subscription incarnation, generation and watermark. Never
        parsed back: a refresh only checks it against the cursors this subscription issued."""
        seq = sub.watermark if seq is None else seq
        gen = sub.generation if generation is None else generation
        mac = hmac.new(self.salt, f"{sub.id}|{sub.nonce}|{gen}|{seq}".encode(), hashlib.sha256).digest()
        return "c_" + base64.urlsafe_b64encode(mac[:18]).decode()

    @staticmethod
    def _issue(sub, cur):
        sub.issued.pop(cur, None)
        sub.issued[cur] = True
        if len(sub.issued) > ISSUED_MAX:
            del sub.issued[next(iter(sub.issued))]

    @staticmethod
    def _was_issued(sub, supplied):
        got = str(supplied).encode()
        return any(hmac.compare_digest(got, c.encode()) for c in sub.issued)

    def _propose(self, sub):
        """Stage a fresh token (new generation at the current head). Nothing changes until _commit."""
        sub.proposed += 1
        return sub.proposed, self.seq, self.cursor(sub, self.seq, sub.proposed)

    def _commit(self, sub, generation, head, token):
        """Loss reported (accepted gap or truncated refresh): new generation at the head, hold released."""
        sub.generation, sub.watermark, sub.outstanding, sub.issued = generation, head, False, {}
        self._issue(sub, token)

    @staticmethod
    def derive_id(principal, url, name, args, profile):
        parts = [principal, url, name, args]          # Beta key, unchanged
        if profile is not None:
            parts.append({"profile": profile})         # proposed: only the CE key is extended
        return "sub_" + hashlib.sha256(canonical_json(parts).encode()).hexdigest()[:16]

    def ce_destination(self, principal, url):
        for d in self.cfg.get("cloudevents", []):
            if d["principal"] == principal and d["url"] == url:
                return d
        return None

    def ce_source(self, tenant):
        return f"{self.cfg['sourceBase']}/tenants/{tenant}"

    def reap(self):
        now = self.clock()
        for key in [k for k, s in self.subs.items() if s.expires <= now]:
            del self.subs[key]
        self._expire_consent()

    def _expire_consent(self):
        active = {(s.principal, s.url, s.profile) for s in self.subs.values()}
        self.verified = {k for k in self.verified if (*k, None) in active}
        for key in list(self.grants):
            if (*key[:2], "cloudevents") not in active:
                del self.grants[key]

    def sub_by_id(self, sid):
        self.reap()
        for s in self.subs.values():
            if s.id == sid:
                return s
        raise RpcError(NOT_FOUND, "Not found", {"kind": "subscription"})

    # ---------------------------------------------------------------- MCP methods
    def discover(self):
        return {"resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                "supportedVersions": [PROTOCOL_VERSION],
                "capabilities": {"extensions": {EXT_ID: {
                    "listChanged": False,
                    # PROPOSED (ext-events#35), server-wide for every webhook event type. Omitting
                    # delivery.profile always means the current Beta Standard Webhooks delivery.
                    "webhookProfiles": ["cloudevents"]}}}}

    def list_events(self):
        return {"resultType": "complete", "events": list(EVENT_TYPES.values())}

    def _validate(self, principal, params, for_subscribe):
        if principal is None:
            raise RpcError(FORBIDDEN, "Forbidden", {"reason": "authenticated principal required"})
        if not isinstance(params, dict):
            raise RpcError(INVALID_PARAMS, "Invalid params")
        name = params.get("name")
        if name not in EVENT_TYPES:
            raise RpcError(NOT_FOUND, "Not found", {"kind": "event"})
        args = params.get("arguments", {})
        props = EVENT_TYPES[name]["inputSchema"]["properties"]
        if not isinstance(args, dict) or any(k not in props for k in args) or \
                ("severity" in args and args["severity"] not in SEVERITIES):
            raise RpcError(INVALID_PARAMS, "Invalid params", {"field": "arguments"})
        delivery = params.get("delivery")
        if not isinstance(delivery, dict):
            raise RpcError(INVALID_PARAMS, "Invalid params", {"field": "delivery"})
        if for_subscribe and delivery.get("mode") != "webhook":
            raise RpcError(UNSUPPORTED, "Unsupported", {"feature": "deliveryMode", "value": delivery.get("mode")})
        url = delivery.get("url")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise RpcError(INVALID_PARAMS, "Invalid params", {"field": "delivery.url", "reason": "https required"})
        profile = delivery.get("profile")
        if "profile" in delivery and profile != "cloudevents":   # explicit null is not "omitted"
            raise RpcError(INVALID_PARAMS, "Invalid params", {"field": "delivery.profile"})
        return name, args, delivery, url, profile

    def subscribe(self, who, params):
        principal = who and who["principal"]
        name, args, delivery, url, profile = self._validate(principal, params, True)
        key = (principal, url, name, canonical_json(args), profile)
        ttl_ms = params.get("ttlMs", TTL_DEFAULT_S * 1000)
        if ttl_ms is not None and (not isinstance(ttl_ms, int) or isinstance(ttl_ms, bool) or ttl_ms <= 0):
            raise RpcError(INVALID_PARAMS, "Invalid params", {"field": "ttlMs"})
        secret_key = None
        if profile is None:
            secret_key = decode_whsec(delivery.get("secret"))
            if secret_key is None:
                raise RpcError(INVALID_PARAMS, "Invalid params", {"field": "delivery.secret"})
        elif "secret" in delivery:
            raise RpcError(INVALID_PARAMS, "Invalid params",
                           {"field": "delivery.secret", "reason": "not used by the cloudevents profile"})
        with self.lock:
            self.reap()
            if key in self.revoked:
                raise RpcError(FORBIDDEN, "Forbidden", {"reason": "Access revoked"})
            sid = self.derive_id(principal, url, name, args, profile)
            if profile is None:
                if url not in self.cfg.get("betaTargets", []):
                    raise RpcError(FORBIDDEN, "Forbidden", {"reason": "callback url not permitted by this server"})
                if (principal, url) not in self.verified:
                    self._beta_challenge(sid, url, secret_key)
                    self.verified.add((principal, url))
            else:
                dest = self.ce_destination(principal, url)
                if dest is None:
                    raise RpcError(FORBIDDEN, "Forbidden", {"reason": "destination not operator-approved for principal"})
                if dest.get("consent") not in ("operator", "options") or not isinstance(dest.get("bearer"), str) \
                        or not dest["bearer"] or (dest["consent"] == "options" and not dest.get("origin")):
                    raise RpcError(FORBIDDEN, "Forbidden", {"reason": "destination consent not configured"})
                if (principal, url) in self.retired:
                    raise RpcError(FORBIDDEN, "Forbidden", {"reason": "destination retired (410)"})
                if dest["consent"] == "options":
                    grant = (principal, url, dest["origin"])
                    if grant not in self.grants:
                        self.grants[grant] = self._options_handshake(dest)
            sub = self.subs.get(key)
            refreshed = sub is not None
            if sub is None:
                sub = Sub(sid, key, principal, who["tenant"], url, name, args, profile)
                sub.watermark = self.seq
                self.subs[key] = sub
            supplied = params.get("cursor")
            if refreshed and sub.outstanding:
                # Possible unreported loss and no replay: report truncation with a fresh reset
                # token at the head instead of handing back the held cursor as if it were safe.
                self._commit(sub, *self._propose(sub))
                truncated = True
            else:
                # Replay ceiling 0. A cursor this subscription issued in its current generation is a
                # no-op refresh (everything after it was accepted, filtered or rejected with Beta 410);
                # anything else (another subscription, pre-gap, earlier incarnation/process) is truncated.
                truncated = supplied is not None and not self._was_issued(sub, supplied)
                self._issue(sub, self.cursor(sub))
            sub.secret_key = secret_key
            # no-expiry (ttlMs: null) is not granted here: finite max grant instead
            ttl_s = TTL_MAX_S if ttl_ms is None else min(max(ttl_ms / 1000, TTL_MIN_S), TTL_MAX_S)
            sub.expires = self.clock() + ttl_s
            result = {"resultType": "complete", "id": sid, "refreshBefore": now_iso(sub.expires),
                      "cursor": self.cursor(sub), "truncated": truncated}
            if refreshed:
                result["deliveryStatus"] = {"active": True, "lastDeliveryAt": sub.last_delivery_at,
                                            "lastError": sub.last_error}
            log("mcp", "subscribe", id=sid, profile=profile or "beta", refreshed=refreshed)
            return result

    def unsubscribe(self, who, params):
        principal = who and who["principal"]
        name, args, delivery, url, profile = self._validate(principal, params, False)
        with self.lock:
            self.reap()
            sub = self.subs.pop((principal, url, name, canonical_json(args), profile), None)
            if sub is None:
                raise RpcError(NOT_FOUND, "Not found", {"kind": "subscription"})
            self._expire_consent()
            log("mcp", "unsubscribe", id=sub.id, profile=profile or "beta")
            return {"resultType": "complete"}

    # ---------------------------------------------------------------- consent
    def _beta_challenge(self, sid, url, key):
        nonce = secrets.token_urlsafe(24)
        body = canonical_json({"type": "verification", "challenge": nonce}).encode()
        headers = self._beta_headers(sid, new_webhook_id("verification"), key, body)
        rec = {"subscriptionId": sid, "profile": "beta", "kind": "verification", "attempts": 1}
        try:
            status, _, resp = self.transport("POST", url, headers, body)
        except Exception as exc:  # noqa: BLE001 - mapped to protocol category only
            rec.update(statuses=[], outcome=error_category(exc))
            self.deliveries.append(rec)
            raise RpcError(CALLBACK_ERROR, "Callback endpoint error", {"reason": error_category(exc)})
        rec["statuses"] = [status]
        echoed = ""
        if 200 <= status < 300:
            try:
                echoed = str(json.loads(resp).get("challenge", ""))
            except (ValueError, AttributeError):
                echoed = ""
        ok = 200 <= status < 300 and hmac.compare_digest(echoed.encode(), nonce.encode())
        rec["outcome"] = "verified" if ok else "challenge_failed"
        self.deliveries.append(rec)
        log("mcp", "beta verification", id=sid, status=status, outcome=rec["outcome"])
        if not ok:
            raise RpcError(CALLBACK_ERROR, "Callback endpoint error", {"reason": "challenge_failed"})

    def _options_handshake(self, dest):
        """CloudEvents HTTP Webhook v1.0.2 section 4 abuse protection. Fixture-only: the Knative
        destination in this demo uses operator approval instead (consent: "operator")."""
        hdrs = {"WebHook-Request-Origin": dest["origin"], "WebHook-Request-Rate": str(REQUESTED_RATE)}
        try:
            status, rh, _ = self.transport("OPTIONS", dest["url"], hdrs, None)
        except Exception as exc:  # noqa: BLE001
            raise RpcError(CALLBACK_ERROR, "Callback endpoint error", {"reason": error_category(exc)})
        rate = (rh.get("webhook-allowed-rate") or "").strip()
        rate_ok = rate == "*" or (rate.isascii() and rate.isdigit() and len(rate) <= 15 and int(rate) > 0)
        if not (200 <= status < 300 and rh.get("webhook-allowed-origin") in (dest["origin"], "*") and rate_ok):
            raise RpcError(CALLBACK_ERROR, "Callback endpoint error", {"reason": "challenge_failed"})
        return 0 if rate == "*" else 60 / int(rate)

    # ---------------------------------------------------------------- delivery
    def _beta_headers(self, sid, msg_id, key, body):
        ts = str(int(self.clock()))
        return {"Content-Type": "application/json", "webhook-id": msg_id, "webhook-timestamp": ts,
                "webhook-signature": sw_sign(key, msg_id, ts, body), "X-MCP-Subscription-Id": sid}

    def _ce(self, sub, ce_type, ce_id, time_, data, cursor):
        ev = {"specversion": "1.0", "id": ce_id, "source": self.ce_source(sub.tenant), "type": ce_type,
              "time": time_, "datacontenttype": "application/json", "data": data,
              "mcpsubscriptionid": sub.id}
        if cursor is not None:
            ev["mcpcursor"] = cursor
        return ev

    def _frame(self, sub, kind, payload):
        """Build the exact bytes for one message. payload: occurrence / control dict."""
        if sub.profile is None:
            body = canonical_json(payload).encode()
            msg_id = new_webhook_id(None if kind == "event" else kind)
            return body, (lambda: self._beta_headers(sub.id, msg_id, sub.secret_key, body)), msg_id
        if kind == "event":
            ev = self._ce(sub, EVENT_TYPES[sub.name].get("cloudEventsType", sub.name), payload["eventId"], payload["timestamp"],
                          payload["data"], payload.get("cursor"))
        elif kind == "gap":
            ev = self._ce(sub, CE_GAP_TYPE, "gap_" + secrets.token_hex(12), now_iso(self.clock()),
                          {"cursor": payload["cursor"]}, None)
        else:
            ev = self._ce(sub, CE_TERMINATED_TYPE, "term_" + secrets.token_hex(12), now_iso(self.clock()),
                          {"error": payload["error"]}, None)
        body = json.dumps(ev, separators=(",", ":")).encode()
        dest = self.ce_destination(sub.principal, sub.url) or {}
        headers = {"Content-Type": CE_STRUCTURED, "Authorization": "Bearer " + dest.get("bearer", "")}
        if dest.get("consent") == "options":
            headers["WebHook-Request-Origin"] = dest["origin"]
        return body, (lambda: dict(headers)), ev["id"]

    def _rate_gate(self, sub):
        """Serialize grants for the sender and respect URL-wide Retry-After across subscriptions."""
        dest = self.ce_destination(sub.principal, sub.url) if sub.profile else None
        origin = dest.get("origin") if dest and dest["consent"] == "options" else None
        key = (sub.url, origin)
        now = self.clock()
        retry = self.rate_limited.get(sub.url, 0)
        if retry - now > RETRY_AFTER_CAP_S:
            return False
        deadline = max(retry, self.next_post.get(key, 0))
        if deadline > now:
            self.sleep(deadline - now)
        if origin:
            interval = self.grants[(sub.principal, sub.url, origin)]
            self.next_post[key] = self.clock() + interval
        return True

    def _deliver(self, sub, kind, payload, event_id=None):
        body, make_headers, msg_ref = self._frame(sub, kind, payload)
        rec = {"subscriptionId": sub.id, "profile": sub.profile or "beta", "kind": kind, "eventId": event_id,
               "messageId": msg_ref, "cursor": payload.get("cursor"), "attempts": 0, "statuses": []}
        outcome = "abandoned"
        while rec["attempts"] < MAX_ATTEMPTS:
            if not self._rate_gate(sub):
                outcome = "deferred_not_requeued"
                break
            rec["attempts"] += 1
            backoff = (lambda n=rec["attempts"]: self.sleep(BACKOFF_S * 2 ** (n - 1))
                       if n < MAX_ATTEMPTS else None)   # no sleep after the terminal attempt
            try:
                status, rh, _ = self.transport("POST", sub.url, make_headers(), body)
            except Exception as exc:  # noqa: BLE001
                sub.last_error = error_category(exc)
                rec["statuses"].append(sub.last_error)
                backoff()
                continue
            rec["statuses"].append(status)
            if 200 <= status < 300:
                # 202 only means "accepted"; it is not proof of downstream processing.
                outcome = "accepted" if status == 202 else "acknowledged"
                sub.last_delivery_at, sub.last_error = now_iso(self.clock()), None
                break
            sub.last_error = "http_5xx" if status >= 500 else "http_4xx"
            if 300 <= status < 400:
                outcome = "redirect_refused"
                break
            if status == 410:
                if sub.profile == "cloudevents":
                    outcome = "destination_retired"
                    self._retire(sub.principal, sub.url)
                else:
                    outcome = "abandoned_410"   # Beta: this delivery only; subscription unaffected
                break
            if status == 429:
                deadline = parse_retry_after(rh.get("retry-after"), self.clock())
                if deadline is not None:
                    self.rate_limited[sub.url] = max(deadline, self.rate_limited.get(sub.url, 0))
                    continue   # the gate sleeps (short) or defers (long) before any further POST
            elif status == 413:
                break
            backoff()
        rec["outcome"] = outcome
        # Capture what was serialized, not a reconstructed example or credential-bearing headers.
        self.deliveries.append({**rec, "body": json.loads(body)})
        log("mcp", "delivery", id=sub.id, profile=rec["profile"], kind=kind, statuses=rec["statuses"], outcome=outcome)
        return rec

    def _retire(self, principal, url):
        """CloudEvents webhook 410: stop sending to this destination for this approved principal."""
        self.retired.add((principal, url))
        for key in [k for k, s in self.subs.items() if s.profile == "cloudevents" and k[0] == principal and k[1] == url]:
            del self.subs[key]
        self._expire_consent()

    def emit(self, event_id, name, data, timestamp=None):
        """Upstream occurrence (fixture). Serial synchronous delivery to every matching subscription."""
        with self.lock:
            self.reap()
            self.seq += 1
            seq, ts = self.seq, timestamp or now_iso(self.clock())
            self.history[event_id] = (seq, name, ts, data)
            out = []
            for sub in list(self.subs.values()):
                if sub.key not in self.subs:   # e.g. retired by a 410 earlier in this loop
                    continue
                if sub.name == name and sub.matches(data):   # server-side filter
                    # Never hand out a cursor past an earlier delivery that may have been lost.
                    cur = self.cursor(sub, sub.watermark if sub.outstanding else seq)
                    occ = {"eventId": event_id, "name": name, "timestamp": ts, "data": data, "cursor": cur}
                    rec = self._deliver(sub, "event", occ, event_id)
                    out.append(rec)
                    if rec["outcome"] in OK_OUTCOMES:
                        sub.sent[event_id] = cur
                        self._issue(sub, cur)
                    elif rec["outcome"] != "abandoned_410":   # Beta 410: deliberate final rejection, not loss
                        sub.outstanding = True
                if not sub.outstanding:
                    sub.watermark = seq        # accepted (not proof of processing), filtered or Beta 410
            return out

    def redeliver(self, sid, event_id):
        """Fixture: at-least-once duplicate of an event already delivered to this subscription,
        byte-for-byte the same occurrence including the cursor originally sent."""
        with self.lock:
            sub = self.sub_by_id(sid)
            if event_id not in sub.sent:
                raise RpcError(INVALID_PARAMS, "Invalid params", {"reason": "event not delivered to this subscription"})
            _, name, ts, data = self.history[event_id]
            occ = {"eventId": event_id, "name": name, "timestamp": ts, "data": data, "cursor": sub.sent[event_id]}
            return [self._deliver(sub, "event", occ, event_id)]

    def gap(self, sid):
        """Fixture: report a gap with a fresh token (new generation at the head), even with no new
        events. It is committed, releasing any hold, only once the gap is accepted; otherwise the
        old watermark is kept and flagged as possible unreported loss."""
        with self.lock:
            sub = self.sub_by_id(sid)
            gen, head, token = self._propose(sub)
            rec = self._deliver(sub, "gap", {"type": "gap", "cursor": token})
            if rec["outcome"] in OK_OUTCOMES:
                self._commit(sub, gen, head, token)
            else:
                sub.outstanding = True
            return [rec]

    def revoke(self, sid, reason="Access revoked"):
        with self.lock:
            sub = self.sub_by_id(sid)
            self.revoked.add(sub.key)   # demo model: access revoked for this subscription key
            del self.subs[sub.key]
            err = {"code": FORBIDDEN, "message": "Forbidden", "data": {"reason": reason}}
            return [self._deliver(sub, "terminated", {"type": "terminated", "error": err})]

    def beta_frames(self, secret, sid):
        """Fixture for shape-isolation probes: the exact signed Beta frames this server would POST."""
        key = decode_whsec(secret)
        if key is None:
            raise RpcError(INVALID_PARAMS, "Invalid params")
        sub = Sub(sid, None, None, None, None, "incident.created", {}, None)
        sub.secret_key = key
        occ = {"eventId": "evt_probe_" + secrets.token_hex(6), "name": "incident.created", "timestamp": now_iso(),
               "data": {"incidentId": "INC-PROBE", "title": "shape probe", "severity": "P1"},
               "cursor": self.cursor(sub, self.seq)}
        err = {"code": FORBIDDEN, "message": "Forbidden", "data": {"reason": "Access revoked"}}
        frames = []
        for kind, payload in (("verification", {"type": "verification", "challenge": secrets.token_urlsafe(24)}),
                              ("event", occ), ("gap", {"type": "gap", "cursor": self.cursor(sub, self.seq)}),
                              ("terminated", {"type": "terminated", "error": err})):
            body, make_headers, _ = self._frame(sub, kind, payload)
            frames.append({"kind": kind, "headers": make_headers(), "body": body.decode()})
        return frames


# -------------------------------------------------------------------- HTTP transport layer

def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def bearer(headers):
    v = headers.get("authorization", "")
    return v[7:] if v[:7].lower() == "bearer " else None


def lookup_token(table, token):
    if token is None:
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    found = None
    for stored, who in table.items():
        if hmac.compare_digest(stored, digest):
            found = who
    return found


def make_handler(server, cfg):
    class Handler(JsonHandler):
        component = "mcp"

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            try:
                body = self.read_body()
            except ValueError:
                return self.send_empty(413)
            if path == "/mcp":
                return self.mcp(body)
            if path.startswith("/_demo_fixture/"):
                return self.fixture(path[len("/_demo_fixture/"):], body)
            self.send_empty(404)

        def do_GET(self):
            if self.path == "/_demo_fixture/deliveries" and self.fixture_auth():
                return self.send_json(200, {"deliveries": server.deliveries})
            self.send_empty(404 if not self.path.startswith("/_demo_fixture/") else 401)

        def fixture_auth(self):
            tok = bearer(self.lower_headers())
            digest = hashlib.sha256((tok or "").encode()).hexdigest()
            return tok is not None and hmac.compare_digest(digest, cfg["fixtureTokenSha256"])

        def fixture(self, op, body):
            if not self.fixture_auth():
                return self.send_empty(401)
            try:
                p = json.loads(body or b"{}")
                if op == "upstream-incident":
                    data = {"incidentId": p["incidentId"], "title": p["title"], "severity": p["severity"]}
                    out = server.emit(p["eventId"], "incident.created", data)
                elif op == "gap":
                    out = server.gap(p["subscriptionId"])
                elif op == "revoke":
                    out = server.revoke(p["subscriptionId"])
                elif op == "redeliver":
                    out = server.redeliver(p["subscriptionId"], p["eventId"])
                elif op == "beta-frames":
                    out = server.beta_frames(p["secret"], p["subscriptionId"])
                else:
                    return self.send_empty(404)
            except RpcError as e:
                return self.send_json(400, {"error": e.to_json()})
            except (KeyError, ValueError):
                return self.send_empty(400)
            self.send_json(200, {"result": out})

        def mcp(self, body):
            h = self.lower_headers()
            try:
                msg = json.loads(body)
                method, rid, params = msg["method"], msg.get("id"), msg.get("params") or {}
            except (ValueError, KeyError, TypeError):
                return self.send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})

            def mismatch(what):
                self.send_json(400, {"jsonrpc": "2.0", "id": rid,
                                     "error": {"code": HEADER_MISMATCH, "message": f"Header mismatch: {what}"}})
            meta_ver = (params.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion")
            if not meta_ver or h.get("mcp-protocol-version") != meta_ver:
                return mismatch("MCP-Protocol-Version")
            if meta_ver != PROTOCOL_VERSION:
                error = RpcError(UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version",
                                 {"supported": [PROTOCOL_VERSION], "requested": meta_ver})
                return self.send_json(400, {"jsonrpc": "2.0", "id": rid, "error": error.to_json()})
            if h.get("mcp-method") != method:
                return mismatch("Mcp-Method")
            if method in ("events/subscribe", "events/unsubscribe") and h.get("mcp-name") != params.get("name"):
                return mismatch("Mcp-Name")
            who = lookup_token(cfg["apiTokens"], bearer(h))   # MCP API credential, never forwarded
            try:
                if method == "server/discover":
                    result = server.discover()
                elif method == "events/list":
                    result = server.list_events()
                elif method == "events/subscribe":
                    result = server.subscribe(who, params)
                elif method == "events/unsubscribe":
                    result = server.unsubscribe(who, params)
                else:
                    raise RpcError(-32601, "Method not found")
                self.send_json(200, {"jsonrpc": "2.0", "id": rid, "result": result})
            except RpcError as e:
                log("mcp", "rpc error", method=method, code=e.code)
                status = 403 if e.code == FORBIDDEN and who is None else 200
                self.send_json(status, {"jsonrpc": "2.0", "id": rid, "error": e.to_json()})
    return Handler


def main():
    cfg = load_config(os.environ.get("MCP_CONFIG", "/etc/mcp/config.json"))
    server = EventsServer(cfg, https_transport(os.environ.get("CA_FILE", "/etc/demo-ca/ca.crt")))
    serve(make_handler(server, cfg), 8443, "/etc/mcp-tls/tls.crt", "/etc/mcp-tls/tls.key")


if __name__ == "__main__":
    main()
