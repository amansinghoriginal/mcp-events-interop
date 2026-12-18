"""Baseline (today): MCP-aware Beta adapter in front of Knative.

Verifies Standard Webhooks HMAC over the raw body BEFORE parsing, answers verification
challenges itself (never forwarded), maps event/gap/terminated bodies to CloudEvents and
forwards them (binary mode) through the same stock gateway to the same Knative broker the
native path uses, authenticated with the adapter's own gateway bearer (not the MCP API
credential). This is the MCP-specific translation the proposed `cloudevents` profile removes.
"""
import http.client
import json
import os
import threading

from common import (CE_GAP_TYPE, CE_TERMINATED_TYPE, JsonHandler, ce_binary_headers, client_tls_context,
                    decode_whsec, log, now_iso, read_secret, serve, sw_verify)

GATEWAY_HOST = os.environ.get("GATEWAY_HOST", "ce-gateway.mcp-ce-demo.svc.cluster.local")
GATEWAY_BEARER = read_secret("/etc/beta-adapter-gateway/bearer")   # scoped to publishing via the gateway
GATEWAY_TLS = client_tls_context("/etc/demo-ca/ca.crt")
CE_SOURCE = os.environ["CE_SOURCE"]                      # same tenant source as the native path
CE_TYPE = {"incident.created": "com.example.incident.created"}
HOOK_PATH = "/hooks/demo-client"
KEYS = [decode_whsec(read_secret("/etc/beta-adapter/whsec"))]   # client-provisioned, pre-registered
LOCK = threading.Lock()
SEEN = set()
STATS = {"verified_challenges": 0, "forwarded": {"event": 0, "gap": 0, "terminated": 0},
         "rejected": {}, "duplicates": 0, "forward_errors": 0}


def bump_reject(reason):
    with LOCK:
        STATS["rejected"][reason] = STATS["rejected"].get(reason, 0) + 1


def to_cloudevent(sub_id, msg_id, payload):
    if payload.get("type") == "gap":
        kind, ev = "gap", {"type": CE_GAP_TYPE, "id": msg_id, "time": now_iso(),
                           "data": {"cursor": payload.get("cursor")}}
    elif payload.get("type") == "terminated":
        kind, ev = "terminated", {"type": CE_TERMINATED_TYPE, "id": msg_id, "time": now_iso(),
                                  "data": {"error": payload.get("error")}}
    elif "type" in payload:
        return None, None
    else:
        kind, ev = "event", {"type": CE_TYPE[payload["name"]], "id": payload["eventId"],
                             "time": payload["timestamp"], "data": payload["data"]}
        if payload.get("cursor") is not None:
            ev["mcpcursor"] = payload["cursor"]
    ev.update({"specversion": "1.0", "source": CE_SOURCE, "datacontenttype": "application/json",
               "mcpsubscriptionid": sub_id})
    return kind, ev


def forward(ev):
    headers = dict(ce_binary_headers(ev), Authorization="Bearer " + GATEWAY_BEARER)
    conn = http.client.HTTPSConnection(GATEWAY_HOST, 443, context=GATEWAY_TLS, timeout=5)
    try:
        conn.request("POST", "/", body=json.dumps(ev["data"]).encode(), headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


class Handler(JsonHandler):
    component = "beta-adapter"

    def do_GET(self):
        if self.path == "/_demo/state":
            with LOCK:
                return self.send_json(200, STATS)
        self.send_empty(404)

    def do_POST(self):
        if self.path != HOOK_PATH:
            return self.send_empty(404)
        try:
            body = self.read_body()
        except ValueError:
            return self.send_empty(413)
        h = self.lower_headers()
        ok, reason = sw_verify(KEYS, h, body)          # raw bytes, before any JSON parsing
        if not ok:
            bump_reject(reason)
            log("beta-adapter", "rejected", reason=reason)
            return self.send_empty(401)
        sub_id, msg_id = h.get("x-mcp-subscription-id", ""), h["webhook-id"]
        if not sub_id:
            bump_reject("missing_subscription_id")
            return self.send_empty(400)
        with LOCK:
            if msg_id in SEEN:
                STATS["duplicates"] += 1
                return self.send_empty(200)
        try:
            payload = json.loads(body)
        except ValueError:
            bump_reject("bad_json")
            return self.send_empty(400)
        if payload.get("type") == "verification":
            with LOCK:
                STATS["verified_challenges"] += 1
            log("beta-adapter", "verification answered", sub=sub_id)
            return self.send_json(200, {"challenge": payload.get("challenge", "")})
        kind, ev = to_cloudevent(sub_id, msg_id, payload)
        if ev is None:
            bump_reject("unknown_type")
            return self.send_empty(400)
        try:
            status = forward(ev)
        except OSError:   # includes TLS verification failures
            status = 0
        if not 200 <= status < 300:
            with LOCK:
                STATS["forward_errors"] += 1
            log("beta-adapter", "forward error", status=status)
            return self.send_empty(502)
        with LOCK:
            SEEN.add(msg_id)
            STATS["forwarded"][kind] += 1
        log("beta-adapter", "forwarded", kind=kind, ce_id=ev["id"], sub=sub_id, gateway_status=status)
        self.send_empty(200)


if __name__ == "__main__":
    serve(Handler, 8443, "/etc/beta-adapter-tls/tls.crt", "/etc/beta-adapter-tls/tls.key")
