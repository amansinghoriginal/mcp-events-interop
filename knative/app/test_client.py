"""In-cluster demo client + assertions. Run by the host driver via `kubectl exec`:

    python3 -B /app/test_client.py <preflight|path1|path2|path3|final> <run-id>

Prints PASS/FAIL lines and exactly one `RESULT {json}` line (also on unexpected errors);
exits 1 on any failure. Never prints credentials, signatures or secret-bearing headers.
Cursors are opaque, safe to print, and only ever compared for equality.
"""
import base64
import http.client
import json
import os
import secrets
import socket
import ssl
import sys
import time

from common import (CE_GAP_TYPE, CE_STRUCTURED, CE_TERMINATED_TYPE, EXT_ID, PROTOCOL_VERSION,
                    ce_binary_headers, client_tls_context, decode_whsec, new_webhook_id, sw_sign, sw_verify)

NS = "mcp-ce-demo"
MCP_HOST = f"mcp-server.{NS}.svc.cluster.local"
GW_HOST = f"ce-gateway.{NS}.svc.cluster.local"
GW_URL = f"https://{GW_HOST}/"
ADAPTER_HOST = f"beta-adapter.{NS}.svc.cluster.local"
ADAPTER_URL = f"https://{ADAPTER_HOST}/hooks/demo-client"
MCP_SOURCE = f"https://{MCP_HOST}/tenants/acme"
PRODUCER_SOURCE = "https://alerts.example.internal/pager"
CANARY_SOURCE = "https://canary.mcp-ce-demo.invalid/readiness"
BUSINESS = "com.example.incident.created"
SECRETS = "/etc/demo-client"
CTX = client_tls_context("/etc/demo-ca/ca.crt")
STATE_DIR = "/state"
FRAME_KINDS = ["verification", "event", "gap", "terminated"]
INC_1234 = {"incidentId": "INC-1234", "title": "Database connection pool exhausted", "severity": "P1"}


def secret(name):
    with open(os.path.join(SECRETS, name), encoding="utf-8") as f:
        return f.read().strip()


class Checks:
    def __init__(self, step):
        self.step, self.failed, self.result = step, 0, {}

    def ok(self, name, cond, detail=""):
        print(f"  {'PASS' if cond else 'FAIL'} [{self.step}] {name}" + (f" -- {detail}" if detail else ""), flush=True)
        self.failed += 0 if cond else 1
        return cond

    def finish(self):
        print("RESULT " + json.dumps({"step": self.step, "failed": self.failed, **self.result}), flush=True)
        sys.exit(1 if self.failed else 0)


# ------------------------------------------------------------------------ transports

def https(host, method, path, headers=None, body=None, ctx=CTX, timeout=10, port=443):
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


def get_json(host, path):
    conn = http.client.HTTPConnection(host, 80, timeout=5)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        return json.loads(r.read())
    finally:
        conn.close()


def monitor():
    return get_json(f"monitor.{NS}.svc.cluster.local", "/state")


def sink():
    return get_json(f"client-sink.{NS}.svc.cluster.local", "/state")


def adapter_state():
    return json.loads(https(ADAPTER_HOST, "GET", "/_demo/state")[2])


def rpc(method, params=None, token="default", mcp_name=None, rid=None):
    """MCP API bearer is sent by default (also for discovery/list); it is never forwarded."""
    params = dict(params or {})
    params["_meta"] = {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                       "io.modelcontextprotocol/clientCapabilities": {"extensions": {EXT_ID: {}}}}
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
    if method in ("events/subscribe", "events/unsubscribe"):
        headers["Mcp-Name"] = mcp_name if mcp_name is not None else params.get("name", "")
    if token:
        headers["Authorization"] = "Bearer " + (secret("mcp-api-token") if token == "default" else token)
    body = json.dumps({"jsonrpc": "2.0", "id": rid or secrets.token_hex(4), "method": method, "params": params})
    status, _, data = https(MCP_HOST, "POST", "/mcp", headers, body.encode())
    return status, json.loads(data)


def err_code(resp):
    return (resp.get("error") or {}).get("code")


def fixture(op, payload):
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + secret("fixture-token")}
    status, _, data = https(MCP_HOST, "POST", "/_demo_fixture/" + op, headers, json.dumps(payload).encode())
    return status, json.loads(data) if data else {}


def deliveries(op, payload):
    status, resp = fixture(op, payload)
    return resp.get("result") if status == 200 else None


def delivery_log():
    status, _, data = https(MCP_HOST, "GET", "/_demo_fixture/deliveries",
                            {"Authorization": "Bearer " + secret("fixture-token")})
    if status != 200:
        raise RuntimeError("delivery log unavailable")
    return json.loads(data)["deliveries"]


def gw_post(probe, body, headers, method="POST"):
    h = dict(headers)
    h["X-Demo-Probe"] = probe
    return https(GW_HOST, method, "/", h, body)[0]


def ce_event(source, ce_id, data, ce_type=BUSINESS):
    return {"specversion": "1.0", "id": ce_id, "source": source, "type": ce_type, "time": time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "datacontenttype": "application/json", "data": data}


def sub_params(url, args, profile=None, whsec=None, **extra):
    d = {"mode": "webhook", "url": url}
    if profile:
        d["profile"] = profile
    if whsec:
        d["secret"] = whsec
    return {"name": "incident.created", "arguments": args, "delivery": d, "cursor": None, "ttlMs": 600000, **extra}


def wait_until(fn, timeout=45, interval=0.5):
    deadline, value = time.time() + timeout, None
    while time.time() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(interval)
    return value


def stable(snapshot, settle_s=3.0):
    """Bounded stability window: the observed state must not change after expectations are met."""
    first = snapshot()
    time.sleep(settle_s)
    return first == snapshot()


def sink_sub(sid):
    return sink()["subscriptions"].get(sid) or {}


def sink_event(sid, eid):
    return next((e for e in sink_sub(sid).get("events", []) if e["id"] == eid), None)


def settle(c, label, pred, timeout=30):
    """Serialize end-to-end: wait until the previous delivery is visible downstream (broker
    fan-out is asynchronous). A timeout is a failure, never a silent pass."""
    value = wait_until(pred, timeout=timeout, interval=0.2)
    if not value:
        c.ok(f"arrived within {timeout}s: {label}", False, "timeout")
    return value


def mon_rec(state, source, ce_id):
    return next((e for e in state["events"] if e["source"] == source and e["id"] == ce_id), None)


def mon_count(state, source, ce_id):
    rec = mon_rec(state, source, ce_id)
    return rec["count"] if rec else 0


def save(run, data):
    old = load(run)
    old.update(data)
    with open(os.path.join(STATE_DIR, f"{run}.json"), "w", encoding="utf-8") as f:
        json.dump(old, f)


def load(run):
    try:
        with open(os.path.join(STATE_DIR, f"{run}.json"), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


# ------------------------------------------------------------------------ steps

def preflight(c, run):
    status, resp = rpc("server/discover")
    r = resp.get("result", {})
    c.ok("TLS: private CA + SAN hostname verified for MCP server", status == 200)
    try:
        ip = socket.gethostbyname(MCP_HOST)
        https(ip, "POST", "/mcp")
        c.ok("TLS: connecting by IP (not in SAN) is rejected", False, "unexpectedly accepted")
    except ssl.SSLCertVerificationError:
        c.ok("TLS: connecting by IP (not in SAN) is rejected", True)
    try:
        https(MCP_HOST, "GET", "/", ctx=ssl.create_default_context())
        c.ok("TLS: system trust store does not trust the demo CA", False)
    except ssl.SSLCertVerificationError:
        c.ok("TLS: system trust store does not trust the demo CA", True)
    ext = (r.get("capabilities") or {}).get("extensions", {}).get(EXT_ID, {})
    c.ok("server/discover resultType complete, revision unchanged", r.get("resultType") == "complete"
         and r.get("supportedVersions") == [PROTOCOL_VERSION], str(r.get("supportedVersions")))
    c.ok("server/discover advertises proposed server-wide webhookProfiles", ext.get("webhookProfiles") == ["cloudevents"],
         json.dumps(ext))
    _, resp = rpc("events/list")
    evs = {e["name"]: e for e in resp.get("result", {}).get("events", [])}
    inc = evs.get("incident.created", {})
    c.ok("events/list offers incident.created (webhook, severity filter, payloadSchema)",
         inc.get("delivery") == ["webhook"] and "P1" in inc["inputSchema"]["properties"]["severity"]["enum"]
         and "incidentId" in inc.get("payloadSchema", {}).get("properties", {}))
    routing_type = inc.get("cloudEventsType", inc.get("name"))
    c.ok("effective routing type matches the monitor filter", routing_type == BUSINESS, routing_type)
    c.result.update(capability=ext, event=inc)
    whsec = secret("whsec")
    null_profile = sub_params(ADAPTER_URL, {}, None, whsec)
    null_profile["delivery"]["profile"] = None
    cases = [
        ("Mcp-Name header mismatch -> 400 HeaderMismatch", dict(params=sub_params(GW_URL, {}, "cloudevents"), mcp_name="other"), (400, -32020)),
        ("no MCP credential -> Forbidden", dict(params=sub_params(GW_URL, {}, "cloudevents"), token=None), (403, -32024)),
        ("wrong MCP credential -> Forbidden", dict(params=sub_params(GW_URL, {}, "cloudevents"), token=secrets.token_urlsafe(32)), (403, -32024)),
        ("unknown profile -> InvalidParams, no fallback", dict(params=sub_params(GW_URL, {}, "kafka")), (200, -32602)),
        ("explicit profile null -> InvalidParams (not omitted)", dict(params=null_profile), (200, -32602)),
        ("delivery.mode push -> Unsupported", dict(params={**sub_params(ADAPTER_URL, {}, None, whsec), "delivery": {"mode": "push", "url": ADAPTER_URL, "secret": whsec}}), (200, -32026)),
        ("plaintext http URL -> InvalidParams", dict(params=sub_params("http://" + GW_HOST + "/", {}, "cloudevents")), (200, -32602)),
        ("arbitrary URL -> Forbidden (exact preconfigured targets only)", dict(params=sub_params("https://example.com/hook", {}, None, whsec)), (200, -32024)),
        ("cloudevents to a non-approved destination -> Forbidden", dict(params=sub_params(ADAPTER_URL, {}, "cloudevents")), (200, -32024)),
        ("cloudevents with delivery.secret -> InvalidParams", dict(params=sub_params(GW_URL, {}, "cloudevents", whsec)), (200, -32602)),
        ("Beta with short whsec -> InvalidParams", dict(params=sub_params(ADAPTER_URL, {}, None, "whsec_" + base64.b64encode(b"x" * 8).decode())), (200, -32602)),
        ("unknown severity -> InvalidParams", dict(params=sub_params(GW_URL, {"severity": "P9"}, "cloudevents")), (200, -32602)),
    ]
    for name, kw, (want_status, want_code) in cases:
        status, resp = rpc("events/subscribe", **kw)
        c.ok(name, (status, err_code(resp)) == (want_status, want_code), f"http={status} code={err_code(resp)}")
    _, resp = rpc("events/unsubscribe", {"name": "incident.created", "arguments": {}, "delivery": {"url": ADAPTER_URL}})
    c.ok("rejected subscribes created nothing (Beta key unsubscribe -> NotFound)", err_code(resp) == -32023)
    # Readiness canary: a legal business CloudEvent from a labelled canary source, published like any
    # producer (through the gateway with the producer bearer), until the ordinary monitor route works.
    prod = secret("gw-bearer-producer")
    canaries, statuses = [], []
    for i in range(20):
        cid = f"canary_{run}_{i}"
        canaries.append(cid)
        ev = ce_event(CANARY_SOURCE, cid, {"incidentId": f"CANARY-{i}", "title": "readiness canary", "severity": "P4"})
        statuses.append(gw_post(f"{run}-canary-{i}", json.dumps(ev).encode(),
                                {"Content-Type": CE_STRUCTURED, "Authorization": "Bearer " + prod}))
        if wait_until(lambda: mon_count(monitor(), CANARY_SOURCE, cid), timeout=5):
            break
    c.ok("readiness canary routed gateway -> broker -> trigger -> monitor",
         statuses[-1] == 202 and mon_count(monitor(), CANARY_SOURCE, canaries[-1]) == 1,
         f"attempts={len(canaries)} last_status={statuses[-1]}")
    save(run, {"canaries": canaries, "routing_type": routing_type})


def path1(c, run):
    whsec = secret("whsec")
    key = decode_whsec(whsec)
    status, resp = rpc("events/subscribe", sub_params(GW_URL, {"severity": "P1"}, None, whsec))
    c.ok("Beta (no profile) at direct target: challenge rejected by gateway auth -> CallbackEndpointError",
         err_code(resp) == -32027 and resp["error"].get("data", {}).get("reason") == "challenge_failed",
         f"code={err_code(resp)} data={resp.get('error', {}).get('data')}")
    frames = deliveries("beta-frames", {"secret": whsec, "subscriptionId": "sub_shape_probe"}) or []
    c.ok("probe set is exactly the four real Beta frame kinds", [f["kind"] for f in frames] == FRAME_KINDS,
         str([f["kind"] for f in frames]))
    probes = []
    bearer_mcp = secret("gw-bearer-mcp")
    for fr in frames:
        h = {k.lower(): v for k, v in fr["headers"].items()}
        sig_ok, why = sw_verify([key], h, fr["body"].encode())
        hdr_ok = (h.get("content-type") == "application/json" and h.get("x-mcp-subscription-id") == "sub_shape_probe"
                  and h.get("webhook-id", "").startswith("msg_"))
        pid = f"{run}-shape-{fr['kind']}"
        headers = dict(fr["headers"], Authorization="Bearer " + bearer_mcp)  # artificial: removes auth confound
        st = gw_post(pid, fr["body"].encode(), headers)
        c.ok(f"shape probe '{fr['kind']}': valid Beta signature + headers, sent with valid bearer -> 400",
             sig_ok and hdr_ok and st == 400, f"signature={why} headers={'ok' if hdr_ok else 'bad'} status={st}")
        probes.append({"probe": pid, "status": "400", "upstream": "400", "content_type": "application/json",
                       "caller": "mcp-server"})
    prod = secret("gw-bearer-producer")
    good = ce_event(PRODUCER_SOURCE, f"ord_{run}_structured", {"incidentId": "OPS-77", "severity": "P2", "title": "disk"})
    st = gw_post(f"{run}-ordinary-structured", json.dumps(good).encode(),
                 {"Content-Type": CE_STRUCTURED, "Authorization": "Bearer " + prod})
    c.ok("non-MCP producer: structured CE + valid bearer -> 202", st == 202, f"status={st}")
    probes.append({"probe": f"{run}-ordinary-structured", "status": "202", "upstream": "202",
                   "content_type": CE_STRUCTURED, "caller": "ordinary-producer"})
    binev = ce_event(PRODUCER_SOURCE, f"ord_{run}_binary", {"incidentId": "OPS-78", "severity": "P3", "title": "cpu"})
    st = gw_post(f"{run}-ordinary-binary", json.dumps(binev["data"]).encode(),
                 dict(ce_binary_headers(binev), Authorization="Bearer " + prod))
    c.ok("non-MCP producer: binary CE + valid bearer -> 202", st == 202, f"status={st}")
    probes.append({"probe": f"{run}-ordinary-binary", "status": "202", "upstream": "202",
                   "content_type": "application/json", "caller": "ordinary-producer"})
    bad_auth = [("no-auth", None), ("wrong-token", "Bearer " + secrets.token_urlsafe(32)),
                ("case-flipped-token", "Bearer " + prod.swapcase()), ("token-suffix", "Bearer " + prod + "x"),
                ("basic-scheme", "Basic " + prod)]
    for label, auth in bad_auth:
        ev = ce_event(PRODUCER_SOURCE, f"ord_{run}_{label}", {"incidentId": "OPS-0", "severity": "P1"})
        h = {"Content-Type": CE_STRUCTURED}
        if auth:
            h["Authorization"] = auth
        st = gw_post(f"{run}-auth-{label}", json.dumps(ev).encode(), h)
        c.ok(f"invalid auth ({label}) -> 401 before broker", st == 401, f"status={st}")
        probes.append({"probe": f"{run}-auth-{label}", "status": "401", "upstream": "", "content_type": CE_STRUCTURED,
                       "caller": ""})
    st = gw_post(f"{run}-options", b"", {"Authorization": "Bearer " + prod, "WebHook-Request-Origin": "demo.invalid"}, "OPTIONS")
    c.ok("OPTIONS is not relayed by the gateway (consent here is operator approval) -> 405", st == 405, f"status={st}")
    probes.append({"probe": f"{run}-options", "status": "405", "upstream": "", "content_type": "",
                   "caller": "ordinary-producer"})
    ok = wait_until(lambda: (lambda m: mon_count(m, PRODUCER_SOURCE, good["id"]) == 1 and
                             mon_count(m, PRODUCER_SOURCE, binev["id"]) == 1)(monitor()))
    c.ok("monitor received both ordinary producer events exactly once", bool(ok))
    m = monitor()
    rejected_ids = {f"ord_{run}_{label}" for label, _ in bad_auth}
    leaked = [e["id"] for e in m["events"] if e["id"] in rejected_ids]
    c.ok("no rejected-auth event reached the broker", not leaked, str(leaked))
    c.result = {"probes": probes, "expected_knative_parse_failures": len(frames), "error": resp.get("error")}


def path2(c, run):
    whsec = secret("whsec")
    key = decode_whsec(whsec)
    st0 = adapter_state()
    status, resp = rpc("events/subscribe", sub_params(ADAPTER_URL, {"severity": "P1"}, None, whsec))
    r = resp.get("result", {})
    c.ok("Beta subscribe via adapter: id/refreshBefore/cursor/truncated", r.get("resultType") == "complete" and
         r.get("id", "").startswith("sub_") and r.get("refreshBefore") and r.get("cursor") and r.get("truncated") is False,
         f"id={r.get('id')} refreshBefore={r.get('refreshBefore')}")
    sid = r.get("id")
    st1 = adapter_state()
    c.ok("adapter answered exactly one signed verification challenge (consumed, not routed)",
         st1["verified_challenges"] - st0["verified_challenges"] == 1)
    _, resp2 = rpc("events/subscribe", sub_params(ADAPTER_URL, {"severity": "P1"}, None, whsec, cursor=r.get("cursor")))
    r2 = resp2.get("result", {})
    c.ok("refresh is idempotent (same id and head cursor, untruncated, no new challenge, deliveryStatus)",
         r2.get("id") == sid and r2.get("cursor") == r.get("cursor") and r2.get("truncated") is False and
         "deliveryStatus" in r2 and adapter_state()["verified_challenges"] == st1["verified_challenges"])
    e1, e2 = f"evt_{run}_b1", f"evt_{run}_b2"
    data1 = {"incidentId": "INC-2001", "title": "API latency", "severity": "P1"}
    d1 = deliveries("upstream-incident", {"eventId": e1, **data1})
    c.ok("P1 occurrence delivered once to Beta subscription (2xx from adapter)", d1 and len(d1) == 1 and
         d1[0]["profile"] == "beta" and d1[0]["outcome"] == "acknowledged", json.dumps(d1))
    cur1 = (d1 or [{}])[0].get("cursor")
    ev1 = settle(c, "Beta event at client sink", lambda: sink_event(sid, e1))
    c.ok("after adapter+broker hop: same event id, subscription, cursor and data as the server sent",
         bool(ev1) and cur1 and ev1["cursor"] == cur1 and ev1["data"] == data1 and ev1["source"] == MCP_SOURCE,
         f"cursor={cur1}")
    d2 = deliveries("upstream-incident", {"eventId": e2, "incidentId": "INC-2002", "title": "minor", "severity": "P3"})
    c.ok("P3 occurrence filtered server-side (no delivery)", d2 == [])
    g = deliveries("gap", {"subscriptionId": sid})
    gcur = (g or [{}])[0].get("cursor")
    gap = settle(c, "Beta gap at client sink", lambda: sink_sub(sid).get("gaps"))
    c.ok("adapter gap: fresh cursor in data.cursor only",
         bool(gap) and gcur and gcur != cur1 and gap[0]["cursor"] == gcur and gap[0]["mcpcursor"] is None)
    t = deliveries("revoke", {"subscriptionId": sid})
    c.ok("gap and terminated control bodies delivered via adapter", g and t and g[0]["outcome"] == "acknowledged"
         and t[0]["outcome"] == "acknowledged")
    _, resp3 = rpc("events/subscribe", sub_params(ADAPTER_URL, {"severity": "P1"}, None, whsec))
    c.ok("refresh after termination -> Forbidden", err_code(resp3) == -32024)
    # Negative signature cases straight at the adapter (signatures never printed).
    body = json.dumps({"eventId": f"evt_{run}_forged", "name": "incident.created", "timestamp": "2026-01-01T00:00:00Z",
                       "data": {"incidentId": "INC-666", "severity": "P1"}, "cursor": None}).encode()

    def post(hdr_key, ts, payload, mutate=None, kind=None):
        mid = new_webhook_id(kind)
        h = {"Content-Type": "application/json", "webhook-id": mid, "webhook-timestamp": str(ts),
             "webhook-signature": sw_sign(hdr_key, mid, str(ts), payload), "X-MCP-Subscription-Id": sid}
        return https(ADAPTER_HOST, "POST", "/hooks/demo-client", h, mutate(payload) if mutate else payload)[0]
    now = int(time.time())
    c.ok("tampered body -> 401", post(key, now, body, lambda b: b.replace(b"INC-666", b"INC-667")) == 401)
    c.ok("timestamp older than 300s -> 401", post(key, now - 400, body) == 401)
    c.ok("signature from a different secret -> 401", post(secrets.token_bytes(32), now, body) == 401)
    ver = json.dumps({"type": "verification", "challenge": "nonce-not-echoed"}).encode()
    c.ok("verification with bad signature -> 401 (no echo)", post(secrets.token_bytes(32), now, ver, kind="verification") == 401)
    st2 = adapter_state()
    fwd = {k: st2["forwarded"][k] - st0["forwarded"][k] for k in st2["forwarded"]}
    c.ok("adapter forwarded exactly event=1 gap=1 terminated=1 via the gateway; rejected 4; no forward errors",
         fwd == {"event": 1, "gap": 1, "terminated": 1} and st2["forward_errors"] == st0["forward_errors"]
         and sum(st2["rejected"].values()) - sum(st0["rejected"].values()) == 4, json.dumps(st2))
    s = settle(c, "Beta terminated at client sink", lambda: (lambda x: x if x.get("terminated") else None)(sink_sub(sid)))
    c.ok("client sink (via adapter+gateway+broker): P1 only, gap cursor persisted, terminated -32024",
         bool(s) and [e["id"] for e in s["events"]] == [e1] and s["cursor"] == gcur and
         s["terminated"]["error"]["code"] == -32024, json.dumps(s))
    m = settle(c, "adapter-mapped event at monitor", lambda: (lambda x: x if mon_count(x, MCP_SOURCE, e1) else None)(monitor()))
    c.ok("monitor saw the adapter-mapped occurrence once (INC-2001/P1); P3 never",
         bool(m) and mon_count(m, MCP_SOURCE, e1) == 1 and mon_count(m, MCP_SOURCE, e2) == 0 and
         mon_rec(m, MCP_SOURCE, e1)["incident"] == {"incidentId": "INC-2001", "severity": "P1"})
    save(run, {"beta_sub": sid})
    c.result = {"expected_adapter_forwards": sum(fwd.values()), "adapter": st2,
                "event": next(d["body"] for d in delivery_log() if d.get("eventId") == e1)}


def path3(c, run):
    try:
        socket.create_connection((ADAPTER_HOST, 443), timeout=3).close()
        c.ok("Beta adapter is gone (no connection)", False)
    except OSError as exc:
        c.ok("Beta adapter is gone (no connection)", True, type(exc).__name__)
    request = sub_params(GW_URL, {"severity": "P1"}, "cloudevents")
    _, ra = rpc("events/subscribe", request)
    unfiltered = sub_params(GW_URL, {}, "cloudevents")
    _, rb = rpc("events/subscribe", unfiltered)
    a, b = ra.get("result", {}), rb.get("result", {})
    sa, sb = a.get("id"), b.get("id")
    c.ok("two overlapping cloudevents subscriptions (no challenge POST), distinct opaque head cursors",
         sa and sb and sa != sb and a.get("truncated") is False and a.get("cursor") and b.get("cursor")
         and a["cursor"] != b["cursor"], f"A={sa} B={sb}")
    _, ra2 = rpc("events/subscribe", sub_params(GW_URL, {"severity": "P1"}, "cloudevents", cursor=a.get("cursor")))
    r2 = ra2.get("result", {})
    c.ok("refresh A with its head cursor: same id and cursor, untruncated",
         r2.get("id") == sa and r2.get("cursor") == a.get("cursor") and r2.get("truncated") is False)
    _, ra3 = rpc("events/subscribe", sub_params(GW_URL, {"severity": "P1"}, "cloudevents", cursor=b.get("cursor")))
    c.ok("refresh A with B's cursor -> truncated (cursors are subscription-bound)",
         ra3.get("result", {}).get("truncated") is True and ra3.get("result", {}).get("cursor") == a.get("cursor"))
    n1, n2, n3 = (f"evt_{run}_n{i}" for i in (1, 2, 3))
    d1 = deliveries("upstream-incident", {"eventId": n1, **INC_1234})
    c.ok("INC-1234 (P1) -> 2 direct CE POSTs, each 202 accepted", d1 and sorted(x["subscriptionId"] for x in d1) == sorted([sa, sb])
         and all(x["profile"] == "cloudevents" and x["statuses"] == [202] and x["outcome"] == "accepted" for x in d1), json.dumps(d1))
    sent1 = {x["subscriptionId"]: x["cursor"] for x in d1 or []}
    got = settle(c, "INC-1234 at client sink for A and B",
                 lambda: (lambda ea, eb: (ea, eb) if ea and eb else None)(sink_event(sa, n1), sink_event(sb, n1)))
    ea, eb = got or (None, None)
    c.ok("INC-1234 at client sink: same source+id for A and B, TWO DISTINCT mcpcursors",
         bool(got) and ea["source"] == eb["source"] == MCP_SOURCE and ea["cursor"] != eb["cursor"],
         f"A={ea and ea['cursor']} B={eb and eb['cursor']}")
    c.ok("INC-1234 cross-hop: event id, mcpsubscriptionid, mcpcursor and data equal what the server sent",
         bool(got) and ea["cursor"] == sent1.get(sa) and eb["cursor"] == sent1.get(sb) and ea["data"] == INC_1234
         and eb["data"] == INC_1234)
    m = settle(c, "INC-1234 twice at monitor", lambda: (lambda x: x if mon_count(x, MCP_SOURCE, n1) == 2 else None)(monitor()))
    c.ok("monitor: same (source,id) for INC-1234 arrives twice (two subscriptions), shows INC-1234/P1",
         bool(m) and mon_rec(m, MCP_SOURCE, n1)["incident"] == {"incidentId": "INC-1234", "severity": "P1"})
    d2 = deliveries("upstream-incident", {"eventId": n2, "incidentId": "INC-1235", "title": "slow page", "severity": "P3"})
    c.ok("INC-1235 (P3) -> only the unfiltered subscription", d2 and [x["subscriptionId"] for x in d2] == [sb])
    cur_b2 = (d2 or [{}])[0].get("cursor")
    settle(c, "INC-1235 at client sink for B", lambda: sink_event(sb, n2))
    _, ra4 = rpc("events/subscribe", sub_params(GW_URL, {"severity": "P1"}, "cloudevents", cursor=sent1.get(sa)))
    r4 = ra4.get("result", {})
    c.ok("refresh A with its INC-1234 cursor after filtered INC-1235: same id, untruncated, new quiet watermark",
         sent1.get(sa) and r4.get("id") == sa and r4.get("truncated") is False and r4.get("cursor")
         and r4["cursor"] not in (sent1.get(sa), a.get("cursor")), f"cursor={r4.get('cursor')}")
    st_bad, _ = fixture("redeliver", {"subscriptionId": sa, "eventId": n2})
    c.ok("fixture refuses to 'redeliver' INC-1235 to A (never delivered to A)", st_bad == 400, f"http={st_bad}")
    d3 = deliveries("redeliver", {"subscriptionId": sb, "eventId": n2})
    c.ok("at-least-once duplicate of INC-1235 to B re-POSTed with its original cursor",
         d3 and d3[0]["statuses"] == [202] and cur_b2 and d3[0]["cursor"] == cur_b2)
    dup = settle(c, "duplicate at client sink", lambda: sink_sub(sb).get("duplicates"))
    sb_now = sink_sub(sb)
    c.ok("active duplicate harmless: ignored by id, same cursor, B's stored cursor unchanged",
         bool(dup) and len(dup) == 1 and dup[0]["id"] == n2 and dup[0]["cursor"] == cur_b2 and
         sb_now.get("cursor") == cur_b2 and [e["id"] for e in sb_now.get("events", [])] == [n1, n2])
    g = deliveries("gap", {"subscriptionId": sb})
    gcur = (g or [{}])[0].get("cursor")
    gap = settle(c, "gap at client sink for B", lambda: sink_sub(sb).get("gaps"))
    c.ok("gap (B): fresh cursor in data.cursor only; sink stored it",
         bool(gap) and gcur and gcur != cur_b2 and gap[0]["cursor"] == gcur and gap[0]["mcpcursor"] is None
         and sink_sub(sb).get("cursor") == gcur, f"previous={cur_b2} gap={gcur}")
    _, rbr = rpc("events/subscribe", sub_params(GW_URL, {}, "cloudevents", cursor=gcur))
    rr = rbr.get("result", {})
    c.ok("refresh B with the gap cursor: same id, same untruncated cursor",
         rr.get("id") == sb and rr.get("cursor") == gcur and rr.get("truncated") is False)
    t = deliveries("revoke", {"subscriptionId": sa})
    c.ok("gap (B) and terminated (A) sent as CloudEvents to the same endpoint, distinct control ids",
         g and t and g[0]["statuses"] == [202] and t[0]["statuses"] == [202] and g[0]["messageId"] != t[0]["messageId"])
    settle(c, "terminated at client sink for A", lambda: sink_sub(sa).get("terminated"))
    _, rr = rpc("events/subscribe", sub_params(GW_URL, {"severity": "P1"}, "cloudevents"))
    c.ok("refresh of terminated subscription -> Forbidden", err_code(rr) == -32024)
    _, ru = rpc("events/unsubscribe", {"name": "incident.created", "arguments": {}, "delivery": {"url": GW_URL, "profile": "cloudevents"}})
    _, ru2 = rpc("events/unsubscribe", {"name": "incident.created", "arguments": {}, "delivery": {"url": GW_URL, "profile": "cloudevents"}})
    c.ok("unsubscribe B -> complete then NotFound", ru.get("result") == {"resultType": "complete"} and err_code(ru2) == -32023)
    d4 = deliveries("upstream-incident", {"eventId": n3, "incidentId": "INC-1236", "title": "after", "severity": "P1"})
    c.ok("after terminate+unsubscribe: no deliveries", d4 == [])
    A, B = sink_sub(sa), sink_sub(sb)
    c.ok("client sink A: INC-1234 only, terminated Forbidden",
         [e["data"].get("incidentId") for e in A.get("events", [])] == ["INC-1234"] and
         (A.get("terminated") or {}).get("error", {}).get("code") == -32024, json.dumps(A))
    c.ok("client sink B: INC-1234 + INC-1235 once each, 1 duplicate ignored, cursor = gap cursor",
         [e["data"].get("incidentId") for e in B.get("events", [])] == ["INC-1234", "INC-1235"] and
         len(B.get("duplicates", [])) == 1 and B.get("cursor") == gcur, json.dumps(B))
    m = settle(c, "INC-1235 delivery + duplicate at monitor",
               lambda: (lambda x: x if mon_count(x, MCP_SOURCE, n2) == 2 else None)(monitor()))
    c.ok("monitor: INC-1235 counted twice (delivery + duplicate); post-unsubscribe event absent",
         bool(m) and mon_count(m, MCP_SOURCE, n2) == 2 and mon_count(m, MCP_SOURCE, n3) == 0)
    c.ok("state stable over settle window", stable(lambda: (monitor()["total"], sink()["total"])))
    bodies = [d["body"] for d in delivery_log() if d["profile"] == "cloudevents"]
    events = [ev for ev in bodies if ev["type"] not in (CE_GAP_TYPE, CE_TERMINATED_TYPE)]
    routing_type = load(run)["routing_type"]
    c.ok("all emitted occurrence types match discovery", len(events) == 4 and all(
        ev["type"] == routing_type for ev in events))
    notices = [ev for ev in bodies if ev["type"] in (CE_GAP_TYPE, CE_TERMINATED_TYPE)]
    c.ok("both serialized notices omit mcpcursor and reach the intended subscription",
         len(notices) == 2 and all("mcpcursor" not in ev for ev in notices)
         and any(ev["type"] == CE_GAP_TYPE and ev["mcpsubscriptionid"] == sb and ev["id"] == gap[0]["id"]
                 and ev["data"]["cursor"] == gcur for ev in notices)
         and any(ev["type"] == CE_TERMINATED_TYPE and ev["mcpsubscriptionid"] == sa
                 and ev["id"] == A["terminated"]["id"] for ev in notices))
    save(run, {"ce_subs": {sa: request["arguments"], sb: unfiltered["arguments"]}})
    c.result = {"expected_ce_posts": sum(len(x or []) for x in (d1, d2, d3, g, t)),
                "request": request, "subscription": a,
                "event": next(ev for ev in events if ev["mcpsubscriptionid"] == sa), "notices": notices}


def final(c, run):
    saved = load(run)
    c.ok("state stable before reconciliation", stable(lambda: (monitor()["total"], sink()["total"])))
    m, s = monitor(), sink()
    canaries = saved.get("canaries", [])
    expected = {(PRODUCER_SOURCE, f"ord_{run}_structured"): 1, (PRODUCER_SOURCE, f"ord_{run}_binary"): 1,
                (MCP_SOURCE, f"evt_{run}_b1"): 1, (MCP_SOURCE, f"evt_{run}_n1"): 2, (MCP_SOURCE, f"evt_{run}_n2"): 2}
    business = {(e["source"], e["id"]): e["count"] for e in m["events"] if e["source"] != CANARY_SOURCE}
    canary = {e["id"]: e["count"] for e in m["events"] if e["source"] == CANARY_SOURCE}
    c.ok("monitor: exact per-(source,id) counts for business events (canaries excluded), no parse errors",
         business == expected and m["parse_errors"] == 0,
         f"missing/extra={sorted(set(business) ^ set(expected))}")
    c.ok("monitor: canaries are only labelled readiness ids, each at most once, last one delivered",
         set(canary) <= set(canaries) and all(v == 1 for v in canary.values()) and canary.get(canaries[-1] if canaries else "") == 1,
         f"canaries_seen={len(canary)}")
    c.ok("monitor: total requests equal aggregated counts", m["total"] == sum(e["count"] for e in m["events"]))
    types = {t for e in m["events"] for t in e["types"]}
    c.ok("monitor: control events excluded by the router (business type only)", types == {BUSINESS}, str(types))
    rec = {(e["source"], e["id"]): e.get("incident") for e in m["events"]}
    c.ok("monitor shows business data: INC-1234/P1 (MCP) and OPS-77/P2 (ordinary producer)",
         rec.get((MCP_SOURCE, f"evt_{run}_n1")) == {"incidentId": "INC-1234", "severity": "P1"} and
         rec.get((PRODUCER_SOURCE, f"ord_{run}_structured")) == {"incidentId": "OPS-77", "severity": "P2"})
    subs = set(s["subscriptions"])
    want = {saved.get("beta_sub"), *saved.get("ce_subs", [])}
    c.ok("client sink: exactly the three demo subscriptions, nothing unexpected", subs == want and not s["unexpected"],
         f"unexpected={s['unexpected']}")
    c.ok("client sink: 9 deliveries total = 5 business (incl. 1 duplicate) + 4 controls",
         (s["total"], s["business"], s["controls"]) == (9, 5, 4), f"total={s['total']} business={s['business']} controls={s['controls']}")
    srcs = {x for v in s["subscriptions"].values() for x in v["sources"]}
    c.ok("client sink: only the MCP tenant source (no producer/canary)", srcs == {MCP_SOURCE}, str(srcs))
    c.ok("client sink: Knative-forwarded events carry knativearrivaltime + mcp extensions",
         {"knativearrivaltime", "mcpsubscriptionid", "mcpcursor"} <= set(s["extensions"]), f"modes={s['modes']}")
    ds = delivery_log()
    gw_beta = [d for d in ds if d["profile"] == "beta" and d["kind"] == "verification" and d["outcome"] == "challenge_failed"]
    c.ok("server log: one Beta verification failed at the direct target; no other failures",
         len(ds) > 0 and len(gw_beta) == 1 and
         all(d["outcome"] in ("verified", "accepted", "acknowledged") for d in ds if d not in gw_beta))
    c.ok("controls types observed by client sink", any(v["gaps"] for v in s["subscriptions"].values()) and
         sum(1 for v in s["subscriptions"].values() if v["terminated"]) == 2, f"{CE_GAP_TYPE},{CE_TERMINATED_TYPE}")
    c.result.update(monitor=[e for e in m["events"] if e["source"] != CANARY_SOURCE], sink=s,
                    native=saved["ce_subs"])
    print("ROUTING SUMMARY (ordinary monitor, Trigger type=com.example.incident.created)")
    for (src, eid), n in sorted(business.items(), key=lambda kv: kv[0][1]):
        inc = rec.get((src, eid)) or {}
        print(f"  {n}x {eid:<28} {inc.get('incidentId')}/{inc.get('severity')}  source={src}")
    print(f"  canaries: {len(canary)} labelled readiness event(s) from {CANARY_SOURCE}")
    print("ROUTING SUMMARY (MCP client sink, Trigger source=<MCP tenant source>)")
    for sid, v in s["subscriptions"].items():
        print(f"  {sid}: work={[e['data'].get('incidentId') for e in v['events']]} duplicates_ignored="
              f"{len(v['duplicates'])} gaps={len(v['gaps'])} terminated={bool(v['terminated'])}")


def main():
    step, run = sys.argv[1], sys.argv[2]
    c = Checks(step)
    try:
        {"preflight": preflight, "path1": path1, "path2": path2, "path3": path3, "final": final}[step](c, run)
    except Exception as exc:  # noqa: BLE001 - always end with a RESULT line the driver can judge
        c.ok(f"step completed without error ({type(exc).__name__})", False)   # type only: text may echo input
    c.finish()


if __name__ == "__main__":
    main()
