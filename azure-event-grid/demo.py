"""Publish MCP events directly to a temporary Azure Event Grid namespace."""
import base64
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from resources import Trial, az

# Use the same server, HTTP transport and consumer as the Knative experiment.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "knative" / "app"))
import client_sink
from common import (CE_GAP_TYPE, CE_STRUCTURED, CE_TERMINATED_TYPE, EXT_ID, PROTOCOL_VERSION,
                    QuietServer, canonical_json, new_webhook_id, now_iso, sw_sign, sw_verify)
from mcp_server import EventsServer, https_transport, make_handler
from event_grid import EventGrid, require

SOURCE = "https://mcp.example.com/tenants/acme"
TYPE = "com.example.incident.created"
NAME = "incident.created"


def loopback_tls():
    openssl = os.environ.get("OPENSSL", "openssl")
    with tempfile.TemporaryDirectory() as directory:
        cert, key = Path(directory) / "local.crt", Path(directory) / "local.key"
        try:
            subprocess.run([openssl, "req", "-new", "-x509", "-newkey", "ec",
                            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj",
                            "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True, timeout=30)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            return ctx, https_transport(cert)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("Cannot create the loopback certificate. Set OPENSSL to OpenSSL 3 or 4") from exc


@contextmanager
def mcp(grid, ctx, send):
    api_key = secrets.token_urlsafe(32)
    principal = "acme/demo-client"
    config = {
        "apiTokens": {hashlib.sha256(api_key.encode()).hexdigest(): {"principal": principal, "tenant": "acme"}},
        "fixtureTokenSha256": hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
        "betaTargets": [grid.url],
        "cloudevents": [{"principal": principal, "url": grid.url, "consent": "operator", "bearer": grid.token}],
        "sourceBase": "https://mcp.example.com",
    }
    server = EventsServer(config, grid.observe)
    with QuietServer(("127.0.0.1", 0), make_handler(server, config)) as httpd:
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        def rpc(method, params=None, expected_error=None):
            params = dict(params or {})
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                               "io.modelcontextprotocol/clientCapabilities": {"extensions": {EXT_ID: {}}}}
            headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                       "Authorization": "Bearer " + api_key, "MCP-Protocol-Version": PROTOCOL_VERSION,
                       "Mcp-Method": method}
            if "name" in params:
                headers["Mcp-Name"] = params["name"]
            request = {"jsonrpc": "2.0", "id": secrets.token_hex(4), "method": method, "params": params}
            code, _, body = send("POST", f"https://127.0.0.1:{httpd.server_port}/mcp", headers,
                                 canonical_json(request).encode(), timeout=40)
            reply = json.loads(body)
            require(code == 200 and reply["id"] == request["id"], f"{method}: invalid response")
            require(reply.get("error", {}).get("code") == expected_error, f"{method}: unexpected RPC result")
            return reply.get("error") if expected_error else reply["result"]

        try:
            yield server, rpc
        finally:
            httpd.shutdown()
            thread.join()


def event(name, source=SOURCE):
    return {"specversion": "1.0", "type": TYPE, "source": source, "id": name, "time": now_iso(),
            "datacontenttype": "application/json", "data": {"incidentId": name, "severity": "P1"}}


def probes(grid):
    print("1. Check the two filters and preserve empty vs absent cursors", flush=True)
    empty = dict(event("empty"), mcpsubscriptionid="sub_empty", mcpcursor="")
    omitted = dict(event("absent"), mcpsubscriptionid="sub_absent")
    ordinary = event("ordinary", "https://alerts.example.org/pager")
    grid.ready(empty)
    for body in (omitted, ordinary):
        require(grid.probe(canonical_json(body).encode()) == 200, "Probe publish failed")
    grid.capture([empty, omitted, ordinary], [empty, omitted])


def comparison(grid, server, rpc):
    print("2. Separate authorization from message format", flush=True)
    key = secrets.token_bytes(32)
    secret = "whsec_" + base64.b64encode(key).decode()
    default = {"mode": "webhook", "url": grid.url, "secret": secret}
    error = rpc("events/subscribe", {"name": NAME, "arguments": {"severity": "P1"}, "delivery": default},
                expected_error=-32027)
    require(error["data"]["reason"] == "challenge_failed" and grid.posts == [(401, None)],
            "Expected the default signed challenge to fail at Event Grid with 401")
    print("  Default signed challenge without bearer: 401")
    for frame in server.beta_frames(secret, "sub_probe"):
        code = grid.probe(frame["body"].encode(), frame["headers"])
        print(f"  Signed MCP {frame['kind']} with bearer: {code}")
        require(code == 400, "Unexpected authorized default-format response")

    sample = dict(event("signed"), mcpsubscriptionid="sub_signed", mcpcursor="cursor_example")
    body = canonical_json(sample).encode()
    msg_id, stamp = new_webhook_id(), str(int(time.time()))
    headers = {"Content-Type": CE_STRUCTURED, "webhook-id": msg_id, "webhook-timestamp": stamp,
               "webhook-signature": sw_sign(key, msg_id, stamp, body),
               "X-MCP-Subscription-Id": sample["mcpsubscriptionid"]}
    require(sw_verify([key], headers, body)[0], "Local signature verification failed")
    codes = [grid.probe(body, headers, authorized=enabled) for enabled in (False, True)]
    print(f"  Identical signed CloudEvent without / with bearer: {codes[0]} / {codes[1]}")
    require(codes == [401, 200], "Unexpected signed CloudEvent comparison")
    grid.capture([sample], [sample])


def subscription(grid, args, cursor=None):
    return {"name": NAME, "arguments": args, "cursor": cursor,
            "delivery": {"mode": "webhook", "url": grid.url, "profile": "cloudevents"}}


def cancel(grid, rpc, args):
    rpc("events/unsubscribe", {"name": NAME, "arguments": args,
                               "delivery": {"url": grid.url, "profile": "cloudevents"}})


def check_attempts(deliveries, expected):
    # A timed-out POST may still have reached the broker. Count sender attempts, not just responses.
    attempts = sum(d["attempts"] for d in deliveries)
    require(len(deliveries) == expected and attempts == expected
            and all(d["attempts"] == 1 and d["statuses"] == [200] for d in deliveries),
            f"Expected {expected} deliveries with one successful attempt each; "
            f"observed {len(deliveries)} deliveries and {attempts} attempts")


def scenario(grid, server, rpc):
    print("3. P1 and all-incidents subscriptions, repeat, gap and termination", flush=True)
    base = len(grid.posts)
    p1 = subscription(grid, {"severity": "P1"})
    a = rpc("events/subscribe", p1)["id"]
    b = rpc("events/subscribe", subscription(grid, {}))["id"]
    require(a != b, "Subscriptions must be distinct")
    start = len(server.deliveries)
    server.emit("evt_p1", NAME, {"incidentId": "INC-1234", "severity": "P1", "title": "Database pool exhausted"})
    server.emit("evt_p3", NAME, {"incidentId": "INC-1235", "severity": "P3", "title": "Slow page"})
    server.redeliver(b, "evt_p3")
    server.gap(b)
    server.revoke(a)
    check_attempts(server.deliveries[start:], 6)
    posts = grid.posts[base:]
    require([code for code, _ in posts] == [200] * 6, "Expected six successful direct publishes")
    sent = [body for _, body in posts]
    first, second, third, repeat, gap, end = sent
    require(all(e["source"] == SOURCE and e["type"] == TYPE for e in sent[:4]), "Incident source/type changed")
    require(first["id"] == second["id"] == "evt_p1" and first["mcpcursor"] != second["mcpcursor"]
            and {first["mcpsubscriptionid"], second["mcpsubscriptionid"]} == {a, b}, "P1 overlap lost")
    require(third == repeat and third["id"] == "evt_p3" and third["mcpsubscriptionid"] == b,
            "P3 repeat changed or delivered to wrong subscription")
    require(gap["type"] == CE_GAP_TYPE and gap["mcpsubscriptionid"] == b and "mcpcursor" not in gap
            and end["type"] == CE_TERMINATED_TYPE and end["mcpsubscriptionid"] == a
            and end["data"]["error"]["code"] == -32024 and "mcpcursor" not in end, "Incorrect notices")
    print("  6 direct POSTs returned 200. Leaving both queues unread for 15 seconds...", flush=True)
    time.sleep(15)
    received = grid.capture(sent[:4], sent)
    # Inspect the captured batch by phase, not arrival order. Azure does not guarantee ordering.
    for item in sorted(received, key=lambda e: e["type"] != TYPE):
        client_sink.handle(item)
    left, right = client_sink.sub_state(a), client_sink.sub_state(b)
    require(not client_sink.STATE["unexpected"] and left["status"] == "terminated"
            and [e["id"] for e in left["events"]] == ["evt_p1"]
            and sorted(e["id"] for e in right["events"]) == ["evt_p1", "evt_p3"]
            and [e["id"] for e in right["duplicates"]] == ["evt_p3"], "Incorrect client processing")
    require(right["cursor"] == gap["data"]["cursor"], "Gap bookmark lost")
    refreshed = rpc("events/subscribe", subscription(grid, {}, right["cursor"]))
    require(refreshed["id"] == b and refreshed["cursor"] == right["cursor"] and not refreshed["truncated"],
            "Could not refresh with the received gap cursor")
    cancel(grid, rpc, {})
    print("  Both P1 deliveries processed; P3 duplicate ignored. P1 terminated; gap cursor refreshed.")


def redelivery(grid, server, rpc):
    print("4. One POST, two receives: withhold the client acknowledgement", flush=True)
    args = {"severity": "P2"}
    sid = rpc("events/subscribe", subscription(grid, args))["id"]
    base = len(grid.posts)
    deliveries = server.emit("evt_lock", NAME, {"incidentId": "INC-1237", "severity": "P2"})
    check_attempts(deliveries, 1)
    require(len(grid.posts) == base + 1 and grid.posts[-1][0] == 200, "Expected one accepted POST")
    expected = [grid.posts[-1][1]]
    monitor = grid.receive("monitor", expected, settle=False)
    grid.acknowledge("monitor", monitor)
    first = grid.receive("client", expected, settle=False)
    client_sink.handle(first[0]["event"])
    print("  Monitor acknowledged. Waiting 65 seconds for the 60-second client lock to expire...", flush=True)
    time.sleep(65)
    second = grid.receive("client", expected, settle=False, wait=60)
    before, after = first[0]["brokerProperties"], second[0]["brokerProperties"]
    require(before["deliveryCount"] == 1 and after["deliveryCount"] == 2
            and before["lockToken"] != after["lockToken"], "Expected a new lock and delivery count 2")
    client_sink.handle(second[0]["event"])
    state = client_sink.sub_state(sid)
    require(len(state["events"]) == len(state["duplicates"]) == 1 and len(grid.posts) == base + 1,
            "Repeated work or multiple publishes")
    grid.acknowledge("client", second)
    grid.capture([], [])
    cancel(grid, rpc, args)
    print(f"  Delivery count {before['deliveryCount']} -> {after['deliveryCount']}; client processed once. "
          "Neither queue returned another event.")


def run(grid, ctx, send):
    with mcp(grid, ctx, send) as (server, rpc):
        capability = rpc("server/discover")["capabilities"]["extensions"][EXT_ID]
        descriptor = next(e for e in rpc("events/list")["events"] if e["name"] == NAME)
        require("cloudevents" in capability["webhookProfiles"] and "webhook" in descriptor["delivery"]
                and descriptor.get("cloudEventsType", NAME) == TYPE, "Discovery and routing disagree")
        probes(grid)
        comparison(grid, server, rpc)
        scenario(grid, server, rpc)
        redelivery(grid, server, rpc)
        require(not server.subs, "Subscription still active")


def main(command):
    os.umask(0o077)
    if command in ("status", "down"):
        trial = Trial.load()
        if trial is None:
            print("No recorded Azure trial.")
        elif command == "down":
            trial.down()
        else:
            print(trial.group, trial.status() if trial.exists() else "absent")
        return
    if command != "demo":
        raise SystemExit("Usage: python3 demo.py demo|status|down")
    location = os.environ.get("LOCATION", "westus2")
    require(re.fullmatch("[a-z][a-z0-9]+", location), "Use an Azure region identifier, e.g. westus2")
    require(shutil.which("az"), "Azure CLI (az) not found on PATH")
    ctx, send = loopback_tls()
    az("bicep", "build", "--file", "main.bicep", "--stdout")
    trial = Trial.reserve()
    try:
        host = trial.deploy(location)
        run(EventGrid(host, trial.token()), ctx, send)
    finally:
        trial.down()
    print("PASS: Azure Event Grid experiment and cleanup complete.")


if __name__ == "__main__":
    try:
        main(sys.argv[1] if len(sys.argv) == 2 else "")
    except KeyboardInterrupt:
        sys.exit("Interrupted. Check make status and use make down if needed.")
    except RuntimeError as exc:
        sys.exit(f"ERROR: {exc}. Check make status and use make down if needed.")
    except (OSError, ValueError, KeyError, http.client.HTTPException, subprocess.SubprocessError) as exc:
        sys.exit(f"ERROR: {type(exc).__name__}. Check prerequisites, make status and make down.")
