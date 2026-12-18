"""MCP-aware client sink behind a Knative Trigger (the consuming side of the demo MCP client).

Routes by the `mcpsubscriptionid` extension, deduplicates per subscription by (source, id),
keeps an opaque per-subscription cursor (stored only after the event was handled; never
parsed or compared for order), and applies gap/terminated control events. Accepts binary or
structured mode and any extra extensions (e.g. Knative's knativearrivaltime).
"""
import threading

from common import CE_GAP_TYPE, CE_TERMINATED_TYPE, JsonHandler, ce_from_http, log, serve

BUSINESS_TYPE = "com.example.incident.created"
LOCK = threading.Lock()
STATE = {"total": 0, "business": 0, "controls": 0, "unexpected": [], "modes": [], "extensions": [],
         "subscriptions": {}}
CORE = {"specversion", "id", "source", "type", "time", "datacontenttype", "dataschema", "subject", "data"}


def sub_state(sid):
    return STATE["subscriptions"].setdefault(sid, {
        "status": "active", "events": [], "duplicates": [], "cursor": None,
        "gaps": [], "terminated": None, "sources": []})


def handle(ev):
    t = ev.get("type")
    if t == BUSINESS_TYPE:
        STATE["business"] += 1
    elif t in (CE_GAP_TYPE, CE_TERMINATED_TYPE):
        STATE["controls"] += 1
    sid = ev.get("mcpsubscriptionid")
    if not sid:
        STATE["unexpected"].append({"id": ev.get("id"), "type": t, "why": "no mcpsubscriptionid"})
        return
    s = sub_state(sid)
    if ev.get("source") not in s["sources"]:
        s["sources"].append(ev.get("source"))
    identity = {"source": ev["source"], "id": ev["id"]}
    seen = s["events"] + s["gaps"] + ([s["terminated"]] if s["terminated"] else [])
    if any((e["source"], e["id"]) == (ev["source"], ev["id"]) for e in seen):
        # no duplicate work within a subscription; the stored cursor is left untouched
        s["duplicates"].append({**identity, "cursor": ev.get("mcpcursor")})
        return
    if s["status"] == "terminated":
        STATE["unexpected"].append({"id": ev.get("id"), "type": t, "why": "after terminated"})
        return
    data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if t == BUSINESS_TYPE:
        s["events"].append({**identity, "cursor": ev.get("mcpcursor"), "data": data})
        if ev.get("mcpcursor") is not None:
            s["cursor"] = ev["mcpcursor"]   # stored only after handling
    elif t == CE_GAP_TYPE:
        s["gaps"].append({**identity, "cursor": data.get("cursor"), "mcpcursor": ev.get("mcpcursor")})
        s["cursor"] = data.get("cursor")    # treat as truncated: persist the fresh cursor
    elif t == CE_TERMINATED_TYPE:
        s["terminated"] = {**identity, "error": data.get("error")}
        s["status"] = "terminated"
    else:
        STATE["unexpected"].append({"id": ev.get("id"), "type": t, "why": "unknown type"})


class Handler(JsonHandler):
    component = "client-sink"

    def do_GET(self):
        if self.path == "/healthz":
            return self.send_empty(200)
        if self.path == "/state":
            with LOCK:
                return self.send_json(200, STATE)
        self.send_empty(404)

    def do_POST(self):
        body = self.read_body()
        try:
            mode, ev = ce_from_http(self.lower_headers(), body)
        except ValueError:
            with LOCK:
                STATE["total"] += 1
                STATE["unexpected"].append({"why": "not a CloudEvent"})
            return self.send_empty(400)
        with LOCK:
            STATE["total"] += 1
            if mode not in STATE["modes"]:
                STATE["modes"].append(mode)
            STATE["extensions"] = sorted(set(STATE["extensions"]) | (set(ev) - CORE))
            handle(ev)
        log("client-sink", "received", mode=mode, type=ev.get("type"), id=ev.get("id"),
            sub=ev.get("mcpsubscriptionid"))
        self.send_empty(200)


if __name__ == "__main__":
    serve(Handler, 8080)
