"""Ordinary (non-MCP) CloudEvents consumer behind a Knative Trigger.

Knows only CloudEvents and the business event type (no MCP attributes are read). It counts
every request it receives (including unexpected ones), aggregates by CloudEvents identity
(source, id) and shows the business fields it would act on (incidentId, severity).
"""
import threading

from common import JsonHandler, ce_from_http, log, serve

CORE = {"specversion", "id", "source", "type", "time", "datacontenttype", "dataschema", "subject", "data"}
LOCK = threading.Lock()
STATE = {"total": 0, "parse_errors": 0, "events": {}}


class Handler(JsonHandler):
    component = "monitor"

    def do_GET(self):
        if self.path == "/healthz":
            return self.send_empty(200)
        if self.path == "/state":
            with LOCK:
                return self.send_json(200, {"total": STATE["total"], "parse_errors": STATE["parse_errors"],
                                            "events": list(STATE["events"].values())})
        self.send_empty(404)

    def do_POST(self):
        body = self.read_body()
        with LOCK:
            STATE["total"] += 1
        try:
            mode, ev = ce_from_http(self.lower_headers(), body)
        except ValueError:
            with LOCK:
                STATE["parse_errors"] += 1
            return self.send_empty(400)
        key = f"{ev.get('source')}|{ev.get('id')}"
        with LOCK:
            rec = STATE["events"].setdefault(key, {"source": ev.get("source"), "id": ev.get("id"), "count": 0,
                                                   "types": [], "modes": [], "extensions": []})
            rec["count"] += 1
            for field, value in (("types", ev.get("type")), ("modes", mode)):
                if value not in rec[field]:
                    rec[field].append(value)
            rec["extensions"] = sorted(set(rec["extensions"]) | (set(ev) - CORE))
            data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
            rec["incident"] = {k: data.get(k) for k in ("incidentId", "severity")}
        log("monitor", "received", mode=mode, type=ev.get("type"), id=ev.get("id"),
            incident=rec["incident"].get("incidentId"), severity=rec["incident"].get("severity"))
        self.send_empty(200)


if __name__ == "__main__":
    serve(Handler, 8080)
