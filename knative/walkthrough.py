"""Selected evidence from the live driver. No example events or replayed output."""
import json
import sys
from functools import partial


class Walkthrough:
    def __init__(self, output, results):
        self.write = partial(print, file=output, flush=True)
        self.results = results

    def verify(self):
        if False in self.results:
            raise SystemExit("A live check failed. See .work/checks.log for the failing assertion.")

    def stage(self, title):
        self.verify()
        self.write(f"\n{title}")
        if sys.stdin.isatty():
            self.write("Enter to continue: ", end="")
            if not sys.stdin.readline():
                raise SystemExit("Presentation interrupted. Run make prepare before restarting.")

    def resources(self, runner, namespace, kind, columns):
        args = ["get", kind, "-n", namespace, "-o", "custom-columns=" + columns]
        self.write("kubectl", *args[:4], "\\")
        self.write("  ", *args[4:])
        self.write(runner.kubectl(*args).stdout.rstrip())

    def start(self, runner, namespace, filters, discovery):
        self.verify()
        self.write(f"\nContext: k3d-{runner.cluster}  |  local Knative Eventing, synthetic incidents")
        self.resources(runner, namespace, "broker,trigger", "KIND:.kind,NAME:.metadata.name")
        for subscriber, attrs in sorted(filters.items()):
            for key, value in attrs.items():
                self.write(f"  {subscriber} <- {key}={value}")
        event = discovery["event"]
        self.write("\nMCP discovery (selected fields)")
        self.write("  server/discover:", json.dumps(discovery["capability"]))
        self.write("  events/list:", event["name"], "->", event.get("cloudEventsType", event["name"]))
        self.write("  Gateway: nginx terminates HTTPS and checks a destination bearer; no translation.")
        self.stage("1. Subscribe with the default signed webhook at the gateway")

    def direct(self, result, lines, failures, reason):
        self.verify()
        error = result["error"]
        self.write("events/subscribe:", error["code"], error["data"]["reason"])
        self.write("nginx access log                         gateway  broker")
        for row in lines:
            label = row["probe"].partition("-")[2]
            if not label:
                label = "signed challenge, no bearer"
            elif label.startswith("shape-"):
                label = "probe with bearer: " + label[6:]
            elif label == "ordinary-structured":
                label = "ordinary producer: CloudEvent"
            else:
                continue
            self.write(f"  {label:39} {row['status']:8} {row['upstream_status'] or '-'}")
        self.write(f"Knative ingress: {failures} new '{reason}' errors.")
        self.write("The probes are separate requests, not deliveries from the failed subscription.")
        self.stage("2. Subscribe via the MCP adapter, then emit an incident, a gap and a termination")

    def adapter(self, result, lines):
        self.verify()
        self.write("Default webhook body from the MCP server:")
        self.write(json.dumps(result["event"], indent=2))
        self.write("Signed challenges answered by adapter:", result["adapter"]["verified_challenges"])
        self.write("nginx access log: publisher, broker response, binary CloudEvents headers")
        for row in lines:
            self.write(f"  {row['caller']}  {row['upstream_status']}  ce-type: {row['ce_type']}")
        self.stage("3. Delete the adapter Deployment and Service; keep the same gateway and broker")

    def removed(self, runner, namespace, deleted):
        self.verify()
        self.write(deleted.rstrip())
        self.resources(runner, namespace, "deploy", "NAME:.metadata.name,READY:.status.readyReplicas")
        self.write("No adapter Deployment, Service or Pod remains.")
        self.write("Consent: pre-approved endpoint. Authorization: destination bearer, not the MCP token.")
        self.stage("4. Subscribe directly with the proposed profile (P1 only and all incidents)")

    def native(self, result, lines):
        self.verify()
        request = result["request"]
        self.write("events/subscribe (P1 request params, excluding _meta):")
        self.write(json.dumps(request, indent=2))
        self.write("Subscription ID:", result["subscription"]["id"])
        self.stage("5. Inspect the P1 incident POST and gateway responses")
        self.write(f"MCP server POST body, Content-Type: {lines[0]['content_type']}")
        self.write(json.dumps(result["event"], indent=2))
        self.write(f"nginx: {len(lines)} POSTs from {lines[0]['caller']}; broker responses:",
                   ", ".join(row["upstream_status"] for row in lines))
        self.stage("6. Inspect the notices sent by the server, then check downstream delivery")
        for notice in result["notices"]:
            self.write(notice["type"], "->", notice["mcpsubscriptionid"])
            self.write("  data:", json.dumps(notice["data"], separators=(",", ":")))
        self.write("Checking both consumers independently of HTTP acceptance...")

    def consumers(self, result):
        self.verify()
        self.write("\nMonitor /state: incidents by CloudEvent ID (readiness canary excluded)")
        for row in result["monitor"]:
            incident = row["incident"]
            self.write(f"  {row['id']:34} {incident['incidentId']:10} {incident['severity']}  x{row['count']}")
        sink = result["sink"]
        self.write("\nMCP client /state: native subscriptions, received in", ", ".join(sink["modes"]), "mode")
        for sid, args in result["native"].items():
            sub = sink["subscriptions"][sid]
            self.write(f"  {sid}  arguments: {json.dumps(args)}")
            for event in sub["events"]:
                self.write("    processed", event["id"], "cursor:", event["cursor"])
            for duplicate in sub["duplicates"]:
                self.write("    ignored duplicate", duplicate["id"], "(deliberate re-POST)")
            if sub["gaps"]:
                self.write("    gap; stored cursor:", sub["cursor"])
            if sub["terminated"]:
                self.write("    terminated:", sub["terminated"]["error"]["message"])
