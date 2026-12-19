"""Raw HTTP publishing and queue settlement for the Event Grid namespace experiment."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import socket
import time

from common import CE_STRUCTURED, canonical_json
from mcp_server import https_transport

VERSION = "2024-06-01"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def compare(queue, expected, received):
    # JSON property order is immaterial. Repeated event IDs and repeated bodies are not.
    want = Counter(map(canonical_json, expected))
    got = Counter(map(canonical_json, received))
    require(want == got, f"{queue}: {sum((want - got).values())} missing, "
                         f"{sum((got - want).values())} unexpected event objects")


class EventGrid:
    def __init__(self, host, token):
        self.topic = f"https://{host}/topics/incidents"
        self.url = f"{self.topic}:publish?api-version={VERSION}"
        self.token = token
        self.send = https_transport(None)
        self.posts = []
        self.access_deadline = 0

    def observe(self, method, url, headers, body):
        """Check the demo server's actual outbound bytes without adding or changing headers."""
        require(method == "POST" and url == self.url, "Unexpected webhook destination")
        native = headers["Content-Type"] == CE_STRUCTURED
        if native:
            require(headers.get("Authorization") == "Bearer " + self.token, "Missing destination bearer")
        else:
            require("Authorization" not in headers, "Unexpected authorization on default webhook")
        result = self.send(method, url, headers, body)
        self.posts.append((result[0], json.loads(body) if native else None))
        return result

    def probe(self, body, headers=None, authorized=True):
        request = {"Content-Type": CE_STRUCTURED} if headers is None else dict(headers)
        if authorized:
            request["Authorization"] = "Bearer " + self.token
        return self.send("POST", self.url, request, body, timeout=20)[0]

    def ready(self, event):
        # Only retry explicit denial before the test, never an ambiguous publish timeout.
        self.access_deadline = time.monotonic() + 300
        while True:
            try:
                status = self.probe(canonical_json(event).encode())
            except socket.gaierror:
                status = "DNS pending"
            if status == 200:
                return
            require(status in (401, 403, "DNS pending") and time.monotonic() < self.access_deadline,
                    f"Readiness publish failed ({status}); check DNS and EventGrid Data Sender")
            print(f"Waiting for Event Grid access ({status})...", flush=True)
            time.sleep(10)

    def action(self, queue, operation, payload=None):
        url = f"{self.topic}/eventsubscriptions/{queue}:{operation}?api-version={VERSION}"
        if operation == "receive":
            url += "&maxEvents=20&maxWaitTime=10"
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + self.token}
        body = json.dumps(payload).encode() if payload else b""
        while True:
            status, _, data = self.send("POST", url, headers, body, timeout=25)
            # The two data roles can propagate independently. Never repeat a settlement request.
            if operation != "receive" or status not in (401, 403) or time.monotonic() >= self.access_deadline:
                break
            print(f"Waiting for EventGrid Data Receiver on {queue}...", flush=True)
            time.sleep(10)
        require(status == 200, f"{queue} {operation}: HTTP {status}")
        return json.loads(data)

    def acknowledge(self, queue, rows):
        tokens = [row["brokerProperties"]["lockToken"] for row in rows]
        if tokens:
            result = self.action(queue, "acknowledge", {"lockTokens": tokens})
            require(not result.get("failedLockTokens") and Counter(result["succeededLockTokens"]) == Counter(tokens),
                    f"{queue}: incomplete acknowledgement")

    def receive(self, queue, expected, *, settle=True, wait=35):
        deadline = None
        rows = []
        while deadline is None or time.monotonic() < deadline:
            batch = self.action(queue, "receive")["value"]
            if deadline is None:
                deadline = time.monotonic() + wait
            rows.extend(batch)
            if len(rows) >= len(expected) and (not batch or not settle):
                break
            require(len(rows) <= len(expected), f"{queue}: extra delivery")
        compare(queue, expected, [r["event"] for r in rows])
        if settle:
            self.acknowledge(queue, rows)
        return rows

    def capture(self, monitor, client):
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks = [pool.submit(self.receive, name, events) for name, events in
                     (("monitor", monitor), ("client", client))]
            monitoring, received = [task.result() for task in tasks]
        self.access_deadline = 0
        print(f"  Matched and acknowledged: monitor={len(monitoring)}, client={len(received)}")
        return [r["event"] for r in received]
