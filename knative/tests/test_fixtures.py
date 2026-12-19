"""Host-only fixture checks for behaviour the live Knative run cannot exercise.

These drive the real EventsServer logic with a fake transport (no network, no cluster).
Run: make test   (python3 -B -m unittest discover -s tests -v)
"""
import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
sys.path.insert(1, str(Path(__file__).resolve().parents[1]))

import demo  # noqa: E402  (host driver; importing it has no side effects)
import client_sink  # noqa: E402
from common import canonical_json, ce_binary_headers, decode_whsec, sw_sign, sw_verify  # noqa: E402
from mcp_server import EventsServer, RpcError  # noqa: E402

GW, HOOK, OPT = "https://gw.test/", "https://hook.test/h", "https://opt.test/"
T1, T2 = {"principal": "t1/client", "tenant": "t1"}, {"principal": "t2/client", "tenant": "t2"}
CFG = {"betaTargets": [HOOK, GW], "sourceBase": "https://mcp.test", "cloudevents": [
    {"principal": "t1/client", "url": GW, "bearer": "tok-1", "consent": "operator"},
    {"principal": "t2/client", "url": GW, "bearer": "tok-2", "consent": "operator"},
    {"principal": "t1/client", "url": OPT, "bearer": "tok-3", "consent": "options", "origin": "mcp.test"}]}
WHSEC = "whsec_" + base64.b64encode(b"k" * 32).decode()


class Fake:
    """Records requests; `rules(method, url, headers, body)` returns (status, headers) or None."""

    def __init__(self, rules=None):
        self.calls, self.rules = [], rules or (lambda *a: None)

    def __call__(self, method, url, headers, body=None, timeout=5.0):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        got = self.rules(method, url, headers, body)
        if got is not None:
            return got[0], got[1], b""
        if body and b'"verification"' in body:
            return 200, {}, json.dumps({"challenge": json.loads(body)["challenge"]}).encode()
        return (202 if headers.get("Content-Type") == "application/cloudevents+json" else 200), {}, b""


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def make(rules=None, cfg=CFG):
    """Sleeping advances the fake clock, so Retry-After deadlines and backoff share one timeline."""
    fake, sleeps, clock = Fake(rules), [], Clock()

    def sleep(s):
        sleeps.append(s)
        clock.t += s
    return EventsServer(cfg, fake, sleep=sleep, clock=clock), fake, sleeps, clock


def params(url, args=None, profile=None, secret=WHSEC, **extra):
    d = {"mode": "webhook", "url": url}
    if profile:
        d["profile"] = profile
    elif secret:
        d["secret"] = secret
    return {"name": "incident.created", "arguments": args or {}, "delivery": d, **extra}


def code(fn, *a):
    try:
        fn(*a)
    except RpcError as e:
        return e.code, e.data
    return None, None


def incident(srv, eid, sev="P1"):
    return srv.emit(eid, "incident.created", {"incidentId": "INC-" + eid, "title": "t", "severity": sev})


def posts(fake, url=None):
    return [c for c in fake.calls if c["method"] == "POST" and b"verification" not in (c["body"] or b"")
            and (url is None or c["url"] == url)]


class StandardWebhooks(unittest.TestCase):
    def test_published_vector_and_negatives(self):
        key = decode_whsec("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
        body, mid, ts = b'{"test": 2432232314}', "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330"
        self.assertEqual(sw_sign(key, mid, ts, body), "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=")
        h = {"webhook-id": mid, "webhook-timestamp": ts, "webhook-signature": sw_sign(key, mid, ts, body)}
        self.assertEqual(sw_verify([key], h, body, now=int(ts) + 300), (True, "ok"))
        self.assertEqual(sw_verify([key], h, body + b" ", now=int(ts))[1], "bad_signature")
        self.assertEqual(sw_verify([key], h, body, now=int(ts) + 301)[1], "timestamp_out_of_window")

    def test_secret_length_bounds(self):
        ok = [decode_whsec("whsec_" + base64.b64encode(b"x" * n).decode()) is not None for n in (23, 24, 64, 65)]
        self.assertEqual(ok, [False, True, True, False])


class Identity(unittest.TestCase):
    def test_profiles_coexist_refresh_and_cancel_independently(self):
        srv, fake, _, clock = make()
        beta = srv.subscribe(T1, params(GW, {"severity": "P1"}))
        ce = srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))
        legacy = "sub_" + hashlib.sha256(canonical_json(["t1/client", GW, "incident.created", {"severity": "P1"}]).encode()).hexdigest()[:16]
        self.assertEqual(beta["id"], legacy, "omitted profile keeps the Beta key/id formula unchanged")
        self.assertNotEqual(beta["id"], ce["id"])
        beta_expiry = next(s.expires for s in srv.subs.values() if s.profile is None)
        clock.t += 30
        self.assertEqual(srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))["id"], ce["id"])
        self.assertEqual(next(s.expires for s in srv.subs.values() if s.profile is None), beta_expiry)
        other = srv.subscribe(T2, params(GW, {"severity": "P1"}, "cloudevents"))
        self.assertNotIn(other["id"], (beta["id"], ce["id"]))
        unsub = {"name": "incident.created", "arguments": {"severity": "P1"}, "delivery": {"url": GW, "profile": "cloudevents"}}
        srv.unsubscribe(T1, unsub)
        self.assertEqual({s.profile for s in srv.subs.values() if s.principal == "t1/client"}, {None})
        self.assertEqual(code(srv.unsubscribe, T1, unsub)[0], -32023)
        self.assertEqual(len(srv.subs), 2, "T2's subscription to the same URL is untouched")
        self.assertEqual(sum(1 for c in fake.calls if b"verification" in (c["body"] or b"")), 1,
                         "only the Beta path sends a challenge; cloudevents uses operator approval")

    def test_omitted_profile_unsubscribe_leaves_cloudevents_active(self):
        srv, _, _, _ = make()
        srv.subscribe(T1, params(GW))
        ce = srv.subscribe(T1, params(GW, profile="cloudevents"))
        srv.unsubscribe(T1, {"name": "incident.created", "arguments": {}, "delivery": {"url": GW}})
        self.assertEqual([(s.id, s.profile) for s in srv.subs.values()], [(ce["id"], "cloudevents")])
        self.assertEqual([o["profile"] for o in incident(srv, "e")], ["cloudevents"])

    def test_explicit_null_profile_is_invalid_not_omitted(self):
        srv, fake, _, _ = make()
        p = params(GW)
        p["delivery"]["profile"] = None
        self.assertEqual(code(srv.subscribe, T1, p), (-32602, {"field": "delivery.profile"}))
        self.assertEqual((srv.subs, fake.calls), ({}, []))
        srv.subscribe(T1, params(GW))
        unsub = {"name": "incident.created", "arguments": {}, "delivery": {"url": GW, "profile": None}}
        self.assertEqual(code(srv.unsubscribe, T1, unsub)[0], -32602)
        self.assertEqual(len(srv.subs), 1)

    def test_unknown_profile_and_auth(self):
        srv, fake, _, _ = make()
        self.assertEqual(code(srv.subscribe, T1, params(GW, profile="kafka")), (-32602, {"field": "delivery.profile"}))
        self.assertEqual(code(srv.subscribe, None, params(GW, profile="cloudevents"))[0], -32024)
        self.assertEqual(code(srv.subscribe, T1, params(OPT.replace("opt", "nope"), profile="cloudevents"))[0], -32024)
        self.assertEqual((srv.subs, fake.calls), ({}, []))

    def test_ttl_grant_and_expiry(self):
        srv, _, _, clock = make()
        srv.subscribe(T1, params(GW, profile="cloudevents", ttlMs=1000))
        self.assertGreaterEqual(next(iter(srv.subs.values())).expires - clock.t, 60)
        r = srv.subscribe(T2, params(GW, profile="cloudevents", ttlMs=None))
        self.assertIsNotNone(r["refreshBefore"], "no-expiry is not granted by this demo server")
        clock.t += 3601
        self.assertEqual(incident(srv, "e1"), [])
        self.assertEqual(srv.subs, {})


class Delivery(unittest.TestCase):
    def test_wire_shapes(self):
        srv, fake, _, _ = make()
        b = srv.subscribe(T1, params(HOOK))
        c = srv.subscribe(T1, params(GW, profile="cloudevents"))
        incident(srv, "evt-1")
        beta_call, ce_call = [x for x in fake.calls if x["url"] == HOOK][-1], [x for x in fake.calls if x["url"] == GW][-1]
        h = {k.lower(): v for k, v in beta_call["headers"].items()}
        self.assertEqual(sw_verify([decode_whsec(WHSEC)], h, beta_call["body"], now=srv.clock()), (True, "ok"))
        self.assertEqual(h["x-mcp-subscription-id"], b["id"])
        self.assertEqual(set(json.loads(beta_call["body"])), {"eventId", "name", "timestamp", "data", "cursor"})
        ce_h = ce_call["headers"]
        self.assertEqual(ce_h["Content-Type"], "application/cloudevents+json")
        self.assertEqual(ce_h["Authorization"], "Bearer tok-1")
        self.assertFalse(any(k.lower().startswith("webhook-") for k in ce_h), "no per-message signature")
        ev = json.loads(ce_call["body"])
        descriptor = srv.list_events()["events"][0]
        self.assertEqual(ev["type"], descriptor.get("cloudEventsType", descriptor["name"]))
        self.assertEqual((ev["specversion"], ev["id"], ev["source"], ev["type"], ev["mcpsubscriptionid"]),
                         ("1.0", "evt-1", "https://mcp.test/tenants/t1", "com.example.incident.created", c["id"]))
        self.assertEqual(ev["data"], {"incidentId": "INC-evt-1", "title": "t", "severity": "P1"})
        self.assertTrue(ev["mcpcursor"])
        srv.gap(c["id"])
        srv.revoke(c["id"])
        gap, term = (json.loads(x["body"]) for x in fake.calls[-2:])
        self.assertEqual((gap["type"], term["type"]), ("io.modelcontextprotocol.events.gap", "io.modelcontextprotocol.events.terminated"))
        self.assertEqual(term["data"]["error"]["code"], -32024)
        for notice in (gap, term):
            self.assertNotIn("mcpcursor", notice)
        self.assertNotEqual(gap["id"], term["id"])

    def test_beta_retry_keeps_webhook_id_and_resigns(self):
        state = {"n": 0}

        def rules(m, url, h, body):
            if url == HOOK and b"verification" not in body:
                state["n"] += 1
                return (500, {}) if state["n"] == 1 else (200, {})
        srv, fake, sleeps, clock = make(rules)
        srv.subscribe(T1, params(HOOK))
        srv.sleep = lambda s: (sleeps.append(s), setattr(clock, "t", clock.t + 1))
        incident(srv, "evt-r")
        a, b = [x["headers"] for x in fake.calls[-2:]]
        self.assertEqual(a["webhook-id"], b["webhook-id"])
        self.assertNotEqual(a["webhook-timestamp"], b["webhook-timestamp"])
        self.assertNotEqual(a["webhook-signature"], b["webhook-signature"])

    def test_beta_410_fails_single_delivery_only_without_holding_the_watermark(self):
        rules = lambda m, url, h, body: (410, {}) if b"evt-410" in (body or b"") else (503, {}) if b"evt-bad" in (body or b"") else None  # noqa: E731
        srv, _, _, _ = make(rules)
        s = srv.subscribe(T1, params(HOOK))
        gone = incident(srv, "evt-410")[0]
        self.assertEqual(gone["outcome"], "abandoned_410")
        self.assertEqual(len(srv.subs), 1)
        nxt = incident(srv, "evt-next")[0]
        self.assertEqual(nxt["outcome"], "acknowledged")
        self.assertNotIn(nxt["cursor"], (s["cursor"], gone["cursor"]), "watermark advances past an intentional 410")
        r = srv.subscribe(T1, params(HOOK, cursor=nxt["cursor"]))
        self.assertEqual((r["truncated"], r["cursor"]), (False, nxt["cursor"]))
        srv, _, _, _ = make(rules)
        s = srv.subscribe(T1, params(HOOK))
        self.assertEqual(incident(srv, "evt-bad")[0]["outcome"], "abandoned")
        incident(srv, "evt-410")
        self.assertEqual(incident(srv, "evt-next")[0]["cursor"], s["cursor"], "410 does not clear an earlier hole")

    def test_ce_410_retires_destination_for_principal_only(self):
        srv, fake, _, _ = make(lambda m, url, h, body: (410, {}) if h.get("Authorization") == "Bearer tok-1" else None)
        srv.subscribe(T1, params(GW, profile="cloudevents"))
        srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))
        srv.subscribe(T1, params(GW))                       # Beta on the same URL
        srv.subscribe(T2, params(GW, profile="cloudevents"))  # unrelated tenant, same URL
        out = incident(srv, "evt-g")
        self.assertEqual([o["outcome"] for o in out].count("destination_retired"), 1)
        t1_posts = [c for c in fake.calls if c["headers"].get("Authorization") == "Bearer tok-1"]
        self.assertEqual(len(t1_posts), 1, "no further CE POSTs after 410")
        self.assertEqual({(s.principal, s.profile) for s in srv.subs.values()}, {("t1/client", None), ("t2/client", "cloudevents")})
        self.assertEqual(code(srv.subscribe, T1, params(GW, profile="cloudevents"))[1]["reason"], "destination retired (410)")
        srv.subscribe(T2, params(GW, profile="cloudevents"))

    def test_429_short_retry_after_is_slept_then_retried(self):
        seq = [(429, {"retry-after": "2"}), (202, {})]
        srv, fake, sleeps, _ = make(lambda m, url, h, body: seq.pop(0) if url == GW and seq else None)
        srv.subscribe(T1, params(GW, profile="cloudevents"))
        rec = incident(srv, "a")[0]
        self.assertEqual((rec["attempts"], rec["statuses"], rec["outcome"], sleeps), (2, [429, 202], "accepted", [2]))

    def test_429_long_retry_after_defers_every_sub_on_that_destination_until_deadline(self):
        state = {"limited": True}
        srv, fake, sleeps, clock = make(
            lambda m, url, h, body: (429, {"retry-after": "120"}) if url == GW and state["limited"] else None)
        srv.subscribe(T1, params(GW, profile="cloudevents"))
        srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))   # sibling, same destination
        srv.subscribe(T1, params(HOOK))                                    # other destination
        out = {o["subscriptionId"] + o["profile"]: o for o in incident(srv, "e1")}
        ce = [o for o in out.values() if o["profile"] == "cloudevents"]
        self.assertEqual(sorted((o["attempts"], o["outcome"]) for o in ce), [(0, "deferred_not_requeued"), (1, "deferred_not_requeued")])
        self.assertEqual(len(posts(fake, GW)), 1, "no second POST to the destination inside Retry-After")
        self.assertEqual(sleeps, [], "a long Retry-After is never slept through")
        self.assertEqual([o["outcome"] for o in out.values() if o["profile"] == "beta"], ["acknowledged"])
        clock.t += 60
        self.assertEqual({o["outcome"] for o in incident(srv, "e2") if o["profile"] == "cloudevents"}, {"deferred_not_requeued"})
        self.assertEqual(len(posts(fake, GW)), 1)
        clock.t += 61
        state["limited"] = False
        self.assertEqual({o["outcome"] for o in incident(srv, "e3") if o["profile"] == "cloudevents"}, {"accepted"})

    def test_429_http_date_retry_after(self):
        import email.utils
        srv, fake, _, clock = make(lambda m, url, h, body: (429, {"retry-after": email.utils.formatdate(clock.t + 30, usegmt=True)})
                                   if url == GW and b"INC-a" in body else None)
        srv.subscribe(T1, params(GW, profile="cloudevents"))
        self.assertEqual(incident(srv, "a")[0]["outcome"], "deferred_not_requeued")
        self.assertAlmostEqual(srv.rate_limited[GW], clock.t + 30, delta=1)
        self.assertEqual(incident(srv, "b")[0]["attempts"], 0)

    def test_bounded_retries_no_sleep_after_last_attempt_no_redirects(self):
        srv, fake, sleeps, _ = make(lambda m, url, h, body: (503, {}) if b"INC-c" in body else
                                    (302, {"location": "https://internal.test/"}) if b"INC-d" in body else None)
        srv.subscribe(T1, params(GW, profile="cloudevents"))
        c, d = incident(srv, "c")[0], incident(srv, "d")[0]
        self.assertEqual((c["attempts"], c["outcome"], len(sleeps)), (3, "abandoned", 2))
        self.assertEqual((d["attempts"], d["outcome"]), (1, "redirect_refused"))
        self.assertFalse(any(x["url"].startswith("https://internal") for x in fake.calls))

    def test_retryable_client_errors_and_payload_too_large(self):
        for status, beta_attempts in ((400, 3), (401, 3), (413, 1), (410, 1)):
            srv, fake, _, _ = make(lambda m, url, h, body, st=status: (st, {}) if b"verification" not in body else None)
            srv.subscribe(T1, params(HOOK))
            self.assertEqual(incident(srv, "x")[0]["attempts"], beta_attempts, status)
        for status, attempts in ((425, 3), (413, 1)):
            srv, _, _, _ = make(lambda m, url, h, body: (status, {}))
            srv.subscribe(T1, params(GW, profile="cloudevents"))
            self.assertEqual(incident(srv, "x")[0]["attempts"], attempts)

    def test_202_is_accepted_not_processed(self):
        srv, _, _, _ = make()
        srv.subscribe(T1, params(GW, profile="cloudevents"))
        srv.subscribe(T1, params(HOOK))
        self.assertEqual(sorted(o["outcome"] for o in incident(srv, "e")), ["accepted", "acknowledged"])


class Cursors(unittest.TestCase):
    def ce_bodies(self, fake, sid):
        return [json.loads(c["body"]) for c in posts(fake, GW) if json.loads(c["body"])["mcpsubscriptionid"] == sid]

    def test_opaque_subscription_bound_cursors_on_overlap(self):
        srv, fake, _, _ = make()
        a = srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))
        b = srv.subscribe(T1, params(GW, profile="cloudevents"))
        self.assertNotEqual(a["cursor"], b["cursor"], "same head, different subscriptions")
        out = incident(srv, "INC-1234")
        ea, eb = self.ce_bodies(fake, a["id"])[0], self.ce_bodies(fake, b["id"])[0]
        self.assertEqual((ea["source"], ea["id"]), (eb["source"], eb["id"]))
        self.assertNotEqual(ea["mcpcursor"], eb["mcpcursor"])
        self.assertEqual({o["subscriptionId"]: o["cursor"] for o in out}, {a["id"]: ea["mcpcursor"], b["id"]: eb["mcpcursor"]})
        for cur in (ea["mcpcursor"], eb["mcpcursor"]):
            self.assertRegex(cur, r"^c_[A-Za-z0-9_-]{24}$")
        other = EventsServer(CFG, Fake(), sleep=lambda s: None, clock=Clock())
        self.assertNotEqual(other.subscribe(T1, params(GW, profile="cloudevents"))["cursor"], b["cursor"], "per-process salt")

    def test_head_cursor_untruncated_alien_and_stale_after_resubscribe_truncated(self):
        srv, _, _, _ = make()
        a = srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))
        b = srv.subscribe(T1, params(GW, profile="cloudevents"))
        refresh = lambda cur: srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents", cursor=cur))  # noqa: E731
        self.assertEqual((refresh(a["cursor"])["truncated"], refresh(a["cursor"])["cursor"]), (False, a["cursor"]))
        self.assertTrue(refresh(b["cursor"])["truncated"], "another subscription's cursor")
        self.assertTrue(refresh("c.deadbeef.0")["truncated"], "foreign / legacy-format cursor")
        c1 = incident(srv, "e1")[0]["cursor"]
        self.assertFalse(refresh(c1)["truncated"])
        unsub = {"name": "incident.created", "arguments": {"severity": "P1"}, "delivery": {"url": GW, "profile": "cloudevents"}}
        srv.unsubscribe(T1, unsub)
        incident(srv, "missed-while-unsubscribed")
        again = srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents", cursor=c1))
        self.assertEqual((again["id"], again["truncated"]), (a["id"], True), "stale after resubscribe: replay ceiling 0")
        self.assertNotEqual(again["cursor"], c1)

    def test_gap_fresh_cursor_without_events_and_refresh_with_it(self):
        srv, fake, _, _ = make()
        b = srv.subscribe(T1, params(GW, profile="cloudevents"))
        g1 = srv.gap(b["id"])[0]["cursor"]
        g2 = srv.gap(b["id"])[0]["cursor"]
        self.assertEqual(len({b["cursor"], g1, g2}), 3, "each gap yields a fresh cursor with no new events")
        body = self.ce_bodies(fake, b["id"])[-1]
        self.assertNotIn("mcpcursor", body)
        self.assertEqual((body["type"], body["data"]["cursor"]), ("io.modelcontextprotocol.events.gap", g2))
        r = srv.subscribe(T1, params(GW, profile="cloudevents", cursor=g2))
        self.assertEqual((r["id"], r["cursor"], r["truncated"]), (b["id"], g2, False))
        self.assertTrue(srv.subscribe(T1, params(GW, profile="cloudevents", cursor=g1))["truncated"])
        ids = [x["id"] for x in self.ce_bodies(fake, b["id"])] + [srv.revoke(b["id"])[0]["messageId"]]
        self.assertEqual(len(set(ids)), 3, "control ids are distinct")

    def test_duplicate_keeps_original_cursor_and_is_restricted_to_eligible_sub(self):
        srv, fake, _, _ = make()
        a = srv.subscribe(T1, params(GW, {"severity": "P1"}, "cloudevents"))
        b = srv.subscribe(T1, params(GW, profile="cloudevents"))
        first = incident(srv, "p3", "P3")[0]
        incident(srv, "later")
        dup = srv.redeliver(b["id"], "p3")[0]
        self.assertEqual((dup["cursor"], dup["eventId"]), (first["cursor"], "p3"))
        self.assertEqual(json.loads(posts(fake, GW)[-1]["body"])["mcpcursor"], first["cursor"])
        self.assertEqual(code(srv.redeliver, a["id"], "p3")[0], -32602, "filtered out for A: not eligible")
        self.assertEqual(code(srv.redeliver, b["id"], "never-emitted")[0], -32602)

    def test_live_refresh_with_last_issued_cursor_after_filtered_event_is_a_noop(self):
        for profile, url in ((None, HOOK), ("cloudevents", GW)):
            srv, fake, _, _ = make()
            p = lambda **kw: params(url, {"severity": "P1"}, profile, **kw)  # noqa: E731
            s = srv.subscribe(T1, p())
            last = incident(srv, "1234")[0]["cursor"]
            incident(srv, "1235", "P3")   # filtered server-side: the safe watermark still advances
            n = len(posts(fake))
            r = srv.subscribe(T1, p(cursor=last))
            self.assertEqual((r["id"], r["truncated"]), (s["id"], False), profile)
            self.assertNotIn(r["cursor"], (s["cursor"], last), "new quiet watermark")
            old = srv.subscribe(T1, p(cursor=s["cursor"]))
            self.assertEqual((old["truncated"], old["cursor"]), (False, r["cursor"]), "older token never moves it back")
            self.assertEqual(len(posts(fake)), n, "refresh is a no-op for delivery")

    def test_unacknowledged_delivery_holds_until_refresh_reports_truncation(self):
        for supplied in ("none", "last-issued"):
            srv, fake, _, _ = make(lambda m, url, h, body: (503, {}) if b"INC-bad" in (body or b"") else None)
            b = srv.subscribe(T1, params(GW, profile="cloudevents"))
            ok1 = incident(srv, "ok1")[0]["cursor"]
            self.assertEqual(incident(srv, "bad")[0]["outcome"], "abandoned")
            ok2 = incident(srv, "ok2")[0]
            self.assertEqual((ok2["outcome"], ok2["cursor"]), ("accepted", ok1), "cursor stays before the failed event")
            r = srv.subscribe(T1, params(GW, profile="cloudevents", cursor=ok1 if supplied == "last-issued" else None))
            self.assertTrue(r["truncated"], f"unreported loss is never reported untruncated ({supplied})")
            self.assertNotIn(r["cursor"], (b["cursor"], ok1), "fresh reset token")
            again = srv.subscribe(T1, params(GW, profile="cloudevents", cursor=r["cursor"]))
            self.assertEqual((again["truncated"], again["cursor"]), (False, r["cursor"]), "reset released the hold")
            self.assertNotIn(incident(srv, "ok3")[0]["cursor"], (ok1, r["cursor"]), "watermark moves again")
            self.assertTrue(srv.subscribe(T1, params(GW, profile="cloudevents", cursor=ok1))["truncated"], "pre-reset")

    def test_gap_commits_only_when_accepted_and_a_failed_gap_flags_loss(self):
        state = {"limited": False}
        srv, fake, _, clock = make(lambda m, url, h, body: (429, {"retry-after": "120"}) if url == GW and state["limited"] else None)
        b = srv.subscribe(T1, params(GW, profile="cloudevents"))
        ok1 = incident(srv, "ok1")[0]["cursor"]
        state["limited"] = True
        first, second = srv.gap(b["id"])[0], srv.gap(b["id"])[0]
        self.assertEqual([(g["attempts"], g["outcome"]) for g in (first, second)],
                         [(1, "deferred_not_requeued"), (0, "deferred_not_requeued")])
        clock.t += 121
        state["limited"] = False
        self.assertEqual(incident(srv, "ok2")[0]["cursor"], ok1, "failed gap: old watermark kept and held")
        g = srv.gap(b["id"])[0]
        self.assertEqual(g["outcome"], "accepted")
        self.assertEqual(len({ok1, first["cursor"], second["cursor"], g["cursor"]}), 4, "every staged token is distinct")
        r = srv.subscribe(T1, params(GW, profile="cloudevents", cursor=g["cursor"]))
        self.assertEqual((r["truncated"], r["cursor"]), (False, g["cursor"]))
        self.assertTrue(srv.subscribe(T1, params(GW, profile="cloudevents", cursor=first["cursor"]))["truncated"],
                        "a token from an unaccepted gap was never issued")
        ok3 = incident(srv, "ok3")[0]["cursor"]
        self.assertNotIn(ok3, (ok1, g["cursor"]), "accepted gap released the hold")
        later = srv.subscribe(T1, params(GW, profile="cloudevents", cursor=g["cursor"]))
        self.assertEqual((later["truncated"], later["cursor"]), (False, ok3), "older current-generation token: no-op")
        self.assertTrue(srv.subscribe(T1, params(GW, profile="cloudevents", cursor=ok1))["truncated"], "pre-gap cursor")


class Consumer(unittest.TestCase):
    def test_distinct_sources_are_not_retries_and_empty_cursor_is_a_value(self):
        from unittest.mock import patch
        state = {"subscriptions": {}, "business": 0}
        event = {"type": client_sink.BUSINESS_TYPE, "mcpsubscriptionid": "sub", "id": "1", "source": "urn:a",
                 "mcpcursor": "first"}
        with patch.object(client_sink, "STATE", state):
            client_sink.handle(event)
            client_sink.handle(dict(event, source="urn:b", mcpcursor=""))
            client_sink.handle(event)
            sub = client_sink.sub_state("sub")
            self.assertEqual([e["source"] for e in sub["events"]], ["urn:a", "urn:b"])
            self.assertEqual(len(sub["duplicates"]), 1)
            self.assertEqual(sub["cursor"], "")
        self.assertNotIn("ce-mcpcursor", ce_binary_headers(dict(event, mcpcursor=None)))
        self.assertEqual(ce_binary_headers(dict(event, mcpcursor=""))["ce-mcpcursor"], "")


class DriverState(unittest.TestCase):
    def test_state_validation_refuses_malformed(self):
        good = {"cluster": "mcpce-0a1b2c3d", "owner": "f" * 32, "api_port": 52345,
                "docker_host": "unix:///Users/x/.docker/run/docker.sock", "phase": "created"}
        self.assertTrue(demo.valid_state(good))
        for bad in ({}, None, [], dict(good, cluster="other"), dict(good, owner=""), dict(good, api_port="52345"),
                    dict(good, api_port=True), dict(good, docker_host="tcp://1.2.3.4:2375"), dict(good, phase="x")):
            self.assertFalse(demo.valid_state(bad), bad)


class Consent(unittest.TestCase):
    def test_beta_challenge_failures(self):
        for rules in (lambda m, u, h, b: (401, {}), lambda m, u, h, b: (200, {})):
            srv, _, _, _ = make(rules)
            self.assertEqual(code(srv.subscribe, T1, params(GW)), (-32027, {"reason": "challenge_failed"}))
            self.assertEqual(srv.subs, {})

    def test_options_abuse_protection_fixture_not_used_by_knative_path(self):
        ok = lambda m, u, h, b: (200, {"webhook-allowed-origin": "mcp.test", "webhook-allowed-rate": "60"}) if m == "OPTIONS" else None  # noqa: E731
        srv, fake, _, _ = make(ok)
        srv.subscribe(T1, params(OPT, profile="cloudevents"))
        incident(srv, "e")
        self.assertEqual(fake.calls[0]["method"], "OPTIONS")
        self.assertEqual(fake.calls[0]["headers"]["WebHook-Request-Origin"], "mcp.test")
        self.assertEqual(fake.calls[1]["headers"]["WebHook-Request-Origin"], "mcp.test")
        self.assertEqual(fake.calls[0]["headers"]["WebHook-Request-Rate"], "60")
        for origin, rate in (("*", "*"), ("mcp.test", "120")):
            srv, _, _, _ = make(lambda m, u, h, b, o=origin, r=rate: (200, {"webhook-allowed-origin": o, "webhook-allowed-rate": r}))
            srv.subscribe(T1, params(OPT, profile="cloudevents"))
        bad = [(200, {}), (405, {}), (200, {"webhook-allowed-origin": "mcp.test"}),
               (200, {"webhook-allowed-origin": "mcp.test", "webhook-allowed-rate": "0"}),
               (200, {"webhook-allowed-origin": "evil.test", "webhook-allowed-rate": "*"})]
        for resp in bad:
            srv, _, _, _ = make(lambda m, u, h, b, x=resp: x)
            self.assertEqual(code(srv.subscribe, T1, params(OPT, profile="cloudevents"))[1], {"reason": "challenge_failed"}, resp)
            self.assertEqual(srv.subs, {})

    def test_lower_grant_paces_overlapping_subscriptions_and_expires(self):
        def grant(method, url, headers, body):
            if method == "OPTIONS":
                return 200, {"webhook-allowed-origin": "mcp.test", "webhook-allowed-rate": "10"}
        srv, fake, sleeps, clock = make(grant)
        srv.subscribe(T1, params(OPT, profile="cloudevents"))
        srv.subscribe(T1, params(OPT, {"severity": "P1"}, "cloudevents"))
        incident(srv, "a")
        incident(srv, "b")
        self.assertEqual(sleeps, [6, 6, 6])
        clock.t += 3600
        srv.subscribe(T1, params(OPT, profile="cloudevents"))
        self.assertEqual([c["method"] for c in fake.calls], ["OPTIONS", "POST", "POST", "POST", "POST", "OPTIONS"])

    def test_unknown_or_missing_consent_mode_or_bearer_is_never_consent(self):
        for dest in ({"consent": "magic", "bearer": "b"}, {"bearer": "b"}, {"consent": "operator"},
                     {"consent": "operator", "bearer": ""}, {"consent": "options", "bearer": "b"}):
            cfg = dict(CFG, cloudevents=[dict(dest, principal="t1/client", url=GW)])
            srv, fake, _, _ = make(cfg=cfg)
            self.assertEqual(code(srv.subscribe, T1, params(GW, profile="cloudevents")),
                             (-32024, {"reason": "destination consent not configured"}), dest)
            self.assertEqual((srv.subs, fake.calls), ({}, []))


class HttpLayer(unittest.TestCase):
    """JSON-RPC over the real handler on loopback (plain HTTP here; TLS is exercised in-cluster)."""

    def test_headers_auth_and_results(self):
        import http.client
        import threading
        from http.server import ThreadingHTTPServer
        from mcp_server import make_handler
        cfg = dict(CFG, apiTokens={hashlib.sha256(b"api-tok").hexdigest(): T1},
                   fixtureTokenSha256=hashlib.sha256(b"fx").hexdigest())
        srv = EventsServer(cfg, Fake())
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(srv, cfg))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.shutdown)

        def call(method, params, token="api-tok", name=None, version="2026-07-28", meta_version="2026-07-28"):
            params = dict(params, _meta={"io.modelcontextprotocol/protocolVersion": meta_version,
                                         "io.modelcontextprotocol/clientCapabilities": {}})
            h = {"Content-Type": "application/json", "MCP-Protocol-Version": version, "Mcp-Method": method}
            if name is not None:
                h["Mcp-Name"] = name
            if token:
                h["Authorization"] = "Bearer " + token
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            conn.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}), h)
            r = conn.getresponse()
            out = (r.status, json.loads(r.read()))
            conn.close()
            return out
        st, body = call("server/discover", {})
        self.assertEqual((st, body["id"], body["result"]["resultType"]), (200, 7, "complete"))
        self.assertEqual((body["result"]["cacheScope"], body["result"]["ttlMs"]), ("private", 0))
        requested = "2099-01-01"
        st, unsupported = call("server/discover", {}, version=requested, meta_version=requested)
        self.assertEqual((st, unsupported["error"]["code"]), (400, -32022))
        self.assertEqual(unsupported["error"]["data"],
                         {"requested": requested, "supported": body["result"]["supportedVersions"]})
        p = params(GW, profile="cloudevents")
        self.assertEqual(call("events/subscribe", p, name="other")[1]["error"]["code"], -32020)
        st, mismatch = call("events/subscribe", p, version="2025-11-25", name="incident.created")
        self.assertEqual((st, mismatch["error"]["code"]), (400, -32020))
        st, body = call("events/subscribe", p, token=None, name="incident.created")
        self.assertEqual((st, body["error"]["code"]), (403, -32024))
        st, body = call("events/subscribe", p, token="API-TOK", name="incident.created")
        self.assertEqual((st, body["error"]["code"]), (403, -32024))
        st, body = call("events/subscribe", p, name="incident.created")
        self.assertEqual((st, set(body["result"])), (200, {"resultType", "id", "refreshBefore", "cursor", "truncated"}))
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        conn.request("POST", "/_demo_fixture/upstream-incident", "{}", {"Authorization": "Bearer api-tok"})
        self.assertEqual(conn.getresponse().status, 401, "fixture endpoint needs its own credential")
        conn.close()


if __name__ == "__main__":
    unittest.main()
