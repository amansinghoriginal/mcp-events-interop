"""Offline checks for the Azure runner. No Azure login or network required."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import demo
import resources
from event_grid import EventGrid, compare


class QueueTests(unittest.TestCase):
    def test_timeout_then_success_is_not_a_single_post(self):
        grid = EventGrid("example.invalid", "dummy")
        grid.send = Mock(side_effect=[TimeoutError(), (200, {}, b"{}")])
        who = {"principal": "demo", "tenant": "acme"}
        config = {"sourceBase": "https://mcp.example.com", "cloudevents": [
            {"principal": "demo", "url": grid.url, "consent": "operator", "bearer": grid.token}]}
        server = demo.EventsServer(config, grid.observe, sleep=lambda _: None)
        server.subscribe(who, demo.subscription(grid, {}))
        deliveries = server.emit("evt_lock", demo.NAME, {"incidentId": "INC-1237", "severity": "P2"})
        self.assertEqual(len(grid.posts), 1)
        with self.assertRaisesRegex(RuntimeError, "2 attempts"):
            demo.check_attempts(deliveries, 1)

    @patch("event_grid.time.sleep")
    def test_receiver_access_can_lag_sender_without_republishing(self, sleep):
        grid = EventGrid("example.invalid", "dummy")
        grid.send = Mock(side_effect=[(200, {}, b"{}"), (403, {}, b""), (200, {}, b'{"value":[]}')])
        grid.ready(demo.event("test"))
        self.assertEqual(grid.action("client", "receive"), {"value": []})
        self.assertEqual(sum(":publish?" in call.args[1] for call in grid.send.call_args_list), 1)
        sleep.assert_called_once()

    def test_compare_preserves_multiplicity_subscription_and_empty_cursor(self):
        a = dict(demo.event("one"), mcpsubscriptionid="a", mcpcursor="")
        b = dict(a, mcpsubscriptionid="b")
        compare("client", [a, b, b], [b, b, dict(reversed(list(a.items())))])
        missing_cursor = dict(a)
        del missing_cursor["mcpcursor"]
        for received in ([a, b], [a, a, b], [missing_cursor, b, b]):
            with self.assertRaises(RuntimeError):
                compare("client", [a, b, b], received)

    def test_azure_partial_ack_is_not_success_and_does_not_log_tokens(self):
        grid = EventGrid("example.invalid", "dummy")
        rows = [{"event": {"id": i}, "brokerProperties": {"lockToken": f"private-{i}"}} for i in (1, 2)]
        grid.action = Mock(side_effect=[{"value": rows[:1]}, {"value": rows[1:]}, {"value": []},
                                        {"succeededLockTokens": ["private-1"], "failedLockTokens": [
                                            {"lockToken": "private-2"}]}])
        with self.assertRaisesRegex(RuntimeError, "incomplete acknowledgement") as error:
            grid.receive("monitor", [{"id": 2}, {"id": 1}])
        self.assertNotIn("private-", str(error.exception))

    def test_wrong_payload_is_not_acknowledged(self):
        grid = EventGrid("example.invalid", "dummy")
        grid.action = Mock(side_effect=[{"value": [{"event": {"id": "wrong"}}]}, {"value": []}])
        with self.assertRaisesRegex(RuntimeError, "unexpected event"):
            grid.receive("client", [{"id": "expected"}])
        self.assertEqual([call.args[1] for call in grid.action.call_args_list], ["receive", "receive"])


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        state = patch.object(resources, "STATE", Path(directory.name) / ".work" / "run.json")
        state.start()
        self.addCleanup(state.stop)
        self.trial = resources.Trial("sub", "a" * 16, "b" * 32)

    def test_cleanup_refuses_foreign_tag_and_unexpected_resources(self):
        for replies in ([True, {"tags": {}, "state": "Succeeded"}],
                        [True, {"tags": {"mcpEventsTrial": self.trial.owner}, "state": "Succeeded"},
                         ["/subscriptions/sub/resourceGroups/other/providers/Microsoft.Storage/storageAccounts/x"]]):
            self.trial.cli = Mock(side_effect=replies)
            with self.assertRaises(RuntimeError):
                self.trial.down()
            self.assertNotIn("delete", [call.args[1] for call in self.trial.cli.call_args_list])

    def test_state_pins_subscription_and_never_contains_the_access_token(self):
        with patch.object(resources, "subscription", return_value="original"), \
                patch.object(resources.Trial, "exists", return_value=False):
            resources.Trial.reserve()
        saved = json.loads(resources.STATE.read_text())
        self.assertEqual(set(saved), {"subscription", "run", "owner"})
        with patch.object(resources, "subscription", return_value="other"):
            with self.assertRaisesRegex(RuntimeError, "Switch back"):
                resources.Trial.load()

    @patch("demo.shutil.which", return_value="az")
    @patch("demo.subprocess.run", side_effect=FileNotFoundError)
    def test_missing_openssl_stops_before_reserving_a_group(self, run, which):
        with patch.object(demo, "az") as az, patch.object(resources.Trial, "reserve") as reserve:
            with self.assertRaisesRegex(RuntimeError, "OPENSSL"):
                demo.main("demo")
            az.assert_not_called()
            reserve.assert_not_called()

    @patch("demo.shutil.which", return_value="az")
    @patch("demo.loopback_tls", return_value=(None, None))
    def test_cleanup_after_failed_deployment(self, tls, which):
        with patch.object(demo, "az"), patch.object(resources.Trial, "reserve") as reserve:
            trial = reserve.return_value
            trial.deploy.side_effect = RuntimeError("failed provisioning")
            with self.assertRaisesRegex(RuntimeError, "failed provisioning"):
                demo.main("demo")
            trial.down.assert_called_once_with()

    def test_reject_unexpected_publishing_host(self):
        for host in ("example.westus2-1.eventgrid.azure.net.evil.invalid",
                     "other.westus2-1.eventgrid.azure.net", "example.eastus-1.eventgrid.azure.net"):
            with self.assertRaises(RuntimeError):
                resources.target_host("example", "westus2", host)

    def test_cli_failure_does_not_print_sensitive_output(self):
        failed = subprocess.CompletedProcess([], 1, stdout=b"private-value", stderr=b"private-value")
        with patch("resources.subprocess.run", return_value=failed), redirect_stdout(io.StringIO()) as log:
            with self.assertRaises(RuntimeError) as error:
                self.trial.token()
        self.assertNotIn("private-value", str(error.exception) + log.getvalue())


if __name__ == "__main__":
    unittest.main()
