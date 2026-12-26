import copy
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
import json
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from address import egress as e


class EgressTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {"panel": {"host": "one", "routes": {"node": "192.0.2.1"}},
                    "bot": {"host": "two", "routes": {"api": "192.0.2.2"}},
                    "expected_nodes": 12}
        self.panel = {"ts": 900, "routes": {"node": "192.0.2.1"}, "nodes": [12, 12, 0]}
        self.bot = {"ts": 900, "routes": {"api": "192.0.2.2"}, "api": "ok"}
        self.metrics = {"one": {"last_m": {"egress": self.panel}},
                        "two": {"last_m": {"egress": self.bot}}}

    def check(self, prev=None):
        findings, _, stamps = e.assess(self.cfg, self.metrics, 1000)
        return e.advance(prev or {}, findings, stamps)

    def test_normal(self):
        self.assertIsNone(self.check()[0])

    def test_incident_no_dns_change(self):
        old = copy.deepcopy(self.cfg)
        self.panel["routes"]["node"] = "198.51.100.10"
        self.bot["routes"]["api"] = "198.51.100.11"
        self.panel["nodes"] = [12, 0, 12]
        msg, state = self.check()
        for part in ["192.0.2.1", "198.51.100.10", "198.51.100.11", "0/12"]:
            self.assertIn(part, msg)
        self.assertIsNone(self.check(state)[0])
        self.assertEqual(self.cfg, old)
        self.setUp()
        msg, state = self.check(state)
        self.assertIn("✅", msg)
        self.assertIsNone(self.check(state)[0])

    def test_some_routes(self):
        self.cfg["panel"]["routes"]["backup"] = "192.0.2.1"
        self.panel["routes"]["backup"] = "198.51.100.9"
        self.assertIn("backup", self.check()[0])

    def test_bad_samples(self):
        for ts in (789, 1001, None, "900", []):
            self.bot["ts"] = ts
            self.assertIn("нет свежих", self.check()[0])

    def test_untrusted_ip(self):
        for value in (None, {}, "bad<script>", "127.0.0.1", 1, "::1", "0.0.0.0"):
            self.panel["routes"]["node"] = value
            msg, _ = self.check()
            self.assertIn("нет данных", msg)
            self.assertNotIn("<script>", msg)

    def test_disabled_or_missing_node(self):
        self.panel["nodes"] = [11, 11, 0]
        self.assertIn("ожидается 12", self.check()[0])

    def test_no_false_recovery(self):
        self.panel["nodes"] = [12, 0, 12]
        _, state = self.check()
        self.panel["ts"] = 400
        msg, state = self.check(state)
        self.assertNotIn("✅", msg)
        self.assertIn("panel.nodes", state["sent"])

    def test_distinct_samples(self):
        self.bot["api"] = "mapping"
        msg, state = self.check()
        self.assertIsNone(msg)
        self.assertIsNone(self.check(state)[0])
        self.bot["ts"] += 60
        self.assertIn("привязка", self.check(state)[0])

    def test_invalid_stats(self):
        for stats in (None, [1, 2, 0], [1, 1, 4], ["bad", 0, 0], [12, False, 1]):
            self.panel["nodes"] = stats
            self.assertIn("panel.db", e.assess(self.cfg, self.metrics, 1000)[0])

    def test_no_shell(self):
        with patch.object(e, "run", return_value='[{"prefsrc": "192.0.2.1"}]') as run:
            s = e.sample({"targets": {"a": "192.0.2.4", "b": "invalid; exit"}, "role": "other"})
            self.assertEqual(s["routes"], {"a": "192.0.2.1", "b": None})
            run.assert_called_once_with("/usr/sbin/ip", "-j", "-4", "route", "get", "192.0.2.4")

    def test_delivery_retry(self):
        with tempfile.TemporaryDirectory() as d, patch.object(e, "STATE", Path(d)/"state"), \
             patch.object(e, "METRICS", Path(d)/"missing"), patch.object(e, "deliver", side_effect=[False, True]) as tg:
            self.assertEqual(e.evaluate(self.cfg, "check"), 2)
            self.assertFalse(e.STATE.exists())
            self.assertEqual(e.evaluate(self.cfg, "check"), 0)
            self.assertEqual(e.evaluate(self.cfg, "check"), 0)
            self.assertEqual(tg.call_count, 2)


if __name__ == "__main__":
    unittest.main()
