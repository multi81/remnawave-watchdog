"""Synthetic diagnostics, no host inventory or network required."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import client_health as health
import ddos_collect as agent
import ddoswatch as monitor


class Window(unittest.TestCase):
    def setUp(self):
        self.w = {}
        self.now = 200000
        self.sent = []

    def step(self, age=100, ino=1, size=50, seconds=60, ok=True, **extra):
        self.now += seconds
        row = dict(checked=self.now, start=self.now-age, ino=ino, size=size, **extra)
        health.observe(self.w, row, self.now)
        health.notify({"a<b": {"window": self.w}}, self.now,
                      lambda text: self.sent.append(text) or ("ok" if ok else "error"))

    def test_no_startup_spam(self):
        self.step()
        self.step(150)
        self.step(30, ino=2)
        self.step(90, ino=2)
        self.assertEqual(self.sent, [])
        self.assertFalse(self.w["full"])

    def test_rotation_and_truncate(self):
        self.step()
        self.step(ino=2)
        self.step(ino=2, size=2)
        self.assertEqual(self.sent, [])
        self.step(ino=2, size=3)
        self.step(ino=2, size=4)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("уменьшился", self.sent[0])
        self.assertIn("a&lt;b", self.sent[0])
        self.step(age=86400, ino=2, ready=False)
        self.assertEqual(len(self.sent), 1)
        self.step(age=86500, ino=2)
        self.step(age=86560, ino=2)
        self.assertEqual(len(self.sent), 2)
        self.assertIn("✅", self.sent[1])

    def test_stalled_without_rotation(self):
        for i in range(1450):
            self.step(age=i % 10000)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("полное окно не собрано", self.sent[0])
        self.assertNotIn("ротац", self.sent[0])

    def test_no_proof_from_replay_or_gap(self):
        self.step(rule="daily")
        self.step(seconds=0, rule="daily")
        self.step(ino=4, seconds=7200)
        self.step(ino=5)
        self.step(ino=5)
        self.assertEqual(self.sent, [])
        stale = dict(self.w)
        health.observe(self.w, dict(checked=self.now+100, start=1, ino=4, size=5), self.now)
        self.assertEqual(self.w, stale)

    def test_retry_and_group(self):
        self.step(rule="daily")
        self.step(rule="daily", ok=False)
        for _ in range(11):
            self.step(rule="daily")
        self.assertEqual(len(self.sent), 2)
        self.step()
        self.step()
        self.assertNotIn("✅", self.sent[-1])
        self.assertIn("неполное 1", health.overview({"n": {"window": self.w}}, self.now))

    def test_logrotate_exact_rule_first(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d)/"access.log"
            log.write_bytes(b"sample\n")
            config = Path(d)/"rotation"
            def get():
                return agent.window_sample(log, 100, 50, 7, log.stat().st_ino, False, config)
            wildcard = d + "/*.log {\n daily\n}\n"
            config.write_text(wildcard)
            self.assertEqual(get()["rule"], "daily")
            config.write_text(str(log) + " {\n weekly 0\n ignoreduplicates\n}\n" + wildcard)
            self.assertNotIn("rule", get())
            self.assertNotIn("sample", str(get()))
            self.assertIsNone(agent.window_sample(log, 100, 50, 7, -1, False, config))


class Receipts(unittest.TestCase):
    def setUp(self):
        self.sm = dict(ts=500, sha256="d"*64, hosts={"node": "error"}, nets=9)
        self.scan = dict(sha256="d"*64, updated=505, nets=9)
        self.sh = dict(scan=self.scan, loaded=True, at=510)
        self.hosts = {"node": dict(last_m=dict(ts=515, shield=self.sh))}

    def result(self, now=520):
        return health.delivery(self.sm, self.hosts, now)["node"]

    def test_exact_snapshot(self):
        self.assertEqual(self.result(), "ok")
        self.assertEqual(self.sm["hosts"]["node"], "error")
        self.assertEqual(self.result(900), "error")
        for value in (None, "z"*64, "d"*63, "a"*64):
            self.scan["sha256"] = value
            self.assertEqual(self.result(), "error")

    def test_batch_and_live_signals_are_separate(self):
        import json
        self.sm["notes"] = ["Сверка IP клиентов неполная.", "Другой сбой"]
        with tempfile.TemporaryDirectory() as tmp, patch.object(monitor.time, "time", return_value=520):
            path = Path(tmp)/"s"
            path.write_text(json.dumps(self.sm))
            issues, info = monitor.scan_lines(self.hosts, path)
            self.assertTrue(any("Другой сбой" in x for x in issues))
            self.assertTrue(any("При выпуске" in x for x in info))
            self.assertTrue(any("подтверждена позднее" in x for x in info))

    def test_delivery_gates(self):
        self.sh["loaded"] = False
        self.assertEqual(self.result(), "error")
        self.sh["loaded"] = True
        self.scan["updated"] = 499
        self.assertEqual(self.result(), "error")
        self.scan["updated"] = 505
        self.sm["sent"] = False
        self.assertEqual(self.result(), "error")
        self.sm["sent"] = True
        self.sm["hosts"]["node"] = "ok, partial"
        self.assertEqual(self.result(), "ok, partial")

    def test_report_and_legacy(self):
        import json
        with tempfile.TemporaryDirectory() as tmp, patch.object(monitor.time, "time", return_value=520):
            path = Path(tmp)/"s"
            path.write_text(json.dumps(self.sm))
            self.assertFalse(monitor.scan_lines(self.hosts, path)[0])
            del self.sm["sha256"]
            path.write_text(json.dumps(self.sm))
            self.assertTrue(monitor.scan_lines(self.hosts, path)[0])


if __name__ == "__main__":
    unittest.main()
