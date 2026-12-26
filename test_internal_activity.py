import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import internal_activity as a
import threats


class Activity(unittest.TestCase):
    now = 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "access.log"
        self.path.touch()
        folder = self.root / "scanners"
        folder.mkdir()
        f = folder / "skipa.list"
        f.write_text("192.0.2.5/32")
        os.utime(f, (self.now, self.now))

    def line(self, dest="198.51.100.42:443", uid="90817263", tag="DIRECT", src="192.0.2.5", age=1, net="tcp"):
        ts = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(self.now-age))
        return f"{ts}.012345 from {src}:1025 accepted {net}:{dest} [IN >> {tag}] email: {uid}\n"

    def report(self, lines):
        self.path.write_bytes("".join(lines).encode())
        return threats.report(self.root, self.now, self.path)

    def test_vertical(self):
        r = self.report(self.line(f"198.51.100.42:{n}") for n in range(1, 21))
        self.assertIn("вертикальное", r["rows"][0]["events"][0]["label"])

    def test_horizontal(self):
        r = self.report(self.line(f"198.51.100.{n}:1234") for n in range(1, 45))
        self.assertIn("горизонтальное", r["rows"][0]["events"][0]["label"])

    def test_no_nat_merge(self):
        r = self.report(self.line(f"198.51.100.42:{n}", uid=str(n % 2)) for n in range(1, 23))
        self.assertEqual([x["risk"] for x in r["rows"]], [0, 0])
        self.assertTrue(all(x["matches"] == ["skipa"] for x in r["rows"]))

    def test_multiple_sources(self):
        r = self.report([self.line(), self.line(src="192.0.2.6")])["rows"][0]
        self.assertEqual((r["source_count"], r["matched_sources"], r["risk"]), (2, 1, 0))

    def test_common(self):
        for port in (53, 443, 80, 3478, 27015):
            r = self.report(self.line(f"198.51.100.{n}:{port}") for n in range(1, 45))
            self.assertEqual(r["rows"][0]["risk"], 0)

    def test_repeated(self):
        r = self.report([self.line()] * 120)
        self.assertEqual(r["rows"][0]["risk"], 1)
        self.assertNotIn("флуд", str(r))

    def test_internal(self):
        r = self.report([self.line("[::ffff:10.1.2.3]:555", tag="BLOCK")] * 22)
        self.assertIn("меткой запрета", str(r))
        self.assertNotIn("ошибки соединений", str(r))

    def test_service(self):
        (self.root/"service-policy.json").write_text('[{"network":"fd00::/8","ports":[443]}]')
        r = self.report([self.line("[fd00::3]:443", src="[2001:db8::1]")])
        self.assertIn("служебным", str(r))
        self.assertNotIn("fd00", str(r))

    def test_invalid_policy(self):
        (self.root/"service-policy.json").write_text('[{"network":"0.0.0.0/0","ports":[443]}]')
        with self.assertRaises(ValueError):
            self.report([])

    def test_forgery(self):
        rows = [self.line().replace(" accepted ", " rejected reason accepted "),
                self.line(uid="demo"), self.line("test:0"), self.line("test:65536"),
                self.line("a:1 [x >> TORRENT] email: 123 foo:2"), self.line(age=-5),
                self.line(age=300), self.line().strip()]
        self.assertEqual(self.report(rows)["rows"], [])

    def test_common_visible(self):
        r = self.report(self.line(f"198.51.100.{n}:443") for n in range(1, 45))
        self.assertIn("распространённом порту", str(r))
        self.assertEqual(r["rows"][0]["risk"], 0)

    def test_untrusted_line(self):
        self.path.write_bytes(self.line().encode().replace(b"198", b"\xff"))
        self.assertEqual(threats.report(self.root, self.now, self.path)["access"]["accepted"], 0)

    def test_partial_tail(self):
        self.path.write_bytes(b"x"*9000+b"\n"+self.line().encode()+b"half line")
        r = threats.report(self.root, self.now, self.path)
        self.assertEqual((r["access"]["accepted"], r["access"]["ignored"]), (1, 2))

    def test_protocol(self):
        r = self.report(self.line(f"198.51.100.42:{n}", net="tcp" if n % 2 else "udp") for n in range(1, 25))
        self.assertEqual(r["rows"][0]["risk"], 0)

    def test_torrent(self):
        r = self.report([self.line(tag="TORRENT")]*5)
        self.assertIn("P2P", str(r))

    def test_bounded(self):
        with patch.object(a, "MAX_EVENTS", 2):
            r = self.report([self.line()]*5)
            self.assertEqual(r["access"]["accepted"], 2)
            self.assertTrue(r["access"]["limited"])
        with patch.object(a, "LIMIT", len(self.line())+4):
            r = self.report([self.line()]*5)
            self.assertEqual(r["access"]["accepted"], 1)
            self.assertTrue(r["access"]["truncated"])

    @patch("socket.socket", side_effect=AssertionError)
    @patch("socket.getaddrinfo", side_effect=AssertionError)
    @patch("subprocess.run", side_effect=AssertionError)
    def test_privacy(self, *args):
        r = self.report([self.line("private.example.org:443"), self.line()])
        self.assertEqual(r["access"]["names"], 1)
        text = json.dumps(r) + str(list(threats.render(r)))
        for s in ("90817263", "192.0.2.5", "private.example.org", "198.51.100.42"):
            self.assertNotIn(s, text)

    def counters(self, **kw):
        (self.root/"session_metrics.json").write_text(json.dumps(dict(sessions={"90817263": dict(ts=self.now, **kw)})))
        return self.report([self.line()])["rows"][0]

    def test_outcomes(self):
        self.assertIn("Массовые ошибки", str(self.counters(attempts=50, failed=40)))
        self.assertIn("лимит", str(self.counters(peak_sessions=15, session_limit=10)))
        self.assertIn("флуд", str(self.counters(egress_pps=20000, usual_pps=200, baseline_days=7)))
        self.assertIn("компрометация", str(self.counters(requests=2000, usual_requests=100,
                                                        baseline_days=7, auth_alerts=1)))

    def test_no_baseline(self):
        self.assertEqual(self.counters(requests=20000, usual_requests=10, baseline_days=1)["risk"], 0)

    def test_invalid_counter(self):
        with self.assertRaises(ValueError):
            self.counters(attempts=1, failed=2)
        with self.assertRaises(ValueError):
            self.counters(peak_sessions=True)

    def test_corporate(self):
        (self.root/"signals.json").write_text(json.dumps(dict(signals={"90817263": dict(ts=self.now, profile="corporate")})))
        self.assertEqual(self.report([self.line()])["rows"][0]["risk"], 0)
        self.assertEqual(self.report(self.line(f"198.51.100.42:{n}") for n in range(1, 21))["rows"][0]["risk"], 2)


if __name__ == "__main__":
    unittest.main()
