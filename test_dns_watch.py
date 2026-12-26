import unittest
from unittest.mock import patch
import subprocess
import dns_watch as d


class TestDNS(unittest.TestCase):
    def test_answers(self):
        answer = "status: NOERROR,\n;; flags: qr ra ad;\nx. 51 IN A "
        for ip in ("0.0.0.0", "127.0.0.1", "10.1.2.3", "224.1.1.1", "999.1.1.1"):
            self.assertNotEqual(d.classify("x", answer+ip, True), "ok")
        self.assertEqual(d.classify(d.SIGNED, answer+"1.1.1.1", True), "ok")
        self.assertEqual(d.classify(d.SIGNED, answer.replace(" ad", "")+"1.1.1.1", True), "ad_missing")
        self.assertEqual(d.classify(d.BOGUS, answer+"1.1.1.1", True), "bogus_accepted")
        self.assertEqual(d.classify(d.BOGUS, "status: SERVFAIL", True), "ok")
        for code in ("NXDOMAIN", "SERVFAIL", "REFUSED"):
            self.assertEqual(d.classify("x", "status: "+code, True), code)

    @patch("dns_watch.subprocess.run")
    def test_failure(self, run):
        for exc, expected in ((FileNotFoundError(), "tool_error"), (subprocess.TimeoutExpired("dig", 5), "timeout")):
            run.side_effect = exc
            self.assertEqual(d.probe("x", "127.0.0.1", 53, True)["code"], expected)
            self.assertEqual(d.counters(), {})

    @patch("dns_watch.probe", return_value={"code": "ok", "ms": 10})
    def test_health(self, probe):
        data = d.collect("127.0.0.1", 15535, True)
        self.assertEqual(data["issues"], [])
        self.assertEqual(d.summarize(data, data["at"]+901), ["stale"])
        data["stats_requested"] = True
        data["checks"].pop(d.SIGNED)
        data["checks"]["ya.ru"] = dict(code="ok", ms=1600)
        self.assertEqual(set(d.summarize(data, data["at"])), {"stats_incomplete", "ya.ru/slow", d.SIGNED+"/missing"})

    @patch("dns_watch.subprocess.run")
    def test_metrics(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "total.num.queries=10\nother=25")
        self.assertEqual(d.counters(), {"total.num.queries": 10})
        self.assertEqual(run.call_args.args[0][-1], "stats_noreset")

    def test_compare(self):
        old = dict(at=100, target="unbound", stats=dict.fromkeys(d.COUNTERS, 0))
        data = dict(at=110, target="unbound", stats_requested=True, issues=[],
                    stats=dict(zip(d.COUNTERS, (20, 15, 4, 1, 0, 5))))
        d.compare(data, old)
        self.assertEqual((data["qps"], data["cache_pct"]), (2, 75))
        self.assertEqual(data["issues"], ["queue_overflow"])
        old["stats"][d.COUNTERS[0]] = 100
        d.compare(data, old)
        self.assertIn("counter_reset", data["issues"])
        old["at"] = 120
        d.compare(data, old)
        self.assertIn("stale_or_mismatched", data["issues"])

    @patch("dns_watch.probe")
    def test_global_failure(self, probe):
        probe.side_effect = lambda name, *args: dict(code="ok" if name == d.BOGUS else "SERVFAIL", ms=5)
        data = d.collect("127.0.0.1", 15535, True)
        self.assertIn(d.BOGUS+"/bogus_inconclusive", data["issues"])


if __name__ == "__main__":
    unittest.main()
