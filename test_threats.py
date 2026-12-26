import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import threats as t


class TestObserve(unittest.TestCase):
    now = 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "scanners"
        self.folder.mkdir()
        for name in t.SOURCES:
            self.feed(name, "192.0.2.14/32" if name == "skipa" else "2001:db8::/48")

    def feed(self, name, data, age=0):
        p = self.folder / (name + ".list")
        p.write_text(data, encoding="utf8")
        os.utime(p, (self.now-age, self.now-age))

    def put(self, name, **data):
        (self.root / (name+".json")).write_text(json.dumps(data), encoding="utf8")

    def run_report(self):
        return t.report(self.root, self.now)

    def signal(self, profile="corporate", flags=(), ip="192.0.2.14"):
        self.put("signals", signals={"SECRET": dict(ts=self.now, profile=profile, flags=flags, source_ip=ip)})
        return self.run_report()["rows"][0]

    def test_shared_office(self):
        a = self.signal()
        self.assertEqual(a["matches"], ["skipa"])
        self.assertEqual(a["risk"], 0)
        self.assertEqual(a["events"], self.signal(ip="192.0.2.15")["events"])

    def test_shared_address_no_join(self):
        record = dict(ts=self.now, source_ip="192.0.2.14")
        self.put("signals", signals={"a": record, "b": dict(record, flags=["auth_anomaly", "profile_shift"])})
        data = self.run_report()
        self.assertEqual([x["risk"] for x in data["rows"]], [2, 0])

    def test_no_profile_bias(self):
        for p in t.PROFILES:
            self.assertEqual(self.signal(p)["risk"], 0)
            self.assertEqual(self.signal(p, ["service_denied", "repeated"])["risk"], 2)

    def test_lists_v6(self):
        self.assertEqual(len(self.signal(ip="2001:db8::1")["matches"]), len(t.SOURCES)-1)
        self.assertEqual(self.signal(ip="::ffff:192.0.2.14")["matches"], ["skipa"])

    def test_partial(self):
        self.feed("skipa", "192.0.2.0/24", 180000)
        self.feed("antiscanner", "0.0.0.0/0")
        (self.folder/"behavior.list").unlink()
        r = self.signal()
        self.assertEqual((r["matches"], r["coverage"]), ([], "partial"))
        data = self.run_report()["lists"]
        self.assertEqual([data[k] for k in ("skipa", "antiscanner", "behavior")], ["stale", "invalid", "missing"])

    def test_no_lists(self):
        for f in self.folder.iterdir():
            f.unlink()
        self.assertEqual(self.signal()["coverage"], "unavailable")

    def test_unknown_ip(self):
        self.assertEqual(self.signal(ip=None)["coverage"], "no_ip")
        self.assertEqual(self.signal(ip="SECRET")["coverage"], "invalid_ip")

    def test_false_positive(self):
        self.assertEqual(self.signal(flags=["game", "fanout"])["risk"], 0)
        self.assertEqual(self.signal(flags=["fanout"])["risk"], 1)

    def test_scan_distinct_windows(self):
        entry = [self.now, 70, "-", 1, 0]
        self.put("torrent_state", hist={"SECRET": [entry, entry]})
        self.assertEqual(self.signal()["risk"], 1)
        self.put("torrent_state", hist={"SECRET": [entry, [self.now-301, 50, "-", 1, 0]]})
        r = self.signal()
        self.assertEqual(r["risk"], 2)
        self.assertEqual(len(r["events"]), 1)

    def test_p2p(self):
        self.put("torrent_state", hist={"SECRET": [[self.now, 75, "-", 0, 0]]})
        self.assertIn("P2P", self.run_report()["rows"][0]["events"][0]["label"])

    def test_stale(self):
        self.put("signals", signals={"SECRET": dict(ts=self.now-601, flags=["closed_ports"], source_ip="192.0.2.14")})
        self.assertEqual(self.run_report()["rows"][0]["matches"], [])
        self.assertFalse(t.fresh(self.now+1, self.now, 600))

    def test_ddos(self):
        for kind in t.TYPES:
            attack = dict(type=kind, severity="critical")
            row = dict(verdict="attack", last_ts=self.now, attack=attack)
            events, _ = t.host(row, self.now)
            self.assertEqual(events[0]["risk"], 4)
            self.assertIn(kind, events[0]["label"])
            self.assertEqual(t.host(row, self.now+121)[0][0]["risk"], 1)

    def test_health(self):
        for state in ("health", "load", "offline", "stable"):
            self.assertLess(t.host(dict(verdict=state, last_ts=self.now), self.now)[0][0]["risk"], 3)

    def test_shield(self):
        sh = dict(loaded=True, suspects=[["192.0.2.15", 8], ["192.0.2.14", 1]])
        self.put("ddos_state", hosts={"SECRET": dict(verdict="stable", last_ts=self.now, last_m=dict(shield=sh))})
        rows = self.run_report()["rows"]
        self.assertEqual([r["matches"] for r in rows], [[], [], ["skipa"]])
        self.assertEqual(rows[2]["server"], rows[0]["number"])

    def test_clients_and_external(self):
        self.put("clients", ts=self.now, clients={"192.0.2.14": [self.now, "SECRET", 20],
                                                  "192.0.2.15": [self.now, "SECRET", 1]})
        self.put("behavior", ts=self.now, ips={"192.0.2.14": {"last": self.now},
                                              "2001:db8::": {"last": self.now},
                                              "192.0.2.16": {"last": self.now-86500}})
        r = self.run_report()
        a, b = r["groups"]["clients"], r["groups"]["external"]
        self.assertEqual((a["checked"], a["matches"]), (2, 1))
        self.assertEqual((b["checked"], b["matches"], b["ipv6_groups"]), (2, 2, 1))
        self.assertFalse(r["rows"])
        text = json.dumps(r) + str(list(t.render(r)))
        self.assertNotIn("SECRET", text)
        self.assertNotIn("192.0.2.14", text)

    def test_summary_legacy(self):
        f = self.folder / "summary.json"
        data = dict(ts=self.now, hosts={"SECRET": "ok"}, clients={})
        f.write_text(json.dumps(data))
        self.assertIsNone(self.run_report()["groups"]["summary"]["checked_hosts"])
        data["client_checks"] = {"SECRET": "unavailable"}
        f.write_text(json.dumps(data))
        self.assertEqual(self.run_report()["groups"]["summary"]["checked_hosts"], 0)

    def test_counts(self):
        obj = dict(ts=self.now, hosts={"node": "ok"}, clients={},
                   client_checks={"node": "ok"}, client_counts={"node": 44})
        (self.folder/"summary.json").write_text(json.dumps(obj))
        self.assertEqual(self.run_report()["groups"]["summary"]["address_records"], 44)

    def test_stale_clients(self):
        self.put("clients", ts=self.now-601, clients={"192.0.2.14": [self.now-700, "SECRET"]})
        self.assertEqual(self.run_report()["groups"]["clients"]["coverage"], "stale")

    def test_all_layers(self):
        self.put("clients", ts=self.now, clients={"192.0.2.14": [self.now, "SECRET"]})
        self.put("behavior", ts=self.now, ips={"192.0.2.14": dict(last=self.now)})
        self.put("ddos_state", hosts={"node": dict(last_ts=self.now, verdict="attack",
                                                   attack=dict(type=t.TYPES[0], severity="high"))})
        self.signal()
        r = self.run_report()
        self.assertEqual([x["risk"] for x in r["rows"]], [3, 0])
        self.assertEqual(len(r["groups"]), 2)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            self.signal(flags=["SECRET"])

    @patch("socket.socket", side_effect=AssertionError)
    @patch("subprocess.run", side_effect=AssertionError)
    def test_offline(self, *args):
        self.signal()
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for switch in ([], ["--json"]):
            buf = io.StringIO()
            with patch("time.time", return_value=self.now), contextlib.redirect_stdout(buf):
                self.assertEqual(t.main(["--sources", str(self.root)] + switch), 0)
            for x in ("SECRET", "192.0.2.14"):
                self.assertNotIn(x, buf.getvalue())
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})


if __name__ == "__main__":
    unittest.main()
