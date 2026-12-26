"""Doctor works on local fixtures. Never download a subscription or invoke a real service."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import inventory
import storozh as d


class TestDoctor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = int(time.time())
        self.reg = self.root / "registry.json"
        self.host = "192.0.2.14"
        self.name = "private-node"
        self.unit = "channel-watch.timer"
        self.out = {"tag": "proxy", "protocol": "vless",
                    "settings": {"vnext": [{"address": self.host, "port": 443, "users": [{"id": "SECRET"}]}]},
                    "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "test.example.org"}}}
        self.sub = [{"remarks": self.name, "outbounds": [self.out]}, {"remarks": "auto", "outbounds": []}]
        self.ch = {"name": self.name, "entry": self.host, "entry_port": 443, "security": "tls",
                   "sni": "test.example.org"}
        self.state = {"last_run": self.now, "channels": {self.name: {"status": "OK", "quality": "OK"}},
                      "nodes": {self.name: {"ok_ts": self.now}}}
        self.data = {"ddos.json": {"hosts": [{"name": self.name, "host": self.host}]},
                     "nodes.json": [{"name": self.name, "host": self.host, "beacon": "SECRET"}],
                     "services.json": {k: "active" for k in (self.unit, "channel-watch-build.timer",
                                                            "channel-watch-xray.service", "channel-watch-ddos.timer")},
                     "state.json": self.state, "channels.json": {"channels": [self.ch]},
                     "ddos_state.json": {"hosts": {self.name: {"last_ts": self.now,
                                          "shield": {"scan": {"mode": "count"}}}}},
                     "sub_status.json": {"ok": True, "ts": self.now},
                     "subscription.json": self.sub, "tiles.json": [self.name, "auto"]}
        self.dump()
        data = inventory.load_sources(self.root)
        inventory.save_new(self.reg, inventory.snapshot(data, inventory.observe(data)[0]))

    def dump(self):
        for name, value in self.data.items():
            (self.root / name).write_text(json.dumps(value), encoding="utf-8")

    def report(self, sections=("network",)):
        self.dump()
        report = d.Doctor(self.root, self.reg, self.now).run(sections)
        for value in (self.host, self.name, "SECRET", "test.example.org"):
            self.assertNotIn(value, json.dumps(report))
        return {r["code"]: r for r in report["checks"]}

    def test_healthy(self):
        self.assertTrue(all(v["status"] == "ok" for v in self.report().values()))

    def test_sites_and_messages(self):
        self.state["sites"] = {"SECRET": {"ts": self.now, "status": "DOWN"}, "other": {"ts": 0}}
        report = self.report()
        self.assertEqual(report["sites"]["passed"], 0)
        self.assertEqual(report["sites"]["total"], 1)
        self.assertNotIn("SECRET", d.describe(report["sites"]))
        self.assertIn("0 из 1", d.describe(report["sites"]))

    def test_offline(self):
        before = {f: f.read_bytes() for f in self.root.iterdir()}
        with patch("socket.socket", side_effect=AssertionError), patch("subprocess.run", side_effect=AssertionError):
            text = io.StringIO()
            with contextlib.redirect_stdout(text):
                code = d.main(["doctor", "--network", "--sources", str(self.root),
                               "--registry", str(self.reg), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(text.getvalue())["mode"], "snapshot")
        self.assertEqual(before, {f: f.read_bytes() for f in self.root.iterdir()})

    def test_move_two_removed(self):
        for i in ("old1", "old2"):
            self.data["tiles.json"].append(i)
            self.data["channels.json"]["channels"].append(dict(self.ch, name=i))
        self.ch["entry"] = "old.example.org"
        result = self.report()
        self.assertEqual(result["channel_set"]["status"], "warning")
        delta = result["sub_drift"]
        self.assertEqual((delta["obsolete"], delta["removed"], delta["changed"]), (2, 2, 1))

    def test_virtual_and_duplicate(self):
        self.sub.append({"remarks": "duplicate", "outbounds": [self.out]})
        tiles, seen = d.expected(self.sub)
        self.assertEqual((len(tiles), len(seen)), (3, 1))

    def test_timeout_and_future(self):
        self.state["last_run"] -= 601
        self.state["nodes"][self.name]["ok_ts"] += 200
        self.data["ddos_state.json"]["hosts"][self.name]["last_ts"] -= 121
        result = self.report()
        for code in ("probe_age", "beacons", "metrics"):
            self.assertEqual(result[code]["status"], "error")

    def test_disabled_timer_and_down(self):
        self.data["services.json"][self.unit] = "inactive"
        self.state["channels"][self.name]["status"] = "DOWN"
        self.state["unsent"] = ["SECRET"]
        result = self.report()
        self.assertEqual(result["services"]["failed"], [self.unit])
        self.assertEqual(result["channels"]["passed"], 0)
        self.assertEqual(result["telegram"]["queued"], 1)

    def test_invalid_isolated(self):
        self.data["state.json"] = {}
        self.data["subscription.json"] = {"error": "SECRET"}
        result = self.report()
        self.assertEqual(result["channels"]["status"], "error")
        self.assertEqual(result["sub_drift"]["status"], "error")
        self.assertEqual(result["metrics"]["status"], "ok")

    def test_missing_subscription(self):
        del self.data["subscription.json"]
        (self.root / "subscription.json").unlink()
        self.assertEqual(self.report()["sub_drift"]["status"], "warning")

    def test_scan_mode(self):
        self.data["ddos_state.json"]["hosts"][self.name]["shield"]["scan"]["mode"] = "drop"
        self.assertEqual(self.report()["scan_count"]["status"], "warning")

    def test_invalid_cert(self):
        (self.root / "identity.pem").write_text("invalid")
        self.assertEqual(self.report(["security"])["certificates"]["status"], "error")

    def test_expiry(self):
        (self.root / "identity.pem").write_text("fixture")
        times = {"notBefore": "Jan  1 00:00:00 2025 GMT", "notAfter": "Jan  1 00:00:00 2027 GMT"}
        with patch("ssl._ssl._test_decode_cert", return_value=times):
            self.now = d.ssl.cert_time_to_seconds(times["notAfter"]) - 86400
            self.assertEqual(self.report(["security"])["certificates"]["expiring"], 1)
            self.now += 86400
            self.assertEqual(self.report(["security"])["certificates"]["invalid"], 1)

    def test_no_registry_and_bad_registry(self):
        self.assertEqual(d.Doctor(self.root).run([])["status"], "warning")
        self.reg.write_text("null")
        self.assertEqual(d.Doctor(self.root, self.reg).run([])["status"], "error")


if __name__ == "__main__":
    unittest.main()
