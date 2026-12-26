"""Offline reconciliation and fail-closed migration tests."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import inventory as v


class Registry(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.reg = self.root / "registry.json"
        self.next = self.root / "next.json"
        self.now = int(time.time())
        self.data = {
            "ddos.json": {"hosts": [], "key": "SECRET"},
            "nodes.json": [],
            "inventory.json": [],
            "policy.json": {},
            "ip-state.json": {"last_run": self.now, "routes": {}},
            "trust.json": {"nodes": {}, "fixedShield": ["SECRET"]},
        }
        for i in range(1, 17):
            name, tag, domain = f"Server {i}", f"edge{i}", f"edge{i}.example.org"
            ip = f"192.0.2.{i}"
            self.data["ddos.json"]["hosts"].append(dict(name=name, host=ip, note="SECRET"))
            mode = "auto" if i <= 11 else "notify"
            self.data["inventory.json"].append(dict(name=name, tag=tag, domain=domain, mode=mode))
            self.data["policy.json"][domain] = dict(name=name, tag=tag, base=ip, port=22, mode=mode)
            if i <= 11:
                self.data["nodes.json"].append(dict(name=tag, host=ip, beacon="https://invalid/SECRET"))
                self.data["trust.json"]["nodes"][tag.upper()] = ip
        self.dump()

    def dump(self):
        for name, value in self.data.items():
            (self.root / name).write_text(json.dumps(value), encoding="utf-8")

    def cli(self, command, status=0, registry=None):
        args = [command, "--sources", str(self.root), "--json"]
        if command != "plan":
            args += ["--registry", str(registry or self.reg)]
        if command == "propose":
            args += ["--output", str(self.next)]
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            self.assertEqual(v.main(args), status, text.getvalue())
        for private in ["SECRET", "192.0.2.", "example.org", "Server 1", str(self.root)]:
            self.assertNotIn(private, text.getvalue())
        return json.loads(text.getvalue())

    def codes(self):
        return {r["code"] for r in v.compare(self.data)["issues"]}

    def test_round_trip(self):
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        self.assertEqual(self.cli("plan")["count"], 16)
        self.assertEqual(set(before), set(self.root.iterdir()))
        self.cli("init")
        self.assertNotIn("SECRET", self.reg.read_text())
        self.assertEqual(len({r["id"] for r in v.read(self.reg)["servers"]}), 16)
        if os.name == "posix":
            self.assertEqual(self.reg.stat().st_mode & 0o777, 0o600)
        self.cli("check")
        self.cli("init", 2)
        self.assertTrue(all(p.read_bytes() == b for p, b in before.items()))

    def test_order_and_metadata(self):
        self.cli("init")
        book = v.read(self.reg)
        book["servers"][0].update(roles=["vpn", "gateway"], groups=["pilot"], components={"beacon": "1.2.3"})
        self.reg.write_text(json.dumps(book))
        self.data["ddos.json"]["hosts"].reverse()
        self.dump()
        self.cli("check")
        self.cli("propose")
        self.assertEqual(book, v.read(self.next))

    def test_change_with_stable_identity(self):
        self.cli("init")
        prior = self.reg.read_bytes()
        ip = "198.51.100.45"
        self.data["ddos.json"]["hosts"][0]["host"] = ip
        self.data["nodes.json"][0]["host"] = ip
        self.data["policy.json"]["edge1.example.org"]["base"] = ip
        self.data["trust.json"]["nodes"]["EDGE1"] = ip
        self.dump()
        changes = self.cli("check", 1)["issues"]
        self.assertEqual({row["field"] for row in changes}, {"host", "beacon_host"})
        self.cli("propose")
        self.cli("check", registry=self.next)
        self.assertEqual(self.reg.read_bytes(), prior)
        self.assertEqual(v.read(self.reg)["servers"][0]["id"], v.read(self.next)["servers"][0]["id"])
        self.cli("propose", 2)

    def test_trust_and_poll_are_distinct(self):
        self.data["ip-state.json"]["routes"]["edge1.example.org"] = "198.51.100.12"
        self.assertEqual(self.codes(), {"poll_address_changed", "trust_address_mismatch"})
        self.dump()
        self.cli("init", 1)
        self.assertFalse(self.reg.exists())

    def test_dns_warning_and_collision(self):
        state = self.data["ip-state.json"]
        state["dns_fail"] = {"x": 1}
        state["routes"]["edge1.example.org"] = "192.0.2.2"
        self.assertTrue({"dns_warning", "poll_address_collision"} <= self.codes())

    def test_synthetic_gateway(self):
        self.cli("init")
        book = v.read(self.reg)
        book["servers"][0].update(roles=["vpn", "gateway"], components={"router": "2.0"})
        self.reg.write_text(json.dumps(book))
        self.cli("check")
        book["servers"][0]["components"]["router"] = "https://invalid/SECRET"
        self.reg.write_text(json.dumps(book))
        self.cli("check", 2)

    def test_conflicts(self):
        self.data["ddos.json"]["hosts"][1]["host"] = "192.0.2.1"
        self.assertTrue({"shared_endpoint", "beacon_address_mismatch", "policy_base_mismatch"} <= self.codes())
        self.data["ip-state.json"]["routes"]["edge12.example.org"] = "192.0.2.2"
        self.assertIn("route_requires_review", self.codes())

    def test_stale(self):
        self.data["ip-state.json"].update(locked=True, pending={"x": {}}, last_run=self.now - 800)
        self.assertEqual(self.codes(), {"dns_locked", "dns_pending", "dns_state_stale"})

    def test_source_disappears(self):
        self.cli("init")
        (self.root / "nodes.json").unlink()
        self.assertIn("source_removed", {r["code"] for r in self.cli("check", 1)["issues"]})
        self.cli("propose", 2)
        self.assertFalse(self.next.exists())

    def test_rename_is_not_an_ip_match(self):
        self.data = {"ddos.json": self.data["ddos.json"]}
        for name in v.SOURCES[1:]:
            (self.root / name).unlink()
        self.cli("init")
        self.data["ddos.json"]["hosts"][0]["name"] = "Replacement"
        self.dump()
        self.assertEqual({r["code"] for r in self.cli("check", 1)["issues"]}, {"new_server", "server_missing"})
        self.cli("propose", 2)

    def test_ambiguity(self):
        self.data["ddos.json"]["hosts"][1]["name"] = "SERVER 1"
        self.dump()
        self.cli("init", 2)
        self.data["ddos.json"]["hosts"][1]["name"] = "edge1"
        self.dump()
        self.cli("plan", 2)

    def test_corrupt_json(self):
        for text in ['{"hosts":[],"hosts":[]}', '{"name":"SECRET"', 'null', '[]', '{"hosts":[null]}']:
            (self.root / "ddos.json").write_text(text)
            self.cli("init", 2)

    def test_invalid_registry(self):
        self.cli("init")
        original = v.read(self.reg)
        for field, value in [("id", original["servers"][1]["id"]), ("groups", ["a", "A"]),
                             ("roles", ["owner"]), ("token", "SECRET"), ("ssh_port", True)]:
            book = copy.deepcopy(original)
            book["servers"][0][field] = value
            self.reg.write_text(json.dumps(book))
            self.cli("check", 2)

    def test_invalid_input(self):
        for value in ["https://invalid/SECRET", "999.1.1.1", "127.1", "a@b", None]:
            self.data["ddos.json"]["hosts"][0]["host"] = value
            self.dump()
            self.cli("plan", 2)

    def test_write_failures(self):
        self.cli("init", 2, self.root / "ddos.json")
        with patch.object(os, "link", side_effect=OSError):
            self.cli("init", 2)
        self.assertFalse(self.reg.exists())
        self.assertFalse(list(self.root.glob(".inventory-*")))

    def test_no_network(self):
        with patch("socket.socket", side_effect=AssertionError), patch("subprocess.Popen", side_effect=AssertionError):
            self.cli("init")
            self.cli("check")


if __name__ == "__main__":
    unittest.main()
