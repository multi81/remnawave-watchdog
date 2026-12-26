import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import security_audit as a
import storozh as d

RULES = "Status: active\nDefault: deny (incoming)\n22/tcp ALLOW IN 192.0.2.1\n"
SSH = "port 22\npubkeyauthentication yes\npermitrootlogin yes\npasswordauthentication yes\nauthenticationmethods any"


class Audit(unittest.TestCase):
    def test_password(self):
        self.assertEqual(a.ssh_fields(SSH), ({22}, True, True))
        self.assertFalse(a.ssh_fields(SSH.replace("any", "publickey,password"))[2])

    def test_ufw(self):
        self.assertEqual(a.firewall(RULES, {22}), (True, True))
        self.assertIsNone(a.firewall(RULES, {22, 23})[1])
        self.assertFalse(a.firewall(RULES.replace("deny", "allow"), {22})[0])

    def test_broad(self):
        for line in ["22/tcp (v6) ALLOW IN Anywhere (v6)", "Anywhere ALLOW IN Anywhere", "22 LIMIT IN ::/0"]:
            self.assertFalse(a.firewall(RULES + line, {22})[1])

    def test_unknown(self):
        self.assertIsNone(a.firewall(RULES + "20:30/tcp ALLOW IN Anywhere", {22})[1])
        self.assertTrue(all(x[1] == "warning" for x in a.diagnose({}, 0)))

    def test_edge(self):
        self.assertEqual(a.edge_conflicts(RULES, {"22": ["192.0.2.1/32"]}), 0)
        self.assertEqual(a.edge_conflicts(RULES, {"22": ["192.0.2.2"]}), 2)
        with self.assertRaises(ValueError):
            a.edge_conflicts(RULES, {"22": ["192.0.2.1/24"]})

    def test_trust(self):
        reg = dict(nodes={"a": "192.0.2.1"}, fixedShield=["192.0.2.2"])
        args = reg, dict(allow=reg["fixedShield"]), "192.0.2.1/32"
        self.assertTrue(a.trust_consistent(*args, False))
        self.assertFalse(a.trust_consistent(*args, True))
        self.assertFalse(a.trust_consistent(*args[:2], "", False))

    @patch.object(a, "run", side_effect=OSError)
    def test_stopped_docker(self, run):
        with self.assertRaises(OSError):
            a.docker_publications()
        run.assert_called_once_with("/usr/bin/systemctl", "is-active", "--quiet", "docker.service")

    def test_docker(self):
        self.assertEqual(a.docker_count("0.0.0.0:90->6379/tcp, [::]:90->6379/tcp, 127.0.0.1:90->6379/tcp"), 2)

    def test_levels(self):
        for code, value, level in [("disk_free", 9, "error"), ("disk_free", 17, "warning"),
                                   ("failed_units", 1, "warning"), ("redundancy", 1, "warning"),
                                   ("root_password", True, "warning"), ("trust_files", False, "error")]:
            self.assertEqual(dict((k, l) for k, l, _ in a.diagnose({code: value}, 0))[code], level)

    def test_age(self):
        for t in (0, 1002, True):
            self.assertEqual(next(a.diagnose({"ts": t}, 1001))[1], "warning")

    @patch.object(a, "collect", side_effect=AssertionError)
    def test_offline(self, collect):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = dict(ts=20, disk_free="SECRET", reboot=False, docker_ports=True, extra="SECRET")
            path = root / "security.json"
            path.write_text(json.dumps(data))
            result = d.Doctor(root, now=21).run(["security"])
            self.assertNotIn("SECRET", json.dumps(result))
            self.assertEqual(path.read_text(), json.dumps(data))
            for item in result["checks"]:
                self.assertNotIn("SECRET", d.describe(item))
            collect.assert_not_called()

    def test_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            row = dict(name="test", base="192.0.2.1", mode="notify")
            (root / "ddos.json").write_text(json.dumps(dict(hosts=[dict(name="test", host=row["base"])])))
            for mode in ("notify", "auto"):
                row["mode"] = mode
                (root / "policy.json").write_text(json.dumps({"test.example.org": row}))
                r = d.Doctor(root).run([])
                status = {x["code"]: x["status"] for x in r["checks"]}
                self.assertEqual(status["inventory"], "ok" if mode == "notify" else "error")


if __name__ == "__main__":
    unittest.main()
