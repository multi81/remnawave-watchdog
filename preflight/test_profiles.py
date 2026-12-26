import unittest
from unittest.mock import patch
import io
import json
import profiles as p
import node_preflight as n


def fixture(ram=1967, buffer=64, free=4000):
    k = dict(zip(p.KNOBS, ["bbr", "0"] + [str(buffer * 1024**2)]*4 + ["100000", "65536"]))
    return dict(ram={"MemTotal": ram}, disk=[10000, 10000-free, free], knobs=k, qdisc=["fq"])


class TestProfiles(unittest.TestCase):
    def test_sizes(self):
        for mem, mb in [(961, 16), (1967, 64), (3915, 64)]:
            v = p.assess("vpn", fixture(mem, mb))
            self.assertEqual(v["new_node_buffer_MiB"], mb)
            self.assertEqual(v["decision"], "CANDIDATE")

    def test_preserve(self):
        raw = fixture(buffer=16)
        raw["qdisc"] = ["cake"]
        v = p.assess("vpn", raw)
        self.assertEqual(v["review"], ["verify_existing_buffer_override"])
        self.assertEqual(raw["qdisc"], ["cake"])

    def test_special(self):
        for role in p.CHECKS:
            v = p.assess(role, fixture())
            self.assertIsNone(v.get("new_node_buffer_MiB"))
            self.assertTrue(v["read_only"])
            self.assertEqual(v["decision"], "REVIEW")
            self.assertIn(p.CHECKS[role][0], v["checks"])

    def test_infrastructure(self):
        raw = fixture()
        raw["knobs"] = {}
        self.assertFalse(p.assess("infrastructure", raw)["review"])

    def test_ceiling(self):
        raw = fixture()
        for value, buckets in [(65536, 65536), (100000, 131072), (250000, 65536)]:
            raw["knobs"].update(zip(p.KNOBS[-2:], (value, buckets)))
            v = p.assess("vpn", raw)
            self.assertEqual(v["conntrack_floor"], max(value, buckets, 100000))
            self.assertEqual("check_conntrack" in v["review"], value < max(buckets, 100000))

    def test_insufficient(self):
        for raw in [fixture(ram=512), fixture(free=1420), fixture(ram=961)]:
            self.assertIsNone(p.assess("vpn-standard", raw)["new_node_buffer_MiB"])
        with self.assertRaises(ValueError):
            p.assess("invalid", fixture())

    def test_unknown(self):
        raw = fixture()
        raw["knobs"] = {}
        raw["qdisc"] = []
        self.assertEqual(len(p.assess("vpn", raw)["review"]), 5)

    def test_cli(self):
        with patch.object(n.sys, "platform", "linux"), patch.object(n.os, "geteuid", return_value=0, create=True), \
             patch.object(n, "inspect_agent", return_value={"decision":"KEEP"}), \
             patch.object(n, "inspect_journal", return_value={"decision":"KEEP"}), \
             patch.object(p, "collect", return_value=fixture()), patch("sys.stdout", new_callable=io.StringIO) as f:
            with patch.object(n.sys, "argv", ["tool", "--profile", "managed"]):
                self.assertEqual(n.main(), 0)
                self.assertIn("service_health", json.loads(f.getvalue())["profile"]["checks"])
            f.seek(0)
            f.truncate()
            with patch.object(n.sys, "argv", ["tool"]):
                self.assertEqual(n.main(), 0)
                self.assertNotIn("profile", json.loads(f.getvalue()))


if __name__ == "__main__":
    unittest.main()
