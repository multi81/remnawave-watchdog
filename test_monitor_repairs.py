"""Regression checks with local fixtures only. No live DNS, SSH or firewall changes."""
import ipaddress
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import blockwatch
import shieldbot
import shield_ctl as ctl


def addr(i):
    return str(ipaddress.IPv4Address(0xC0000200 + i))


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.domain = "edge.example"
        self.h = dict(name="Edge", host=addr(1), port=22)
        self.policy = {self.domain: dict(name="Edge", base=addr(1), port=22,
                                         mode="auto", tag="edge-a")}
        self.state = dict(routes={self.domain: addr(2)}, answers={self.domain: addr(2)},
                          last_run=time.time(), pending={})

    def command(self, args):
        def read(path):
            return self.state if path == shieldbot.ROUTE_STATE else self.policy
        # The test range is reserved for documentation. Only simulate public routing.
        with patch.object(shieldbot, "_routing_file", side_effect=read), \
                patch.object(ipaddress.IPv4Address, "is_global", True):
            return shieldbot._scan_command("Edge", self.h, args, ["original"])

    def test_only_monitoring_uses_pin(self):
        for op in ("scanners-load", "scan-clients", "clients"):
            cmd = self.command([op])
            self.assertEqual(cmd[-2:], ["root@" + addr(2), op])
            for option in ("HostKeyAlias=node-edge-a", "StrictHostKeyChecking=yes",
                           "UpdateHostKeys=no", "IdentityAgent=none", "ClearAllForwardings=yes"):
                self.assertIn(option, cmd)
        self.assertEqual(self.command(["block"]), ["original"])
        with self.assertRaises(ValueError):
            self.command(["allow-sync"])

    def test_legacy_and_notify(self):
        self.policy[self.domain]["mode"] = "notify"
        self.assertEqual(self.command(["clients"]), ["original"])
        with patch.object(shieldbot, "_routing_file", side_effect=FileNotFoundError):
            self.assertEqual(shieldbot._scan_command("Edge", self.h, ["clients"], ["old"]), ["old"])

    def test_declines_unconfirmed_changes(self):
        for change in (dict(last_run=0), dict(last_run=time.time()+180), dict(locked=True),
                       dict(pending={self.domain: {}}), dict(answers={self.domain: addr(3)}),
                       dict(answers={self.domain: addr(2), "other": addr(2)})):
            with self.subTest(change=change), patch.dict(self.state, change), self.assertRaises(ValueError):
                self.command(["scanners-load"])
        self.policy[self.domain]["tag"] = "tag with spaces"
        with self.assertRaises(ValueError):
            self.command(["clients"])

    def test_no_ssh_on_broken_state(self):
        with patch.object(shieldbot, "_routing_file", side_effect=ValueError), \
                patch.object(shieldbot.subprocess, "run") as call:
            self.assertFalse(shieldbot.run_ctl("Edge", ["scan-clients"], {"Edge": self.h})["ok"])
            call.assert_not_called()


class LocalFiles(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.folder = Path(d.name)
        self.log = self.folder / "access.log"
        self.log.touch(mode=0o600)
        self.now = int(time.time())
        self.snapshot = dict(checked=self.now, continuous_since=self.now-86400,
                             pos=0, ino=self.log.stat().st_ino, clients={})
        self.line = (time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(self.now))
                     + " from tcp:" + addr(3) + ":123 accepted dst email: test\n").encode()

    def view(self, data, **changes):
        self.log.write_bytes(data)
        with patch.object(ctl, "ACCESS_LOG", str(self.log)):
            return ctl.client_view(dict(self.snapshot, **changes))

    def test_read_only_extension(self):
        clients, full = self.view(self.line * 2)
        self.assertTrue(full)
        self.assertEqual(clients[addr(3)], [self.now, "", 2])
        self.assertFalse(self.snapshot["clients"])
        with patch.object(ctl, "ACCESS_LOG", str(self.log)):
            self.assertFalse(ctl.full_map(self.snapshot))
        self.assertEqual(self.view(self.line.replace(b"accepted", b"rejected")), ({}, True))

    def test_incomplete_or_changed(self):
        for data in (self.line[:-1], self.line + b"bad\n", self.line * 1025,
                     self.line.replace(b"email:", b"bad:")):
            self.assertEqual(self.view(data), ({}, False))
        for attrs in (dict(ino=-1), dict(pos=2), dict(continuous_since=self.now-86399),
                      dict(checked=self.now-180), dict(pos=99999)):
            self.assertEqual(self.view(self.line, **attrs), ({}, False))

    @unittest.skipUnless(ctl.fcntl, "Linux file locking")
    def test_shared_lock_inode(self):
        p = self.folder / "guard.lock"
        p.touch(mode=0o600)
        fd = ctl.lock(str(p), read_only=True)
        try:
            self.assertTrue(os.path.samestat(p.stat(), os.fstat(fd)))
            with self.assertRaises(ctl.Busy):
                ctl.lock(str(p), wait=0)
        finally:
            ctl.unlock(fd)
        link = self.folder / "link"
        link.symlink_to(p)
        with self.assertRaises(OSError):
            ctl.lock(str(link), read_only=True)

    def test_secondary_list_preserves_history(self):
        sources = [x for x in blockwatch.SOURCES if x[0] in ("rkn_ip2", "rkn_net2")]
        full = addr(0) + "/16\n" + "".join(addr(i) + "\n" for i in range(12))
        def run(body, extra):
            def fetch(url, path, port):
                Path(path).write_text(body if url == sources[0][1] else extra)
                return True
            return blockwatch.lists_run(dict(ips={addr(5): "edge"}, names={}), [],
                                        work=str(self.folder), sources=sources, fetcher=fetch)
        r = run(full, "\n")
        meta = r["sources"]["rkn_net2"]
        self.assertFalse(meta["ok"])
        self.assertEqual((meta["fallback_n"], meta["fallback_hits"]), (1, 1))
        old = dict(lists=dict(hits={"rkn_net2": {"edge": "old"}}, last={"rkn_net2": 1}))
        blockwatch.lists_step(old, r)
        self.assertEqual(old["lists"]["hits"]["rkn_net2"], {"edge": "old"})
        self.assertEqual(old["lists"]["last"]["rkn_net2"], 1)
        for data in (run(full, addr(0)+"/24\n"), run("\n", "\n"), run(full.replace("/16", "/24"), "")):
            self.assertNotIn("fallback", data["sources"]["rkn_net2"])


if __name__ == "__main__":
    unittest.main()
