import json
from pathlib import Path
import unittest
from unittest.mock import patch

import node_preflight as n


class NodeStandard(unittest.TestCase):
    def test_exact_templates(self):
        n.check_templates()
        self.assertEqual(len(set(n.RULES)), 11)
        for method in ("guest-set-user-password", "guest-get-cpustats", "guest-get-disks",
                       "guest-get-fsinfo", "guest-fsfreeze-freeze", "guest-fsfreeze-thaw"):
            self.assertNotIn(method, n.RULES)

    def test_space(self):
        for total, free, used, expected in [(8853, 1426, 195, False), (8853, 2216, 198, True),
                                             (9994, 2328, 199, True), (20000, 4000, 200, False),
                                             (10000, 2208, 200, True), (10000, 2207, 200, False)]:
            self.assertEqual(n.journal_plan(total, free, used, "200M", False) == "PROPOSE_320", expected)

    def test_preserve(self):
        for cap in ("500M", "2G", "128M", None):
            self.assertEqual(n.journal_plan(28000, 12345, 80, cap, False), "KEEP_CURRENT")
        self.assertEqual(n.journal_plan(8000, 4100, 120, "320M", False), "ALREADY_320")

    def test_fresh(self):
        self.assertEqual(n.journal_plan(8000, 2408, 0, None, True), "PROPOSE_320")
        self.assertEqual(n.journal_plan(8000, 2407, 0, None, True), "KEEP_LOW_SPACE")
        self.assertEqual(n.journal_plan(8000, 4500, 600, None, True), "KEEP_CURRENT")

    def test_dependency(self):
        self.assertEqual(n.agent_plan("stock", True, 0, "unknown"), "CHECK_DEPENDENCY")
        self.assertEqual(n.agent_plan("stock", True, 0, "yes"), "KEEP_DIAGNOSTICS")
        self.assertEqual(n.agent_plan("stock", True, 1, "no"), "KEEP_DIAGNOSTICS")
        self.assertEqual(n.agent_plan("stock", True, 0, "no"), "PROPOSE_11")
        self.assertEqual(n.agent_plan("custom", False, 0, "no"), "REVIEW_CONFIGURATION")
        self.assertEqual(n.agent_plan("absent", False, 0, "no"), "NOT_INSTALLED")
        self.assertEqual(n.agent_plan("restricted", True, 0, "unknown"), "ALREADY_RESTRICTED")

    def test_guest_exec_logs_are_data(self):
        def probe(*args):
            if args[0] == "journalctl":
                return json.dumps({"MESSAGE": "guest-exec called: lsblk SECRET_EXAMPLE"})
            if args[1] == "cat":
                return "ExecStart=-" + n.QGA
            return {"LoadState": "loaded", "ActiveState": "active", "MainPID": "33",
                    "DropInPaths": ""}[args[-2]]
        with patch.object(n, "read", side_effect=probe), patch.object(Path, "is_file", return_value=True), \
                patch.object(Path, "exists", return_value=False), patch.object(Path, "samefile", return_value=True), \
                patch.object(Path, "read_bytes", return_value=n.QGA.encode() + b"\0"):
            out = n.inspect_agent("no")
            self.assertEqual(out["decision"], "KEEP_DIAGNOSTICS")
            self.assertNotIn("SECRET_EXAMPLE", json.dumps(out))

    def test_read_only(self):
        with patch.object(n.subprocess, "run") as call:
            n.read("systemctl", "show", n.UNIT)
            self.assertEqual(call.call_args.args[0][1], "show")
            self.assertFalse(call.call_args.kwargs.get("shell", False))
        for forbidden in ("systemctl restart", "--vacuum", "write_text(", ".unlink(", "os.system("):
            self.assertNotIn(forbidden, Path(n.__file__).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
