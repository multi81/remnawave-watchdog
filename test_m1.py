"""Offline release checks. No external lists, SSH or Telegram."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import scanlists as sl
import torrentwatch as tw


class LocalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        etc = patch.object(sl, "ETC", tmp.name)
        etc.start()
        self.addCleanup(etc.stop)
        self.now = 1800000000
        self.path = self.root / "skipa.list"
        self.pending = self.root / "skipa.pending.json"
        self.labels = self.root / "labels"
        self.old = "192.0.2.11/32\n"
        self.new = self.old + "9.9.9.9/32\n1.1.1.1/32\n"
        self.token = "skipa:" + sl.digest(self.new)
        for name in sl.LISTS:
            (self.root / (name + ".list")).write_text(self.old, newline="", encoding="utf-8")

    def sync(self, args=(), candidate=None):
        def fetch(name):
            if candidate is None:
                self.fail("unexpected download")
            return candidate if name == "skipa" else self.old

        return sl.run(args, fetcher=fetch, hosts={}, now=self.now, base=str(self.root),
                      resolve=lambda *args: [], self_addrs=[], send=None)

    def test_exact_copy(self):
        result = self.sync(candidate=self.new)
        self.assertIn(self.token, str(result["notes"]))
        self.assertEqual(self.path.read_text(), self.old)
        self.sync(["--dry", "--accept", self.token])
        self.assertTrue(self.pending.exists())
        self.sync(["--accept", self.token])
        self.assertEqual(self.path.read_text(), self.new)
        self.assertEqual(self.sync(["--dry"], self.new)["nets"], 1)  # DNS exclusions remain active
        self.assertEqual((self.root / "skipa.list.before").read_text(), self.old)
        with self.assertRaises(ValueError):
            self.sync(["--accept", self.token])

    def test_modified_or_superseded(self):
        self.sync(candidate=self.new)
        row = json.loads(self.pending.read_text())
        row["text"] += "198.51.100.15/32\n"
        self.pending.write_text(json.dumps(row))
        with self.assertRaises(ValueError):
            self.sync(["--accept", self.token])
        self.sync(candidate=row["text"])
        with self.assertRaises(ValueError):
            self.sync(["--accept", self.token])
        self.assertEqual(self.path.read_text(), self.old)

    def test_missing_and_changed_metadata(self):
        for bad in [None, "wrong", {}, {"ts": self.now}]:
            self.pending.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                self.sync(["--accept", self.token])

    def test_preflight_secrets(self):
        from tools.check_release import SECRET, PRIVATE
        self.assertTrue(SECRET.search(b"ghp_" + b"A" * 36))
        self.assertTrue(SECRET.search(b"-----BEGIN " + b"PRIVATE KEY-----"))
        self.assertTrue(PRIVATE.search("archive/secret.key"))
        self.assertFalse(PRIVATE.search("examples/site.example.json"))

    def test_invalid_args(self):
        self.sync(candidate=self.new)
        for args in (["--accept"], ["--accept", "skipa"], ["--accept", "../x:" + sl.digest(self.new)],
                     ["--accept", self.token] * 2, ["--accept", self.token, "--accept", "unknown"]):
            with self.assertRaises(ValueError):
                self.sync(args)
        self.assertEqual(self.path.read_text(), self.old)

    def test_stale(self):
        self.sync(candidate=self.new)
        self.now += 86401
        with self.assertRaises(ValueError):
            self.sync(["--accept", self.token])
        self.now -= 86401
        self.path.write_text("198.51.100.15/32\n")
        with self.assertRaises(ValueError):
            self.sync(["--accept", self.token])

    def test_dry(self):
        self.sync(["--dry"], self.new)
        self.assertFalse(self.pending.exists())
        self.assertFalse((self.root / "summary.json").exists())

    def test_cleanup(self):
        tw.save_label({"ts": self.now - 8 * 86400}, self.labels)
        tw.save_label({"ts": self.now - 7 * 86400}, self.labels)
        self.assertEqual(tw.maintain_labels(0, self.now, self.labels), 0)
        self.assertEqual(len(tw.load_labels(self.labels)), 2)
        original = self.labels.read_bytes()
        with patch.object(os, "replace", side_effect=OSError):
            with self.assertRaises(OSError):
                tw.maintain_labels(7, self.now, self.labels)
        self.assertEqual(self.labels.read_bytes(), original)
        self.assertEqual(tw.maintain_labels(7, self.now, self.labels), 1)
        self.assertEqual(len(tw.load_labels(self.labels)), 1)

    def test_settings(self):
        for days in [-1, True, 1, 6, 3651, "7", None]:
            (self.root / "torrent.json").write_text(json.dumps({"label_retention_days": days}))
            with self.assertRaises(ValueError):
                tw.cfg(self.root)

    def test_links(self):
        self.labels.write_text("unchanged")
        other = self.root / "other"
        os.link(self.labels, other)
        with self.assertRaises(OSError):
            tw.save_label({}, other)
        self.assertEqual(self.labels.read_text(), "unchanged")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_posix_mode(self):
        tw.save_label({"ts": self.now}, self.labels)
        self.assertEqual(self.labels.stat().st_mode & 0o777, 0o600)
        self.labels.chmod(0o644)
        tw.maintain_labels(0, self.now, self.labels)
        self.assertEqual(self.labels.stat().st_mode & 0o777, 0o600)
        other = self.root / "other"
        other.symlink_to(self.labels)
        with self.assertRaises(OSError):
            tw.save_label({}, other)


if __name__ == "__main__":
    unittest.main()
