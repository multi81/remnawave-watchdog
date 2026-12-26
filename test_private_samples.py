import tempfile
import unittest
import os
from pathlib import Path
from unittest.mock import patch
import ddos_collect as c


class Samples(unittest.TestCase):
    def test_no_targets(self):
        import scanlists
        import shieldbot
        with tempfile.TemporaryDirectory() as td, patch.object(shieldbot, "hosts", return_value={}), patch.object(scanlists, "DIR", td), patch.object(scanlists, "run") as distribute:
            files = [Path(td)/("skipa."+tail) for tail in ("list", "pending.json")]
            for f in files:
                f.write_bytes(b"untouched")
            for args in ([], ["--accept", "skipa:"+"1"*64]):
                with self.assertRaisesRegex(ValueError, "получателей"):
                    scanlists.execute(args)
            distribute.assert_not_called()
            self.assertTrue(all(f.read_bytes()==b"untouched" for f in files))

    def test_roster(self):
        import json
        import shieldbot
        with tempfile.TemporaryDirectory() as td, patch.object(shieldbot, "ETC", td):
            hosts = [{"name":"demo", "host":"example.org"}]
            f = Path(td)/"ddos.json"
            f.write_text(json.dumps({"hosts":hosts}))
            self.assertEqual(list(shieldbot.hosts()), ["demo"])
            for other in ({"name":"DEMO","host":"example.net"}, {"name":"", "host":"example.org"}, {}):
                f.write_text(json.dumps({"hosts":hosts+[other]}))
                self.assertEqual(shieldbot.hosts(), {})

    def test_late_log_and_gap(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            with patch.object(c, "XRAY_LOG", str(p/"log")), patch.object(c, "CLIENTS_FILE", str(p/"clients")):
                self.assertIsNone(c.client_reader(None))
                (p/"log").touch()
                reader = c.client_reader(None)
                self.assertTrue(reader.read(1000))
                reader.save()
                self.assertEqual(reader.continuous_since, 1000)
                reader = c.client_reader(None)
                reader.read(1020)
                self.assertEqual(reader.continuous_since, 1000)
                reader.read(1300)
                self.assertEqual(reader.continuous_since, 1300)
                if os.name == "posix":
                    self.assertEqual((p/"clients").stat().st_mode & 0o777, 0o600)
                with self.assertRaises(TypeError):
                    c.save_private(str(p/"out"), object())
                self.assertFalse(list(p.glob(".sample-*")))


if __name__ == "__main__":
    unittest.main()
