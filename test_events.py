import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import events as e


class Center(unittest.TestCase):
    now = 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.store = self.folder/"local"
        self.db = e.database(self.store, True)
        self.addCleanup(self.db.close)
        self.signal()

    def put(self, name, data):
        (self.folder/(name+".json")).write_text(json.dumps(data), encoding="utf8")

    def signal(self, profile="corporate", flags=None):
        self.put("signals", {"signals": {"PRIVATE_ID": dict(ts=self.now, profile=profile,
            source_ip="192.0.2.88", flags=["auth_anomaly"] if flags is None else flags)}})

    def collect(self, delta=0, origin=1):
        return e.collect(self.db, self.folder, origin, self.now+delta)

    def test_repeat(self):
        self.assertEqual(self.collect()["new"], 1)
        self.assertFalse(any(self.collect(5).values()))
        self.assertEqual(self.collect(301)["observed"], 1)
        self.assertEqual(e.cards(self.db, 1)[0]["repeats"], 2)

    def test_escalate(self):
        self.collect()
        self.signal(flags=["auth_anomaly","profile_shift"])
        self.assertEqual(self.collect(45)["escalated"], 1)
        self.assertEqual(e.cards(self.db)[0]["risk"], 2)

    def test_no_merge(self):
        self.collect()
        self.assertEqual(self.collect(origin=2)["new"], 1)
        self.assertEqual(len(e.cards(self.db)), 2)

    def test_privacy(self):
        self.collect()
        for data in (str(e.cards(self.db, 1)), str(list(self.db.iterdump())), e.preview(e.cards(self.db)[0])):
            self.assertNotIn("192.0.2.88", data)
            self.assertNotIn("PRIVATE_ID", data)

    def test_match_only(self):
        self.signal(flags=[])
        p = self.folder/"scanners"
        p.mkdir()
        f = p/"skipa.list"
        f.write_text("192.0.2.88/32")
        os.utime(f, (self.now,self.now))
        self.collect()
        self.assertEqual(e.cards(self.db)[0]["risk"], 0)

    def test_manual(self):
        self.collect()
        for action in ("watch","confirmed","resolved"):
            e.decide(self.db, 1, action, self.now+1)
        self.assertEqual(len(e.cards(self.db, 1)[0]["history"]), 4)
        self.assertEqual(self.collect(301)["new"], 1)

    def test_false_positive_not_whitelist(self):
        self.collect()
        e.decide(self.db, 1, "false_positive", self.now+10)
        self.assertEqual(self.collect(30)["new"], 0)
        self.signal(flags=["auth_anomaly","profile_shift"])
        self.assertEqual(self.collect(31)["new"], 1)

    def test_no_fake_recovery(self):
        self.collect()
        self.signal(flags=[])
        self.collect(302)
        self.assertEqual(e.cards(self.db)[0]["state"], "new")

    def test_expire(self):
        self.collect()
        with self.db:
            e.purge(self.db, self.now+31*86400)
        self.assertFalse(e.cards(self.db))
        self.assertEqual(self.db.execute("select count(*) from history").fetchone()[0],0)

    def test_channels(self):
        self.signal(flags=[])
        self.put("channels", {"channels":[{"name":"active"}]})
        self.put("state", dict(last_run=self.now, channels={"retired":{"status":"DOWN"},
                                                           "active":{"status":"OK","quality":"OK"}}))
        self.assertEqual(self.collect()["new"],0)
        self.put("state", dict(last_run=self.now, channels={"active":{"status":"DOWN"}}))
        self.assertEqual(self.collect()["new"],1)
        self.assertEqual(e.cards(self.db)[0]["scope"],"channel")

    def test_stale_channels(self):
        self.signal(flags=[])
        self.put("channels", {"channels":[{"name":"active"}]})
        self.put("state",dict(last_run=1,channels={"active":{"status":"DOWN"}}))
        self.collect()
        self.assertEqual(e.cards(self.db)[0]["scope"],"monitor")

    def test_rollback(self):
        self.put("channels", {"channels":[{"name":"active"}]})
        self.put("state",dict(last_run=self.now,channels={"active":{"status":"DOWN"}}))
        self.signal(profile="SECRET")
        with self.assertRaises(ValueError):
            self.collect()
        self.assertFalse(e.cards(self.db))

    def test_ddos(self):
        self.put("ddos_state",dict(hosts={"SECRET":{"verdict":"attack","last_ts":self.now,
            "attack":{"type":"TCP SYN-флуд","severity":"critical"}}}))
        self.collect()
        self.assertEqual(e.cards(self.db, minimum=4)[0]["scope"],"server")
        self.assertNotIn("SECRET",str(list(self.db.iterdump())))

    def test_shield_sources(self):
        self.signal(flags=[])
        p = self.folder/"scanners"
        p.mkdir()
        f = p/"skipa.list"
        f.write_text("192.0.2.21/32")
        os.utime(f, (self.now,self.now))
        self.put("ddos_state", dict(hosts={"hidden": dict(last_ts=self.now, verdict="stable",
            last_m=dict(shield=dict(loaded=True, suspects=[["192.0.2.21",100]])))}))
        self.collect()
        card = e.cards(self.db)[0]
        self.assertEqual(card["details"]["matched"],1)
        self.assertEqual(card["risk"],1)
        self.assertNotIn("192.0.2.21",e.preview(card))

    def test_reference(self):
        self.collect()
        self.collect(origin=2)
        self.assertEqual(len({x["reference"] for x in e.cards(self.db)}), 2)

    def test_unknown_action(self):
        self.collect()
        with self.assertRaises(ValueError):
            e.decide(self.db,1,"block",self.now)

    @unittest.skipUnless(os.name=="posix", "POSIX")
    def test_modes(self):
        p = self.folder/"other"
        p.mkdir()
        p.chmod(0o755)
        with self.assertRaises(ValueError):
            e.database(p, True)

    @patch("socket.socket", side_effect=AssertionError)
    @patch("subprocess.run", side_effect=AssertionError)
    def test_cli(self,*args):
        self.collect()
        for cmd in (["list"],["mark","1","watch"],["show","1"],["preview","1"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                e.main(["--store",str(self.store),"--json"]+cmd)
            result=json.loads(buf.getvalue())
            if cmd[0]=="preview":
                self.assertFalse(result["sent"])


if __name__ == "__main__":
    unittest.main()
