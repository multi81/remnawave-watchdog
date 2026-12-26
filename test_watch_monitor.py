"""Synthetic fixtures only. No Telegram, panel, external network or machine logs."""
import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import watch_monitor as wm
import watch_alerts as wa

T = 12 * 3600 + 120
D = "a" * 64


def sample(node, now):
    return dict(v=1, role=node, at=now-now%300, digest=D, limited=False,
                idle=False, skipped=0, flags=[], overflow=0, pairs=2, users=2, requests=6)


def make(now=T, get=sample, lookup=lambda ids:{}):
    return wm.report(now, get, lookup, D, {"skipa":"ok"}, {"total":1,"gaps":[]}, ["test"])


class Observation(unittest.TestCase):
    def setUp(self):
        self.row = make()
        self.state = {}
        self.sent = []
        self.assertEqual(self.step(), "ok")
        self.sent.clear()

    def step(self, ids=(), answer="ok"):
        def save(data):
            self.state = copy.deepcopy(data)
        def send(text):
            self.sent.append(text)
            return answer, 600
        row = self.row
        status = wa.dispatch(row, {str(row["slot"]):row}, self.state, ids, 1, save, send)
        row["slot"] += 300
        row["at"] += 300
        return status

    def test_digest(self):
        for i in range(287):
            self.step()
        self.assertEqual(len(self.sent),1)

    def test_gap(self):
        self.row["missing"]=["test"]
        self.assertEqual(self.step(),"quiet")
        self.row["missing"]=[]
        self.assertEqual(self.step(),"quiet")
        self.row["missing"]=["test"]
        self.step()
        self.step()
        self.assertEqual(len(self.sent),1)
        self.row["missing"]=[]
        for _ in range(7):
            self.step()
        self.assertEqual(len(self.sent),2)
        self.assertIn("восстановлен", self.sent[-1])

    def test_dedup(self):
        for _ in range(80):
            self.step([("opaque","test","ip")])
        self.assertEqual(len(self.sent),1)
        self.step([("escalation","test","both")])
        self.assertEqual(len(self.sent),2)
        self.assertNotIn("opaque",str(self.sent))

    def test_burst(self):
        for n in range(7):
            self.step([(str(n),"test","scan")])
        self.assertEqual(len(self.sent),2)
        self.assertIn("· 6", self.sent[-1])

    def test_other(self):
        self.step([("low","test","other")])
        self.assertFalse(self.sent)

    def test_refused(self):
        self.step([("first","test","ip")],"429")
        self.assertEqual(self.step([("second","test","both")]),"waiting")
        self.assertEqual(self.step(),"ok")
        self.assertIn("IP из списка",self.sent[-1])
        self.assertIn("признаки",self.sent[-1])

    def test_ambiguous(self):
        for _ in range(4):
            self.step([("new","test","scan")],"uncertain")
        self.assertEqual(len(self.sent),1)
        self.assertEqual(self.state["result"],"review")

    def test_unknown(self):
        for field,value in (("role","unexpected"),("at",0),("digest","b"*64),("flags",[["bad",1]])):
            row = make(get=lambda n,t:dict(sample(n,t), **{field:value}))
            self.assertEqual(row["missing"],["test"])

    def test_no_ip_join(self):
        def get(n,t):
            return dict(sample(n,t), flags=[["11",1],["12",2]])
        def lookup(ids):
            return {k:dict(id=k,username="synthetic") for k in ids}
        self.assertEqual(make(get=get,lookup=lookup)["signals"]["test"][6],0)
        self.assertEqual(make(get=get)["unknown"],2)
        self.assertFalse(make(get=get,lookup=lambda ids:{"11":dict(id=11,username="x",tag="CORP")})["signals"])
        self.assertEqual(wa.category(3),"both")

    def test_joint(self):
        out = make(get=lambda n,t:dict(sample(n,t),flags=[["11",5]]),
                   lookup=lambda ids:{"11":dict(id=11,username="sample")})
        self.assertEqual(out["signals"]["test"][6],1)
        self.assertNotIn("sample",str(out))

    def test_missing_source(self):
        self.row["bases"]["skipa"]="partial"
        self.assertIn("СКИПА",wa.digest(self.row, {"test":self.row},1))


if __name__=="__main__":
    unittest.main()
