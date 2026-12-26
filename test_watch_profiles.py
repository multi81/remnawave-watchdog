"""Cross-node monitor regression tests. All networks, panel and delivery are synthetic."""
from pathlib import Path
import copy
import json
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import internal_activity as activity
import watch_monitor as wm
import watch_profiles as cases
import watch_alerts as alerts
from test_watch_monitor import D, T, sample

KEY = b"fixture"
ROLES = ["north", "south"]


def window(bits, detail, name="81"):
    return {"flags": [[name, bits]], "detail": [detail]}


IP = window(1, [1, 1, 0, 0, 0, 0, 0, 1])
SCAN = window(2, [16, 1, 0, 0, 0, 0, 0, 0])
FIRST = window(64, [1, 1, 0, 0, 1, 0, 0, 0])
SECOND = window(64, [1, 1, 0, 0, 2, 0, 0, 0])
LOCAL = window(8, [4, 1, 4, 1, 0, 0, 4, 0])


def event(left, right=None, state=None, t=T, policy=D, exclude=(), lookup=None):
    def get(role, now):
        data = dict(sample(role, now), schema=2, policy=policy, detail=[], requests=99)
        data.update((left if role == "north" else right) or {})
        return data
    markers = []
    def panel(ids):
        return {k:dict(id=k, username="anonymous-test", tag="CORP") for k in ids}
    row = wm.report(t, get, panel, D, {"skipa":"ok"}, {"total":2, "gaps":[]},
                    ROLES, markers, exclude, policy, 2)
    result, notes = cases.prepare(KEY, markers, state or {}, row, lookup, policy)
    return result, " ".join(notes), row


class Signals(unittest.TestCase):
    def test_across_nodes(self):
        state, text, data = event(IP, SCAN)
        self.assertEqual(text.count("Профиль"), 1)
        self.assertIn("NORTH, SOUTH", text)
        self.assertNotIn("anonymous-test", str(state))
        self.assertEqual(data["internal"]["both"], 1)
        self.assertFalse(event(IP, SCAN, state, T+300)[1])
        self.assertFalse(event(IP, SCAN, exclude=["CORP"])[1])

    def test_disjoint_accounts(self):
        other = dict(SECOND, flags=[["82",64]])
        self.assertFalse(event(FIRST, other)[1])
        self.assertTrue(event(FIRST, SECOND)[1])
        self.assertFalse(event(FIRST, FIRST)[1])

    def test_consecutive_windows(self):
        prior = event(FIRST)[0]
        self.assertTrue(event(SECOND, state=prior, t=T+300)[1])
        self.assertFalse(event(SECOND, state=prior, t=T+600)[1])
        self.assertFalse(event(SECOND, state=prior, t=T+300, policy="b"*64)[1])
        self.assertTrue(event(LOCAL, LOCAL)[1])
        self.assertTrue(event(LOCAL, state=event(LOCAL)[0], t=T+300)[1])
        self.assertFalse(event(LOCAL)[1])

    def test_service_is_not_scan(self):
        _, _, data = event(FIRST, SECOND)
        summary = alerts.digest(data, {"now":data}, 2)
        self.assertIn("Перебор · 0", summary)
        self.assertIn("Служебные направления · 1", summary)

    def test_service_then_scan(self):
        state = event(FIRST, SECOND)[0]
        more = window(66, [16,1,0,0,1,0,0,0])
        later, message, data = event(more, SECOND, state, T+300)
        self.assertIn("Перебор портов", message)
        self.assertFalse(event(SCAN, state=later, t=T+600)[1])
        local = window(72, [8,1,8,1,3,0,8,0])
        _, message, data = event(local, state=later, t=T+600)
        self.assertTrue(message)
        self.assertEqual(data["internal"]["local"],1)

    def test_partial(self):
        _, text, row = event(FIRST, dict(SECOND, policy="wrong"))
        self.assertFalse(text)
        self.assertEqual(row["policy_gap"], ["south"])
        self.assertEqual(event(dict(SECOND, detail=[]))[2]["missing"], ["north"])
        self.assertEqual(event(dict(SECOND, digest="missing"))[2]["missing"], ["north"])
        self.assertTrue(event(dict(SECOND, detail=[[1,1,0,0,4,0,0,0]]))[2]["policy_gap"])

    def test_type_lookup(self):
        seen = []
        def check(ids):
            seen.extend(ids)
            return ["trial"]
        event(FIRST, lookup=check)
        self.assertFalse(seen)
        state, text, _ = event(IP, lookup=check)
        self.assertIn("пробная", text)
        event(IP, state=state, t=T+300, lookup=check)
        self.assertEqual(seen, ["81"])
        self.assertTrue(event(IP, lookup=lambda ids:1/0)[2]["types"]["unavailable"])

    def test_escalation(self):
        first = event(IP, state={"last":{"ip":T-30}})[0]
        self.assertTrue(first["card_wait"])
        state, text, _ = event(IP, SCAN, first, T+300)
        self.assertTrue(text)
        self.assertFalse(state["card_wait"])

    def test_selection(self):
        inputs = {str(n):[("north",64,FIRST["detail"][0])] for n in range(1,65)}
        inputs["90"] = [("north",1,IP["detail"][0])]
        bucket = set()
        for i in range(16):
            seen = []
            _, missing = wm.identify(inputs, seen.extend, T+300*i, ())
            self.assertIn("90", seen)
            self.assertEqual(len(seen), 20)
            self.assertEqual(missing, len(inputs))
            bucket.update(seen)
        self.assertEqual(bucket, set(inputs))

    def test_log_gaps(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as d:
            p = Path(d)/"access.log"
            p.write_bytes(b"1970/01/01 10:00:00 from 192.0.2.1:1000 rejected test\n")
            self.assertEqual(activity.read_log(p,T,[])[1]["unparsed"],0)
            p.write_bytes(b"1970/01/01 12:00:00 from 192.0.2.1:1000 accepted incomplete\n")
            self.assertEqual(activity.read_log(p,T,[])[1]["unparsed"],1)
            p.write_bytes(b"x"*3000+b"\n")
            self.assertEqual(activity.read_log(p,T,[])[1]["unparsed"],1)

    def test_one_p2p_event(self):
        w = activity.Window()
        for i in range(1,33):
            w.observe(T,"192.0.2.1","tcp",wm.address("10.0.0."+str(i)),1234,"DIRECT",[])
        w.observe(T,"192.0.2.1","tcp",wm.address("10.0.0.99"),1234,"TORRENT",[])
        self.assertEqual(wm.evidence(w,{},0)[1:4], [32,1,32])

    def test_target_input(self):
        with patch.object(wm,"read",return_value=b'[["192.0.2.9",22],["192.0.2.9",22]]'):
            with self.assertRaises(ValueError):
                wm.service_map(Path("."))
        with patch.object(wm,"read",return_value=b'[["192.0.2.9",22]]'):
            self.assertEqual(len(wm.service_map(Path("."))[0]),1)


class Delivery(unittest.TestCase):
    def setUp(self):
        self.state = {}
        self.now = T
        self.sent = []

    def step(self, text, response="ok"):
        row = event({},t=self.now)[2]
        def save(data):
            self.state = copy.deepcopy(data)
        def send(body):
            self.sent.append(body)
            return response,3600
        result = alerts.dispatch(row, {"t":row}, self.state, [], 2, save, send,
                                 notes=[text] if text else [])
        self.now += 300
        return result

    def test_full_retry_delay(self):
        self.step("unique-incident","429")
        for _ in range(11):
            self.assertEqual(self.step(""),"waiting")
        self.assertEqual(self.step(""),"ok")
        self.assertIn("unique-incident",self.sent[-1])

    def test_review(self):
        self.step("uncertain-A","uncertain")
        self.step("ack-B")
        self.assertIn("uncertain-A",self.state["review_log"][0]["text"])
        self.assertNotIn("uncertain-A",self.sent[-1])

    def test_backlog(self):
        for _ in range(150):
            self.step("x"*3500,"429")
        self.assertLessEqual(len(self.state["retries"]),128)
        self.assertIn("переполнена",str(self.state))
        self.assertLess(len(json.dumps(self.state).encode()), 16777216)

    def test_large_messages(self):
        self.step("🔎"*3700)
        self.step("")
        self.step("")
        self.assertEqual(sum(m.count("🔎") for m in self.sent),3700)
        self.assertTrue(all(len(m.encode("utf-16-le")) <= 7400 for m in self.sent))


if __name__ == "__main__":
    unittest.main()
