import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import events
import observe as o
import observe_buttons as b
import shieldbot


class Pilot(unittest.TestCase):
    now = 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "private"
        self.db = events.database(self.store,True)
        self.addCleanup(self.db.close)
        self.sent = []
        self.log = self.root/"access.log"
        ts = time.strftime("%Y/%m/%d %H:%M:%S",time.gmtime(self.now-2))
        self.log.write_text("".join(f"{ts} from 192.0.2.1:1024 accepted tcp:198.51.100.1:{port} [IN >> DIRECT] email: 12345\n"
                                    for port in range(1,21)))
        hosts = {"LOCAL":dict(last_ts=self.now,verdict="stable"),"unrelated":dict(last_ts=self.now,verdict="attack")}
        (self.root/"ddos_state.json").write_text(json.dumps(dict(hosts=hosts)))

    def tg(self, method, data):
        self.sent.append((method,data))
        return {"ok":True,"result":{"message_id":11,"chat":{"id":42}}}

    def import_one(self,tag="TRIAL"):
        def lookup(uids):
            self.assertEqual(uids,["12345"])
            return {"12345":{"id":"12345","username":"SECRET","tag":tag}}
        report,info=o.snapshot(self.now,lookup,self.log,self.root,self.store)
        return o.ingest(self.db,report,info,self.now)

    def send(self):
        self.import_one()
        self.assertEqual(o.deliver(self.db,self.now,self.now,"42",self.tg),1)
        data = self.sent[0][1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        return {"id":"q","from":{"id":42},"message":{"chat":{"type":"private","id":42},"message_id":11},"data":data}

    def test_digest_buttons(self):
        self.import_one()
        ts = self.now+3600
        while o.dt.datetime.fromtimestamp(ts,o.MSK).hour < 10:
            ts += 3600
        o.deliver(self.db,ts,self.now,"42",self.tg)
        buttons = self.sent[0][1]["reply_markup"]["inline_keyboard"]
        self.assertEqual(len(buttons),2)
        for key in sum(buttons, []):
            cq = dict(id="q", data=key["callback_data"], message=dict(message_id=11,
                      chat=dict(type="private",id=42)), **{"from":{"id":42}})
            for _ in range(2):
                b.handle_event(cq,"42",self.tg,ts,self.store)
                value = self.sent[-1][1]
                self.assertTrue(value["show_alert"])
                self.assertLessEqual(len(value["text"]),195)
                self.assertNotIn("устарел",value["text"])
                self.assertNotIn("SECRET",value["text"])
                self.assertNotIn("недоступен",value["text"])
            self.assertEqual(b.mark(dict(cq,**{"from":{"id":8}}),"42",ts,self.store),"Нет доступа")
            self.assertIn("устарел",b.mark(cq,"42",ts+7*86400,self.store))
            self.assertIn("устарел",b.mark(dict(cq,message=dict(cq["message"],message_id=22)),"42",ts,self.store))
        self.assertEqual(self.db.execute("SELECT state FROM cards").fetchone()[0],"new")

    def test_old_cut(self):
        row=self.log.read_text().splitlines()[0]
        old=time.strftime("%Y/%m/%d %H:%M:%S",time.gmtime(self.now-700))+row[19:]
        self.log.write_text((old+"\n")*20+row+"\n")
        with patch("internal_activity.MAX_ROWS",10):
            _,stats=o.internal_activity.read_log(self.log,self.now,[])
        self.assertTrue(stats["history_cut"])
        self.assertFalse(stats["truncated"] or stats["limited"])
        self.assertEqual(stats["accepted"],1)
        with patch("internal_activity.LIMIT",len(row)+2):
            _,stats=o.internal_activity.read_log(self.log,self.now,[])
        self.assertTrue(stats["limited"])

    def test_digest_unknown(self):
        self.import_one(None)
        text,pages=o.report_pages(self.db,self.now,self.now)
        self.assertIn("без метки",text)
        self.assertIn("без точной метки — 1",pages["d"])
        self.assertIn("Подозрительных профилей — 1",text)
        self.assertIn("платных — 0",pages["d"])

    def test_idle(self):
        self.log.write_text("")
        self.assertEqual(self.import_one()["new"],0)

    def test_tail(self):
        new = self.log.read_bytes()
        self.log.write_bytes(b"old\n"*100 + new)
        with patch("internal_activity.MAX_ROWS",10):
            data,stats = o.internal_activity.read_log(self.log,self.now,[])
        self.assertEqual(stats["accepted"],10)
        self.assertTrue(stats["limited"])

    def test_partial(self):
        p = self.root/"scanners"
        p.mkdir()
        f = p/"skipa.list"
        f.write_text("invalid\n"+"".join(f"192.0.2.{i}\n" for i in range(1,151)))
        os.utime(f,(self.now,self.now))
        result = o.threats.Lists(p,self.now).lookup("192.0.2.1")
        self.assertEqual(result,dict(coverage="partial",matches=["skipa"]))

    def test_isolated(self):
        self.assertEqual(self.import_one()["new"],1)
        self.assertEqual(events.cards(self.db)[0]["details"]["profile"],"trial")
        for value in ("SECRET","192.0.2.1","12345","198.51.100.1","unrelated"):
            self.assertNotIn(value,str(events.cards(self.db)))

    def test_unknown(self):
        self.import_one("")
        self.assertEqual(events.cards(self.db)[0]["details"]["profile"],"unknown")

    def test_missing(self):
        data,info=o.snapshot(self.now,lambda ids:{},self.log,self.root,self.store)
        self.assertEqual(info[4],1)
        self.assertEqual(data[0]["profiles"],{"unknown":1})

    def test_excluded(self):
        self.assertEqual(self.import_one("CORPORATE")["new"],0)

    def test_owner(self):
        q=self.send()
        self.assertIn("Наблюдать",b.mark(q,"42",self.now,self.store))
        self.assertIn("устарела",b.mark(q,"42",self.now,self.store))
        self.assertEqual(events.cards(self.db)[0]["state"],"watch")

    def test_forbidden(self):
        q=self.send()
        for change in ({"from":{"id":41}},{"data":"ev:x:block"},{"message":{"chat":{"type":"private","id":42},"message_id":13}}):
            b.mark(dict(q,**change),"42",self.now,self.store)
        b.mark(q,"42",self.now+86401,self.store)
        self.assertEqual(events.cards(self.db)[0]["state"],"new")

    def test_bounded(self):
        self.send()
        self.assertFalse(o.deliver(self.db,self.now+5,self.now,"42",self.tg))
        self.assertEqual(len(self.sent),1)

    def test_daily(self):
        self.import_one()
        ts=self.now+86400+36000
        while o.dt.datetime.fromtimestamp(ts,o.MSK).hour<10:
            ts+=3600
        self.assertEqual(o.deliver(self.db,ts,self.now,"42",self.tg),1)
        self.assertEqual(o.deliver(self.db,ts,self.now,"42",self.tg),0)
        self.assertNotIn("SECRET",str(self.sent))
        self.assertEqual(o.deliver(self.db,self.now+o.PILOT,self.now,"42",self.tg),1)

    def test_no_send_unauthorized(self):
        self.import_one()
        with self.assertRaises(ValueError):
            o.deliver(self.db,self.now,self.now,"-100",self.tg)

    def test_bot(self):
        q=self.send()
        with patch("observe_buttons.mark",return_value="ok") as mark:
            shieldbot.handle({"callback_query":q},"42",tg=self.tg,run=lambda *args: self.fail())
            mark.assert_called_once()
            self.assertEqual(self.sent[-1][0],"answerCallbackQuery")

    def test_daily_network_failure(self):
        self.import_one()
        self.assertEqual(o.deliver(self.db,self.now,self.now,"42",lambda *a:None),0)
        self.assertEqual(o.deliver(self.db,self.now+1,self.now,"42",self.tg),0)

    def test_no_scope(self):
        with self.assertRaises(ValueError):
            o.snapshot(self.now,lambda x:{},self.log,self.root,self.store,"missing")


if __name__ == "__main__":
    unittest.main()
