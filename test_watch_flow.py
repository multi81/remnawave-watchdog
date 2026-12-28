"""Exercise the public entry points with temporary state and a simulated Telegram API."""
import json
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scanlists
import shieldbot
import watch_cards as cards
import watch_monitor as wm

T = 1800000000 // 86400 * 86400 + 8 * 3600 + 120
CHAT = '12345678'
ROLE = 'edge'


class Flow(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.config = dict(nodes=[ROLE], external={ROLE: 'example'}, cards=True, type_lookup=True)
        self.sent = []
        self.now = T
        self.fail_once = False
        self.types = ['trial']
        self.chat = CHAT

        def read(path, *args):
            if path.name == 'watch.json':
                return wm.encode(self.config)
            if path == wm.LIST:
                return b'synthetic'
            return path.read_bytes()

        def sample(role, now):
            return dict(v=1, role=role, at=now-now%300, digest=wm.hashlib.sha256(b'synthetic').hexdigest(),
                        users=1, requests=17, pairs=1, idle=False, skipped=0, limited=False,
                        schema=2, policy='p'*64, overflow=0, flags=[['71', 2]],
                        detail=[[17, 1, 0, 0, 0, 0, 0, 0]],
                        activity28=[[0, 5, 0, [2,3,4,3,5], [], [], []]])

        suite = self
        class Link:
            def connect(self): pass
            def close(self): pass
            def request(self, method, path, body, headers):
                suite.sent.append(json.loads(body))
            def getresponse(self):
                self.status = 429 if suite.fail_once else 200
                suite.fail_once = False
                return self
            def read(self, size):
                if self.status == 429:
                    return wm.encode(dict(ok=False, error_code=429, parameters=dict(retry_after=60)))
                return wm.encode(dict(ok=True, result=dict(chat=dict(id=int(suite.chat)), message_id=42)))

        for name,value in [('WORK',self.root),('read',read),('sample',sample),('sources',lambda now:{'test':'ok'}),
                           ('service_map',lambda root:({},'p'*64)),('exposure',lambda m,t:dict(total=1,gaps=[])),
                           ('credentials',lambda:dict(chat=self.chat,token='0'*8+':'+'x'*40))]:
            stack.enter_context(patch.object(wm,name,value))
        stack.enter_context(patch.object(cards,'DB',self.root/'operator.sqlite'))
        stack.enter_context(patch.object(wm.time,'time',lambda:self.now))
        stack.enter_context(patch.object(wm.http.client,'HTTPSConnection',lambda *a,**kw:Link()))
        stack.enter_context(patch.object(scanlists,'panel_users',lambda ids:{'71':dict(id=71,username='fictional')}))
        self.lookup = stack.enter_context(patch.object(wm,'local_type',side_effect=lambda ids:self.types))

    def step(self, notify=True):
        wm.run(SimpleNamespace(check=False,notify=notify))

    def click(self, op, receipt):
        cq = dict(id=receipt, data=next(k['callback_data'] for line in self.sent[-1]['reply_markup']['inline_keyboard']
                    for k in line if k['callback_data'].endswith(':'+op)),
                  message=dict(chat=dict(id=CHAT,type='private'),message_id=42))
        cq['from'] = dict(id=int(CHAT))
        out = []
        shieldbot.handle({'callback_query':cq}, CHAT, tg=lambda *a:out.append(a), now=self.now)
        return out

    def test_operator(self):
        self.step()
        self.step()
        self.assertEqual(len(self.sent),1)
        self.assertIn('2 → 3 → 4 → 3 → 5',self.sent[0]['text'])
        self.assertNotIn('fictional',str(self.sent))
        for op in ('d','p','x','s','0h'):
            self.assertEqual(self.click(op,op)[-1][0],'sendMessage')
        for op,receipt in [('0w','a'),('0w','b'),('0r','c'),('0w','b')]:
            self.click(op,receipt)
        with cards._db() as db:
            self.assertEqual(db.execute('SELECT note FROM watch_notes WHERE risk IS NULL ORDER BY rowid DESC LIMIT 1').fetchone(),('Закрыто',))
        self.assertNotIn('fictional',(self.root/'delivery.json').read_text('utf8'))

    def test_queued_snapshot(self):
        self.fail_once = True
        with self.assertRaises(RuntimeError):
            self.step()
        self.now += 300
        self.step()
        self.assertEqual(self.lookup.call_count,1)
        self.assertIn('1 из 288',self.click('d','retry')[-1][1]['text'])

    def test_local(self):
        self.step(False)
        self.assertFalse(self.sent)
        self.assertFalse(cards.DB.exists())
        self.lookup.assert_not_called()

    def test_groups_are_text_only(self):
        self.chat = '-12345678'
        self.step()
        self.assertNotIn('reply_markup',self.sent[0])
        self.assertFalse(cards.DB.exists())


if __name__ == '__main__':
    unittest.main()
