import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import watch_cards as c


class Cards(unittest.TestCase):
    a, b = 'FEDCBA9988', '00000000BB'
    owner, mid, t = '12345678', 7, 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        previous = c.DB
        self.addCleanup(setattr, c, 'DB', previous)
        c.DB = Path(tmp.name)/'test.sqlite'
        self.body = f'Профиль {self.a} · сегодня\nПрофиль {self.b} · вчера'
        self.calls = []

    def prepare(self, pages=None, bind=True):
        self.nonce, markup = c.prepare(self.owner, self.body, pages, self.t)
        if bind:
            self.assertTrue(c.bind(self.nonce, self.owner, self.mid))
        buttons = [b for row in markup['inline_keyboard'] for b in row]
        self.assertTrue(all(len(b['callback_data'].encode()) <= 64 for b in buttons))
        return buttons

    def press(self, op, sender=None, chat=None, kind='private', mid=None, nonce=None,
              qid=None, now=None, owner=None):
        data = f'w28:{nonce or self.nonce}:{op}'
        cq = {'data':data, 'id':qid or str(len(self.calls)+1),
              'from':dict(id=sender or int(self.owner), is_bot=False),
              'message':dict(chat=dict(type=kind,id=chat or int(self.owner)),message_id=mid or self.mid)}
        self.assertTrue(c.handle(cq, owner or self.owner, lambda m,b:self.calls.append((m,b)), now or self.t+1))
        return self.calls[-1][1]['text']

    def test_not_ours(self):
        self.assertFalse(c.handle({'data':'ev:old'}, self.owner, None))
        self.assertEqual(c.prepare('-123', self.body), (None,None))
        self.assertEqual(c.prepare(self.owner, 'no profile'), (None,None))
        self.assertFalse(c.DB.exists())

    def test_scope_and_expiry(self):
        self.prepare(bind=False)
        self.assertEqual(self.press('0y'), c.DENIED)
        self.assertFalse(c.bind(self.nonce,'9999',self.mid))
        self.assertFalse(c.bind(self.nonce,self.owner,True))
        self.assertTrue(c.bind(self.nonce,self.owner,self.mid))
        self.assertFalse(c.bind(self.nonce,self.owner,self.mid+1))
        for kwargs in (dict(sender=22),dict(chat=22),dict(kind='group'),dict(mid=14),
                       dict(owner='3'),dict(owner='3',sender=3,chat=3),dict(nonce='A'*16),
                       dict(now=self.t+c.TTL),dict(now=self.t-1)):
            self.assertEqual(self.press('0y',**kwargs),c.DENIED)
        for op in ('x','2r','0ban','0w:0n','-1y','10000r','1x','0d','y',''):
            self.assertEqual(self.press(op),c.DENIED)
        self.assertTrue(all(m=='answerCallbackQuery' for m,b in self.calls))
        self.assertIn('Отметок пока нет',self.press('0h'))

    def test_pages(self):
        self.body = 'Сводка'
        self.assertEqual(len(self.prepare({k:k+'🚀'*5000 for k in c.PAGES})),4)
        self.assertEqual(self.press('0r'),c.DENIED)
        for op in c.PAGES:
            text = self.press(op)
            self.assertTrue(text.startswith(op))
            self.assertLessEqual(len(text.encode('utf-16-le')),7000)
            m,b = self.calls[-1]
            self.assertEqual((m,b['chat_id']),('sendMessage',self.owner))

    def test_actions_and_history(self):
        self.assertTrue(c.record(self.b,2,self.t-30,'Признак'))
        self.assertFalse(c.record(self.b,2,self.t-15,'Признак'))
        self.assertTrue(c.record(self.b,4,self.t-10,'Повтор'))
        self.assertFalse(c.record(self.b,1,self.t-11))
        self.assertEqual(len(self.prepare({'d':'Сводка'})),11)
        for op,label in c.ACTIONS.items():
            self.assertIn(self.b+' · '+label,self.press('1'+op,qid='id'+op))
        self.assertIn('уже обработан',self.press('1w',qid='idw'))
        self.assertIn('Отметок пока нет',self.press('0h'))
        history = self.press('1h')
        self.assertIn('Риск 4/4',history)
        self.assertIn('Риск 2/4',history)
        for label in c.ACTIONS.values():
            self.assertEqual(history.count(label),1)
        self.assertEqual(self.press('d'),'Сводка')
        self.assertNotIn(self.owner.encode(),c.DB.read_bytes())
        self.assertEqual({m for m,b in self.calls},{'answerCallbackQuery','sendMessage'})

    def test_retention_and_bad_db(self):
        self.prepare()
        self.press('0n')
        c.record(self.b,1,self.t+31*86400)
        with sqlite3.connect(c.DB) as db:
            self.assertEqual(db.execute('select count(*) from watch_cards').fetchone()[0],0)
            self.assertEqual(db.execute('select count(*) from watch_notes').fetchone()[0],1)
        db.close()
        c.DB.write_bytes(b'Broken')
        self.assertEqual(self.press('0n'),c.DENIED)

    @unittest.skipUnless(os.name=='posix','private file checks')
    def test_permissions(self):
        self.prepare()
        self.assertEqual(c.DB.stat().st_mode & 0o777, 0o600)
        c.DB.chmod(0o644)
        self.assertEqual(self.press('0y'),c.DENIED)
        c.DB.unlink()
        c.DB.symlink_to(c.DB.parent/'unknown')
        self.assertEqual(self.press('0y'),c.DENIED)
        self.assertFalse(c.DB.exists())


if __name__ == '__main__':
    unittest.main()
