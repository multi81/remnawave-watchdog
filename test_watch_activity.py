import copy
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import watch_activity as activity
import watch_monitor as w
from internal_activity import Window

T=1800000000
LOCAL = str(next(net for net in w.PRIVATE if net.version == 4).network_address + 1)
def window(n=1,port=443,tag='DIRECT',src='192.0.2.1',dest='203.0.113.1',spread=False):
    a=Window()
    for i in range(n):
        a.observe(T-300+(i%300 if spread else 0),src,'tcp',w.address(dest),port,tag,[])
    return a

def sample(windows):
    class Root:
        def __truediv__(self,path):
            return SimpleNamespace(lstat=lambda:SimpleNamespace(st_mode=0o100600,st_size=5,st_uid=0,st_mtime=T,st_ino=10))
    stats=dict(accepted=sum(v.count for v in windows.values()),limited=False)
    with patch.object(w,'read_log',return_value=(windows,stats)), patch.object(w,'service_map',return_value=({},'a'*64)), patch.object(w,'nets',return_value=(lambda src:src=='192.0.2.7','b'*64)):
        return w.analyze('demo',Root(),T)

def unpack(row):
    return activity.enrich(row,{uid:(bits,ev) for (uid,bits),ev in zip(row['flags'],row['detail'])})

def inspect(win,kind='other'):
    bits,ev=unpack(sample({'123':win}))['123']
    return activity.assess([('demo',bits,ev)],kind)

class TestActivity(unittest.TestCase):
    def test_idle_legacy(self):
        self.assertEqual(unpack(sample({})),{})
        self.assertEqual(unpack(sample({'1':window(99)})),{})
        old={'1':(2,[16,0,0,0,0,0,0,0])}
        self.assertIs(activity.enrich({},old),old)
        info=activity.assess([('demo',*old['1'])],'scan')
        self.assertEqual(info['risk'],2)
        self.assertEqual(info['timeline'],[])
        self.assertFalse(info['complete'])

    def test_limits(self):
        info=inspect(window(100))
        self.assertEqual(info['timeline'],[100,0,0,0,0])
        self.assertEqual(info['flags'],['burst'])
        self.assertEqual(info['kind'],'activity')
        self.assertEqual(unpack(sample({'1':window(2999,spread=True)})),{})
        info=inspect(window(3000,spread=True))
        self.assertEqual(info['peak'],10)
        self.assertEqual(info['timeline'],[600]*5)
        self.assertEqual(inspect(window(12000))['peak'],12000)
        self.assertEqual(inspect(window(1,tag='DENY',dest=LOCAL))['kind'],'other')
        self.assertEqual(inspect(window(3,tag='DENY',dest=LOCAL))['kind'],'activity')
        self.assertEqual(inspect(window(20,tag='DENY'))['flags'],['blocked'])

    def test_context(self):
        a=window(2,tag='TORRENT')
        self.assertEqual(inspect(a)['kind'],'other')
        self.assertEqual(inspect(a)['p2p'],2)
        b=window(32,port=3074)
        self.assertEqual(unpack(sample({'1':b})),{})
        for i in range(16):
            b.observe(T-1,'192.0.2.7','tcp',w.address('203.0.113.1'),100+i,'DIRECT',[])
        info=inspect(b,'scan')
        self.assertEqual(info['risk'],3)
        self.assertIn('game',info['flags'])
        self.assertEqual(info['timeline'],[32,0,0,0,16])
        for item in (sample({'1':b}),info):
            self.assertNotIn('203.0.',json.dumps(item))
            self.assertNotIn('192.0.',json.dumps(item))
        mixed=activity.assess([('demo',2,[16,0,0,0,0,0,0,0]),('demo2',*unpack(sample({'1':b}))['1'])],'scan')
        self.assertFalse(mixed['complete'])
        self.assertNotIn('game',mixed['flags'])

    def test_bad_extensions(self):
        row=sample({'2':window(100),'3':window(2,tag='TORRENT')})
        for i,value in [(0,'wrong'),(0,False),(1,True),(1,101),(1,0),(2,-1),(3,[1]),(3,[12001]*5),
                        (4,[101,0,0,0,0]),(4,[False]*5),(5,[1.0]*5),(6,[1,1,1,1,1])]:
            bad=copy.deepcopy(row)
            bad['activity28'][0][i]=value
            with self.assertRaises(ValueError):unpack(bad)
        bad=copy.deepcopy(row)
        bad['activity28'][1][0]=bad['activity28'][0][0]
        with self.assertRaises(ValueError):unpack(bad)
        row=sample({'1':window(4,tag='BLOCK',dest=LOCAL)})
        row['activity28']=[]
        with self.assertRaises(ValueError):unpack(row)

    def test_bytes(self):
        a=window(20,tag='DENY',dest=LOCAL)
        b=window(2,tag='TORRENT')
        for n in (0,20,96,200):
            existing={str(i+1000000000):a for i in range(n)}
            row=sample(dict(existing,**{str(i+2000000000):b for i in range(101)}))
            self.assertEqual(len(row['flags']),min(n,96))
            self.assertTrue(row['limited'])
            self.assertTrue(row['activity_cut'])
            self.assertLessEqual(len(json.dumps(row,separators=(',',':')).encode()),8080)
            self.assertLessEqual(len(unpack(row)),96)
            self.assertEqual(row['flags'],sample(existing)['flags'])

if __name__=='__main__':unittest.main()
