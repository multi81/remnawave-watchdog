import sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import watch_profiles as profiles, watch_plans
def check(provider,tag):
 calls=[];old={};stats=[]
 for i in range(80):
  ts=1800000000+300*i
  row={'at':ts+120,'slot':ts,'missing':[],'limited':[],'bases':{}}
  def lookup(ids):
   calls.append(i)
   if i==0 and provider=='error':raise TimeoutError()
   return [provider if i==0 else 'regular']
  old,notes=profiles.prepare(b'0'*32,[('123456789','fictional',tag,[('example',64,[0,0,0,0,3,0,0,0])])],old,row,lookup)
  assert bool(notes)==(i==0)
  assert '123456789' not in json.dumps(old) and 'fictional' not in json.dumps(old)
  stats.append(row)
 assert calls==[0,1,73],calls
 assert stats[0]['types']['confirmed']==0 and stats[1]['types']['retried']==1 and stats[1]['types']['confirmed']==1
 print(watch_plans.totals(stats))
check('error','unknown')
check('unknown','unknown')
check('trial','paid')
