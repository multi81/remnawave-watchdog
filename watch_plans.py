"""One private lookup batch per window. Persist opaque case keys only."""
def refresh(cases,checks,row,lookup):
    if not lookup:
        row['types']=dict(enabled=False,requested=0,confirmed=0,unavailable=False,pending=0)
        return {}
    now=row['at']
    due=[code for code,x in checks.items() if not cases[code].get('plan') or
         cases[code]['plan']['due']<=now or cases[code]['plan']['tag']!=x['tag']]
    due.sort(key=lambda c:cases[c].get('plan',{}).get('due',0))
    due=due[:20] if lookup else []
    ids=[checks[c]['uid'] for c in due]
    answers=[]
    if ids:
        try:
            raw=lookup(ids)
            if type(raw)==list and len(raw)==len(ids) and all(t in ('trial','regular','unknown') for t in raw):
                answers=raw
        except Exception:pass
    t=dict(enabled=True,requested=len(ids),confirmed=0,trial=0,regular=0,unknown=0,conflicts=0,
           errors=0,retried=0,unavailable=bool(ids and not answers))
    for code,provider in zip(due,answers or ['error']*len(ids)):
        tag=checks[code]['tag']
        prev=cases[code].get('plan',{})
        state='conflicts' if (provider,tag) in (('regular','trial'),('trial','paid')) else 'errors' if provider=='error' else provider
        t[state]+=1
        if prev.get('fails'):t['retried']+=1
        ok=state in ('trial','regular')
        t['confirmed']+=ok
        fails=0 if ok else min(5,prev.get('fails',0)+1)
        # 5, 10, 20, 40, 60 min, then hourly. The same signal must still be present.
        interval=21600 if ok else min(3600,300*2**(fails-1))
        cases[code]['plan']=dict(state=state,provider=provider,tag=tag,at=now,due=now+interval,fails=fails)
    current=[cases[c].get('plan',{}).get('state','unknown') for c in checks]
    t.update(active=len(current),pending=sum(x not in ('trial','regular') for x in current),
             transport=current.count('errors'),disputed=current.count('conflicts'))
    row['types']=t
    return {c:cases[c].get('plan',{}).get('provider') for c in checks}

def totals(data):
    keys=('requested','confirmed','trial','regular','unknown','conflicts','errors','retried')
    agg={k:sum(v.get('types',{}).get(k,0) for v in data) for k in keys}
    old=sum(v.get('types',{}).get('requested',0) for v in data if 'trial' not in v.get('types',{}))
    if not agg['requested'] and not any(r.get('types',{}).get('enabled') for r in data):
        return ['Сверка типа подписки · выключена']
    text=[f"Тип подписки · запросов по профилям {agg['requested']}, подтверждено {agg['confirmed']}",
          f"Пробная {agg['trial']} · непробная {agg['regular']} · неизвестно {agg['unknown']}",
          f"Расхождения {agg['conflicts']} · ошибки связи {agg['errors']} · повторы {agg['retried']}"]
    if old:text.append(f"Без разбивки до обновления · {old}")
    return text
