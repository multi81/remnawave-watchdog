"""Observation only. Receives only users confirmed by the central panel."""
import hashlib
import hmac
import json
import time

def alias(key,uid,name):
    return hmac.digest(key,b'watch-profile-v1\0'+uid.encode()+b'\0'+name.encode(),'sha256')[:12].hex()

def aggregate(rows):
    # Maxima, not sums. The same destination can occur on different nodes.
    mask=ip=scan=0
    private=set()
    near=0
    roles=[]
    for role,bits,ev in rows:
        mask|=ev[4]
        ip|=bits&1
        scan|=bits&6
        if max(ev[2:4])>=4:private.add(role)
        near=max(near,max(ev[2:4]))
        roles.append(role)
    return dict(roles=sorted(set(roles)),mask=mask,ip=ip,scan=scan,near=near,private=sorted(private))

def old_signal(key,seen,uid,rows,now):
    # Existing rate-limit keys remain valid during transition from per-node notices.
    for role,bits,_ in rows:
        reason=('both' if bits&6 else 'ip') if bits&1 else ('scan' if bits&6 else 'other')
        if reason=='other':continue
        tag=hmac.digest(key,json.dumps([role,uid,reason],separators=(',',':')).encode(),'sha256')[:12].hex()
        if now-21600<seen.get(tag,0)<=now:return True
    return False

def local_signal(a,prev,slot):
    spread = len(a['private']) >= 2
    repeated = prev.get('slot') == slot-300 and prev.get('near',0) >= 4
    return a['near'] >= 8 or (a['near'] >= 4 and (spread or repeated))


def reason(a,prev,slot):
    contiguous=prev.get('slot')==slot-300
    managed=a['mask'].bit_count()
    # Persist only a mask of server/port pairs. A repeated request to one SSH
    # endpoint never counts as two distinct targets.
    if managed and contiguous:
        managed=(a['mask']|prev.get('mask',0)).bit_count()
    local=local_signal(a,prev,slot)
    if managed>=2:return 'service',managed
    if local:return 'local',managed
    if a['scan']:return 'scan',managed
    if a['ip']:return 'ip',managed
    return 'other',managed

def label(tag,provider):
    if (provider,tag) in (('regular','trial'),('trial','paid')):
        return 'источники расходятся'
    if provider=='trial':return 'пробная · локальная сверка'
    if provider=='regular':return 'непробная · локальная сверка'
    return {'trial':'метка TRIAL · Remnawave','paid':'метка PAID · Remnawave'}.get(tag,'не подтверждён')

def notice(code,item,provider):
    a=item['a']
    rank=item['kind']
    rows=item['rows']
    t=time.strftime('%d.%m %H:%M МСК',time.gmtime(item['slot']+10800))
    title={'service':'Обращения к служебным портам','local':'Признаки внутреннего сканирования',
           'scan':'Признаки перебора','ip':'Совпадение IP со списком'}[rank]
    def names(values):
        return ', '.join(values[:6]) + (f' и ещё {len(values)-6}' if len(values)>6 else '')
    parts=[('🟠' if rank=='ip' else '🔎')+f' Сторож · {title}',f'Профиль {code[:10].upper()} · {t}',
           'Ноды с сигналами · '+names([k.upper() for k in a['roles']]),
           'Тип подписки · '+label(item['tag'],provider)]
    if rank=='service':
        parts.append(f"Разных служебных направлений · {item['managed']} за последние два интервала")
        parts.append("Так может выглядеть и штатная работа администратора по SSH.")
    if a['near']>=4:
        v=max(r[2][2] for r in rows);h=max(r[2][3] for r in rows)
        if v>=4:parts.append(f"В локальной сети · до {v} портов одного адреса")
        if h>=4:parts.append(f"В локальной сети · до {h} адресов на одном порту")
    if a['scan']&2:
        n=max(r[2][0] for r in rows)
        parts.append("Перебор портов одного узла"+(f" · до {n}" if n else ""))
    if a['scan']&4:
        n=max(r[2][1] for r in rows)
        parts.append("Перебор адресов на одном порту"+(f" · до {n}" if n else ""))
    if a['ip']:
        parts.append("IP входа в общей базе · "+names([role.upper() for role,b,_ in rows if b&1]))
    else:parts.append('Совпадений IP в проверенных записях нет.')
    denied=sum(r[2][5] for r in rows)
    if denied:parts.append(f'Записей с меткой запрета во внутреннюю сеть · {denied}')
    parts.append(f"За 24 ч · {item['count']} пятиминутных интервалов с признаками")
    if item.get('limited'):parts.append("Часть данных недоступна.")
    return "\n".join(parts)

def evaluate(key,markers,old,row,policy):
    now,slot=row['at'],row['slot']
    cases={k:dict(v) for k,v in old.get("cases",{}).items() if slot-86400<v['slot']<=slot}
    pending={k:dict(v) for k,v in old.get("card_wait",{}).items()}
    wanted={}
    counters=dict(service=0,local=0,both=0)
    for uid,name,tag,rows in markers:
        code=alias(key,uid,name)
        a=aggregate(rows)
        prev=cases.get(code,{})
        if prev.get("slot")==slot:continue
        if prev and prev.get('policy') != policy:prev=dict(prev,mask=0)
        kind,managed=reason(a,prev,slot)
        match=bool(a['ip'] and kind not in ('ip','other'))
        level=kind+('+ip' if match else '')
        local = local_signal(a,prev,slot)
        if kind == 'service':counters['service']+=1
        if local:counters['local']+=1
        if a['ip'] and (a['scan'] or local):counters['both']+=1
        history=[v for v in prev.get('hours',[]) if slot-86400<v<slot]+[slot]
        last={k:t for k,t in prev.get("last",{}).items() if now-21600<t<=now}
        extra = []
        if local:extra.append('local')
        if a['scan'] & 2:extra.append('ports')
        if a['scan'] & 4:extra.append('hosts')
        new=level not in last or any(flag not in last for flag in extra)
        if kind!='other':
            if not prev and kind in ('scan','ip') and not match and old_signal(key,old.get("seen",{}),uid,rows,now):
                new=False
            last[level]=now
            for flag in extra:last[flag]=now
            last[kind]=now
            if a['ip']:last['ip']=now
            if a['scan']:last['scan']=now
            if match and a['scan']:last['scan+ip']=now
        cases[code]=dict(policy=policy,slot=slot,hours=history,last=last,near=a['near'],mask=a['mask'])
        if kind=='other' or not new:continue
        priority=kind in ('local','service') or match
        wanted[code]=dict(uid=uid,tag=tag,a=a,slot=slot,kind=kind,rows=rows,managed=managed,count=len(history),
                          priority=priority,limited=bool(row['limited'] or row['missing'] or row.get('policy_gap') or
                          any(v!='ok' for v in row['bases'].values())))
    return cases,pending,wanted,counters

def prepare(key,markers,old,row,lookup=None,policy=''):
    cases,pending,wanted,counters=evaluate(key,markers,old,row,policy)
    ids=[v["uid"] for v in wanted.values()]
    plans={}
    if ids and lookup:
        try:
            values=lookup(ids)
            if type(values)==list and len(values)==len(ids) and all(t in ('trial','regular','unknown') for t in values):
                plans=dict(zip(ids,values))
        except Exception:pass
    now=row['at']
    row['types']={'requested':len(ids) if lookup else 0,'confirmed':sum(t in ('trial','regular') for t in plans.values()),
                  'unavailable':bool(ids and lookup and not plans)}
    for code,item in wanted.items():
        keyname=code+':'+item['kind']
        if item['priority']:
            for kind, covered in [('ip', item['a']['ip']), ('scan', item['a']['scan'])]:
                if covered:pending.pop(code+':'+kind, None)
        pending[keyname]=dict(text=notice(code,item,plans.get(item['uid'])),kind=item['kind'],
                              urgent=item['priority'],slot=item['slot'])
    # Store only pseudonymous details. Keep ordinary category grouping, but
    # never delay the first confirmed internal event or an escalation.
    last=dict(old.get('last',{}))
    ready=[k for k,v in pending.items() if v['urgent'] or now-last.get(v['kind'],0)>=1800]
    ready.sort(key=lambda k:(not pending[k]['urgent'], pending[k]['slot']))
    lines=[]
    # Keep one bounded digest per window even if the notification channel is slow.
    used = 0
    omitted = urgent = 0
    for k in ready:
        v=pending.pop(k)
        if not v['urgent']:last[v['kind']]=now
        size = len(v['text'].encode('utf-16-le')) // 2
        if used + size > 3000:
            omitted += 1
            urgent += int(v['urgent'])
        else:
            lines.append(v['text'])
            used += size + 2
    if omitted:
        lines.append(f'Ещё карточек · {omitted}, из них приоритетных · {urgent}. Подробности в журнале ноды.')
    if lines:lines.append('Только наблюдение. Успех доступа и личность не установлены. Блокировок нет.')
    state=dict(old,cases=cases,card_wait=pending,last=last)
    row.update(internal=counters)
    return state,lines
