"""Passive activity context for validated v2 samples. No network or storage."""
import re


def _require(test):
    if not test:
        raise ValueError('invalid activity context')


def _counts(values):
    _require(type(values) is list and len(values) in (0,5))
    _require(all(type(v) is int and 0<=v<=12000 for v in values))
    return values or [0]*5


def enrich(row,result):
    """Validate the optional extension after v2 unpack. Preserve the old row on failure."""
    if 'activity28' not in row:
        return result
    data=row['activity28']
    _require(row.get('schema')==2 and type(data) is list and len(data)<=96)
    _require(type(row.get('activity_cut',False)) is bool)
    cut=row.get('activity_cut',False)
    _require((not cut or row.get('limited') is True) and (cut or len(data)>=len(result)))
    output=dict(result)
    keys=list(result)
    sampled=0
    for i,entry in enumerate(data):
        _require(type(entry) is list and len(entry)==7)
        key,peak,game,*series=entry
        minutes,blocks,torrents,private=map(_counts,series)
        count=sum(minutes)
        _require(1<=count<=12000 and type(peak) is int and 1<=peak<=max(minutes)<=60*peak)
        _require(type(game) is int and 0<=game<=count)
        _require(all(b+p<=n and a<=n for n,b,p,a in zip(minutes,blocks,torrents,private)))
        sampled+=count
        internal=sum(private)
        blocked=sum(blocks)
        burst=peak>=100 or count>=3000
        many=blocked>=20 and blocked*2>=count
        if i<len(keys):
            _require(type(key) is int and key==i)
            uid=keys[i]
            bits,ev=result[uid]
            _require(ev[6]==internal and ev[5]<=blocked and bool(bits&32)==many)
            _require(max(ev[:4]+[ev[7],ev[4].bit_count()])<=count)
        else:
            _require(type(key) is str and re.fullmatch('[0-9]{1,10}',key) and key not in output)
            _require((burst or sum(torrents)>=2) and internal<3 and not many)
            uid,bits,ev=key,128,[0,0,0,0,0,0,internal,0]
        context=dict(minutes=minutes,blocks=blocks,torrents=torrents,private=private,peak=peak,game=game)
        output[uid]=(bits,ev+[context])
    _require(sampled+len(output)-len(data)<=row['requests'] and len(output)<=row['users'])
    return output


def assess(rows,kind):
    """Assess one verified profile. Only aggregate counts go into the card."""
    details=[ev[8] for _,_,ev in rows if len(ev)>8]
    flags=[]
    lines=[]
    def series(key):
        return [sum(c[key][i] for c in details) for i in range(5)]
    timeline=series('minutes') if details else []
    complete=len(details)==len(rows)
    peak=max((c['peak'] for c in details),default=0)
    total=sum(timeline)
    p2p=sum(series('torrents'))
    blocks=sum(series('blocks'))
    denied=sum(ev[5] for _,_,ev in rows)
    if peak>=100 or any(sum(c['minutes'])>=3000 for c in details):
        flags.append('burst')
        lines.append(f'Всплеск запросов · пик на одной ноде {peak} за секунду')
    if any(bits&32 for _,bits,_ in rows):
        flags.append('blocked')
        lines.append('Не менее половины запросов на одной ноде с меткой запрета')
    if denied:
        flags.append('denied')
        if kind=='other':
            lines.append(f'Отказы по внутренним направлениям · {denied}')
    # A single denied request or pure P2P is not a scanner indication.
    if kind=='other' and ('blocked' in flags or 'burst' in flags or denied>=3):
        kind='activity'
    if p2p>=2:
        flags.append('p2p')
        lines.append(f'Метка P2P · {p2p} запросов')
    if complete and sum(c['game'] for c in details)*2>total:
        flags.append('game')
        lines.append('Преобладают типичные порты игр или звонков')
    if timeline:
        label='Запросы по минутам' if complete else 'Запросы по минутам, часть нод'
        lines.append(label+' · '+' → '.join(map(str,timeline)))
    risk=2 if kind in ('service','local','scan') else int(kind!='other' or denied>0 or p2p>=2)
    # A horizontal-only signal mixed with P2P or predominantly game ports
    # warrants less confidence. Never downgrade service access, local or IP hits.
    if (kind=='scan' and not any(bits&3 for _,bits,_ in rows)
            and (p2p>=2 or 'game' in flags) and not denied):
        risk=1
        lines.append('Риск снижен из-за возможного P2P или игрового трафика.')
    if risk==2 and any(bits&1 for _,bits,_ in rows):
        risk=3
    return dict(risk=risk,flags=flags,kind=kind,lines=lines,timeline=timeline,
                complete=complete,peak=peak,blocked=blocks,p2p=p2p,denied=denied)
