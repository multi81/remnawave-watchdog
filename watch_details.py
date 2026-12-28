"""Private operator-only details, passive observation."""
import time
import watch_cards, watch_plans, watch_profiles as profiles
TITLES={'ip':'Совпадение сети','service':'Служебные направления','scan':'Перебор','local':'Локальная сеть','activity':'Всплеск или отказы'}
TAGS={'burst':'всплеск','denied':'отказы','blocked':'много запретов','game':'игры или звонки','p2p':'P2P'}

def stamp(ts):return time.strftime('%d.%m %H:%M',time.gmtime(ts+10800))

def sync(row,history,state):
    now=row['at']
    recent=[]
    for code,item in state['cases'].items():
        obs=item.get('observation')
        if not obs or obs['at']<=now-86400:continue
        plan=item.get('plan',{}) if row['types'].get('enabled') else {}
        text=TITLES[obs['kind']]+' · '+', '.join(k.upper() for k in obs['roles'])
        text+=' · '+profiles.label(obs.get('tag'),plan.get('provider'))
        if obs['flags']:text+=' · '+', '.join(TAGS.get(f,'') for f in obs['flags'])
        compact=code[:10].upper()
        if obs['at']==now:
            watch_cards.record(compact,obs['risk'],now,text)
        recent.append((obs['risk'],obs['at'],compact,text))
    end=row['slot']
    rows=[v for v in history.values() if end-86400<v['slot']<=end]
    ext=row['external']
    missing=', '.join(ext['gaps']) or 'нет'
    window=f'{stamp(end-86400)} — {stamp(end)} МСК'
    clients=[f'Профили с сигналами за сутки · {len(recent)}',window]
    for risk,at,code,text in sorted(recent,reverse=True)[:15]:
        clients+=['',f'{code} · {stamp(at)} · риск {risk}/4',text]
    if len(recent)>15:clients.append('Показаны 15 с наибольшим риском.')
    coverage=['Состояние защиты',window,'Только наблюдение. Отметки не меняют доступ.',
        f"Внутри VPN · {row['expected']-len(row['missing'])}/{row['expected']}",
        'Нет снимка · '+(', '.join(row['missing']) or 'нет'),
        'Неполный журнал · '+(', '.join(row['limited']) or 'нет'),
        'Нет трафика · '+(', '.join(row['idle']) or 'нет'),
        'Нет реестра · '+(', '.join(row.get('policy_gap',[])) or 'нет')]
    external=['Внешние угрозы · данные Shield',window,
        f"Свежие данные · {ext['total']-len(ext['gaps'])}/{ext['total']}",
        'Нет свежих данных · '+missing,
        'Интервалы с пропусками · '+str(sum(bool(r['external']['gaps']) for r in rows)),
        'Счётчики показывают количество пакетов. Число атак по ним определить нельзя.']
    if 'sources' in ext:
        external+=["Последний снимок со счётчиками · "+str(ext['sources'])+" серверов",
          "Пакеты с совпадением по списку · "+str(ext['packets'])]
    external+=['','Списки сканеров']
    for k,v in row['bases'].items():
        external.append(k+' · '+{'ok':'проверен','partial':'принят частично','stale':'устарел'}.get(v,'нет данных'))
    main=['Подробнее',window,f"Интервалов · {len(rows)} из 288",*watch_plans.totals(rows),
        'Непробная подписка не подтверждает оплату.',
        'Не удалось сверить с панелью · '+str(sum(r['unknown'] for r in rows)),
        'Ожидают подтверждения типа сейчас · '+str(row['types']['pending'])]
    return dict(d='\n'.join(main),p='\n'.join(clients),x='\n'.join(external),s='\n'.join(coverage))
