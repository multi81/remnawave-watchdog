"""Stateful notification policy for five-minute snapshots. No network calls."""
import time

LABELS = {
    "both": "Совпадение IP и признаки сканирования",
    "ip": "IP из списка сканеров",
    "scan": "Перебор портов или адресов",
    "other": "Обращения к локальной сети или отказы",
}
SOURCES = {"government_networks": "государственные сети", "skipa": "СКИПА",
           "antiscanner": "сканеры", "antiscanner_sngvy": "AntiScanner",
           "c24be_gov": "C24Be", "behavior": "локальная база"}


def category(bits):
    if bits & 1:
        return "both" if bits & 6 else "ip"
    return "scan" if bits & 6 else "other"


def names(items):
    items = sorted(set(items))
    tail = f" и ещё {len(items)-5}" if len(items) > 5 else ""
    return ", ".join(str(x).upper()[:24] for x in items[:5]) + tail


def gaps(row, standby=()):
    ext = row["external"]
    flags = {}
    groups = (
        ("Нет снимка или другая база", row["missing"]),
        ("Неполный журнал", row["limited"]),
        ("Нет свежих строк Xray", set(row["idle"]) - set(standby)),
        ("Нет подходящих записей", set(row["no_window"]) - set(standby)),
        ("Устарели внешние данные", ext["gaps"]),
    )
    for label, items in groups:
        if items:
            flags[label] = names(items)
    for partial, label in ((False, "Недоступны базы"), (True, "Пропуски в базах")):
        bad = [SOURCES.get(k, k) for k, v in row["bases"].items()
               if v != "ok" and (v == "partial") == partial]
        if bad:
            flags[label] = ", ".join(sorted(bad))
    if row.get("policy_gap"):
        flags["Проверить версию или список служебных адресов"] = names(row["policy_gap"])
    if row.get('cards_ok') is False:
        flags['Карточки']='история недоступна'
    types=row.get("types",{})
    if types.get("disputed"):
        flags['Тарифы']='расхождение источников'
    if types.get('transport') or types.get("unavailable"):
        flags["Тип подписки"] = "сверка недоступна"
    if row["unknown"]:
        flags["Проверка подписок"] = "есть неподтверждённые сигналы"
    return flags


def clock(t):
    return time.strftime("%H:%M", time.gmtime(t + 10800))


def digest(row, history, total, standby=()):
    end = row["slot"]
    data = [v for v in history.values() if end-86400 < v["slot"] <= end]
    ext = row["external"]
    lines = ["🛡 Сторож · мониторинг за сутки", "",
             f"Проверки каждые 5 минут · {len(data)}/288",
             f"Сейчас внутри VPN · {total-len(row['missing'])}/{total} снимков",
             f"Снаружи · свежие данные на {ext['total']-len(ext['gaps'])}/{ext['total']}"]
    if row["idle"]:
        lines.append("Нет свежих строк · " + names(row["idle"]))
    hits = sum(any(c[0] for c in v["signals"].values()) for v in data)
    scans = sum(bool(v.get("internal",{}).get("local")) or any(c[1] or c[2] for c in v["signals"].values()) for v in data)
    both = sum(bool(v.get("internal",{}).get("both")) or any(c[6] for c in v["signals"].values()) for v in data)
    low = sum(any(any(c[3:6]) for c in v["signals"].values()) for v in data)
    lines += ["", "Интервалы с сигналами",
              f"IP из списка · {hits}   Перебор · {scans}   Оба признака · {both}",
              f"Локальные адреса или отказы · {low}"]
    lines.append("Служебные направления · " + str(sum(bool(v.get("internal",{}).get("service")) for v in data)))
    lines.append("Локальный перебор · " + str(sum(bool(v.get("internal",{}).get("local")) for v in data)))
    lines.append("Один профиль на разных нодах · " + str(sum(bool(v.get("multi_profiles")) for v in data)))
    for key,label in (('burst','Всплески'),('denied','Внутренние отказы'),('blocked','Много запретов'),('p2p','Метки P2P')):
        count=sum(bool(v.get('internal',{}).get(key)) for v in data)
        if count:lines.append(f'{label} · интервалов {count}')
    import watch_plans
    lines+=['',*watch_plans.totals(data)]
    weak = sum(bool(gaps(v, standby)) for v in data)
    issues = gaps(row, standby)
    if weak or issues or len(data)<288:
        lines += ["", f"⚠️ Неполные интервалы · {weak} из {len(data)} полученных"]
        lines.extend(k + " · " + v for k,v in issues.items())
    lines.append("Только наблюдение. Совпадение IP не доказывает атаку.")
    return "\n".join(lines)


def plan(row, history, old, markers, total, standby=(), daily_handled=False):
    """Markers are (opaque per-profile key, role, category), never raw identifiers."""
    now = row["at"]
    slot = row["slot"]
    day = (now + 10800) // 86400
    due = (now + 10800) % 86400 >= 36000
    state = dict(old)
    seen = {k:v for k,v in old.get("seen", {}).items() if now - 21600 < v <= now}
    pending = {k:dict(v) for k,v in old.get("pending", {}).items()}
    last = dict(old.get("last", {}))
    for key, role, kind in markers:
        if kind == "other":
            continue
        if key not in seen:
            entry = pending.setdefault(kind, {})
            entry[role] = entry.get(role, 0) + 1
        seen[key] = now
    chunks = []
    for kind in ("both", "ip", "scan"):
        if pending.get(kind) and now - last.get(kind, 0) >= 1800:
            node_counts = pending.pop(kind)
            chunks.append(f"{LABELS[kind]} · {sum(node_counts.values())}\nНоды · {names(node_counts)}")
            last[kind] = now
    if chunks:
        chunks = [f"🔎 Сторож · новые сигналы к {clock(slot)} МСК", *chunks,
                  "Проверьте журнал. Автоматической блокировки нет."]
    current = gaps(row, standby)
    previous = old.get("stable")
    consecutive = old.get("candidate") == current and old.get("slot") == slot - 300
    state.update(candidate=current, slot=slot, pending=pending, last=last,
                 seen=dict(sorted(seen.items(), key=lambda item:item[1])[-3000:]))
    if daily_handled and due and state.get('day') != day:
        state.update(day=day, stable=current)
    if due and state.get("day") != day:
        chunks.append(digest(row, history, total, standby))
        state.update(day=day, stable=current)
    elif consecutive and current != state.get('stable') and now-old.get("coverage_at",0) >= 1800:
        if current:
            changes = [k+" · "+v for k,v in current.items() if not previous or previous.get(k)!=v]
            restored = [k for k in (previous or {}) if k not in current]
            lines = ["⚠️ Сторож · проверка неполная", *changes]
            if restored:
                lines.append("Восстановлено · " + ", ".join(restored))
            if not changes:
                lines.extend("Остаётся · "+k+" · "+v for k,v in current.items())
            chunks.append("\n".join(lines))
        elif previous:
            chunks.append("✅ Сторож · охват проверок восстановлен")
        state.update(stable=current, coverage_at=now)
    return state, "\n\n".join(chunks)


def dispatch(row, history, old, markers, total, save, send, standby=(), daily_handled=False, notes=(), pages=None, context=None):
    """One attempt per run. Do not retry an uncertain delivery automatically."""
    now = row["at"]
    state, summary = plan(row, history, old, markers, total, standby, daily_handled)
    queue = list(state.get("retries", []))
    legacy = state.pop("queued", None)
    if legacy:
        queue.insert(0, legacy)
    review = list(state.get("review_log", []))
    previous = state.pop("inflight", None)
    if previous:
        review.append(previous)
    state["review_log"] = review[-64:]
    text = "\n\n".join([*notes, *([summary] if summary else [])])
    if text:
        if queue and not pages and not queue[-1].get("pages") and len((queue[-1]["text"]+text).encode("utf-16-le")) <= 7000:
            queue[-1] = dict(queue[-1], text=queue[-1]["text"]+"\n\n"+text)
        else:
            while text:
                end = min(len(text), 3550)
                while len(text[:end].encode("utf-16-le")) > 7100:
                    end -= 64
                if end < len(text):
                    end = text.rfind("\n\n", 0, end) if "\n\n" in text[:end] else end
                queue.append(dict(at=now, text=text[:end]))
                text = text[end:].lstrip("\n")
        if pages and summary and '🛡 Сторож · мониторинг за сутки' in summary:
            for entry in reversed(queue):
                if '🛡 Сторож · мониторинг за сутки' in entry['text']:
                    entry['pages']=pages
                    break
    # Keep the refused head, then compact the oldest backlog on a prolonged outage.
    if len(queue) > 128:
        cut = len(queue) - 127
        lost = sum(v.get("compacted", 1) for v in queue[1:1+cut])
        queue[1:1+cut] = [dict(at=queue[1]["at"], compacted=lost,
            text=f"⚠️ Очередь переполнена. Сообщений без подробностей · {lost}. Проверьте журналы.")]
    state["retries"] = queue
    if not queue or state.get("retry", 0) > now:
        save(state)
        return "waiting" if queue else "quiet"
    state.pop("retry", None)
    first = queue.pop(0)
    state.update(result="review", attempted=now, inflight=first)
    save(state)
    if context is not None:
        context['pages']=first.get('pages')
    status, delay = send(first["text"])
    state.pop("inflight")
    if status in ("429", "not_sent"):
        queue.insert(0, first)
        state.update(result=status, retry=now+max(120,delay))
    elif status == "ok":
        state.update(result="sent", sent=now)
    else:
        state["review_log"] = (review + [first])[-64:]
    save(state)
    return status
