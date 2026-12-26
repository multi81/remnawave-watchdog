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
    scans = sum(any(c[1] or c[2] for c in v["signals"].values()) for v in data)
    both = sum(any(c[6] for c in v["signals"].values()) for v in data)
    low = sum(any(any(c[3:6]) for c in v["signals"].values()) for v in data)
    lines += ["", "Интервалы с сигналами",
              f"IP из списка · {hits}   Перебор · {scans}   Оба признака · {both}",
              f"Локальные адреса или отказы · {low}"]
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
    return state, "\n\n".join(chunks)[:3900]


def dispatch(row, history, old, markers, total, save, send, standby=(), daily_handled=False):
    """Persist before sending. Retry only an explicit refusal or a failed connection."""
    now = row["at"]
    queued = old.get("queued")
    state, text = plan(row, history, old, markers, total, standby, daily_handled)
    if queued and now - queued["at"] <= 1800:
        text = (text + "\n\n" + queued["text"]).strip()[:3900]
    if old.get("retry", 0) > now:
        if text:
            state["queued"] = dict(at=queued["at"] if queued else now, text=text)
        save(state)
        return "waiting"
    state.pop("retry", None)
    state.pop("queued", None)
    if not text:
        save(state)
        return "quiet"
    state.update(result="review", attempted=now)
    save(state)
    status, delay = send(text)
    if status in ("429","not_sent"):
        state.update(result=status, retry=now+max(120,delay),
                     queued=queued if queued and queued["text"]==text else dict(at=now,text=text))
    elif status=="ok":
        state.update(result="sent", sent=now)
    save(state)
    return status
