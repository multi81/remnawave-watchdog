"""Read-only evidence for client windows and scanner delivery. No access decisions."""
import html
import re

DAY = 86400
FRESH = 210


def recent(t, now, ttl=FRESH):
    return type(t) in (int, float) and 0 < t and -10 <= now - t <= ttl


def observe(state, sample, now):
    """Advance once per different collector poll, never per repeated transport sample."""
    if not isinstance(sample, dict):
        return
    checked, start, ino, size = (sample.get(k) for k in ("checked", "start", "ino", "size"))
    if (not all(type(v) is int and v >= 0 for v in (checked, start, ino, size))
            or not recent(checked, now) or start > checked or not ino):
        return
    prev = state.get("checked", 0)
    if checked <= prev:
        return
    adjacent = prev > 0 and checked - prev <= 300
    if not adjacent:
        state.pop("last_rotation", None)
        state.pop("frequent", None)
        state.pop("partial_at", None)
        state.pop("pending", None)
    if adjacent and (ino != state["ino"] or size < state["size"]):
        last = state.get("last_rotation")
        state["frequent"] = bool(last and 0 < checked - last <= DAY + 180)
        state["last_rotation"] = checked
        state["rotation_cause"] = state["cause"] = "replace" if ino != state["ino"] else "truncate"
    elif adjacent and start != state["start"]:
        if checked - prev > 145:
            state["cause"] = "gap"
        elif sample.get("limit") is True:
            state["cause"] = "limit"
        elif sample.get("lag") is True:
            state["cause"] = "lag"
        elif state["start"] and start:
            state["cause"] = "reset"
    elif not adjacent:
        state["cause"] = "initial"
    full = bool(start and checked - start >= DAY and sample.get("ready", True) is True)
    rule = sample.get("rule")
    state.update(checked=checked, start=start, ino=ino, size=size, full=full)
    if full:
        state.pop("partial_at", None)
        state.pop("frequent", None)
        reason = ""
    else:
        since = state.setdefault("partial_at", checked)
        reason = ("frequent" if state.get("frequent") else
                  "stuck" if checked - since >= DAY + 300 else
                  rule if rule in ("daily", "hourly") else "")
    if not adjacent or state.get("reason") != reason:
        state["pending"] = checked
    state["reason"] = reason


CAUSE = {"replace": "журнал заменён", "truncate": "размер журнала уменьшился",
         "gap": "пауза между проверками", "lag": "журнал прочитан не до конца",
         "limit": "достигнут лимит карты", "reset": "период начался заново"}
LABEL = {"daily": "найдено правило ежедневной ротации",
         "hourly": "найдено правило ежечасной ротации",
         "frequent": "между сменами или усечениями журнала около суток или меньше",
         "stuck": "за сутки наблюдения полное окно не собрано"}


def notify(hosts, now, send):
    """One grouped opening, escalation and confirmed recovery. Retry failed sends slowly."""
    changes = []
    for name, entry in hosts.items():
        w = entry.get("window") or {}
        if not recent(w.get("checked"), now) or w["checked"] <= w.get("pending", now):
            continue
        reason, active = w.get("reason"), w.get("notified", "")
        if reason == active or now < w.get("retry", 0):
            continue
        if not reason and not w.get("full"):
            continue
        if active and reason and (active in ("stuck", "frequent") or reason in ("daily", "hourly")):
            continue
        changes.append((name, w, reason))
    if not changes:
        return
    for batch_start in range(0, len(changes), 8):
        batch = changes[batch_start:batch_start + 8]
        lines = ["Сторож · сверка клиентов за 24 часа"]
        for name, w, reason in batch:
            title = html.escape(str(name)[:48])
            if not reason:
                lines.append("✅ " + title + " — полные сутки подтверждены")
                continue
            age = (w["checked"] - w["start"]) // 60 if w["start"] else 0
            lines.append("⚠️ %s — %s. Собрано %d ч %02d мин." %
                         (title, LABEL[reason], age // 60, age % 60))
            cause = w.get("rotation_cause" if reason == "frequent" else "cause")
            if cause in CAUSE:
                lines.append("Последнее наблюдение — " + CAUSE[cause] + ".")
        if any(reason for _, _, reason in batch):
            lines.append("Проверьте журнал Xray и сборщик. По неполным данным нельзя исключить клиента.")
        try:
            ok = send("\n".join(lines)) == "ok"
        except Exception:
            ok = False
        for _, w, reason in batch:
            if ok:
                w.update(notified=reason, retry=0)
            else:
                w["retry"] = int(now) + 600


def installed(summary, entry, now):
    """Recovery requires fresh local evidence for the exact published bytes."""
    stamp, digest = summary.get("ts"), summary.get("sha256")
    if (summary.get("sent") is False or not recent(stamp, now, 30 * 3600)
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
        return False
    last = entry.get("last_m") or {}
    sh = last.get("shield") or {}
    scan = sh.get("scan") or {}
    return (sh.get("loaded") is True and recent(last.get("ts"), now)
            and recent(sh.get("at"), now) and recent(scan.get("updated"), now, 30 * 3600)
            and stamp <= scan["updated"] <= sh["at"] + 10
            and scan.get("sha256") == digest)


def delivery(summary, hosts, now):
    result = dict(summary.get("hosts") or {})
    for name, status in result.items():
        if isinstance(status, str) and not status.startswith("ok"):
            try:
                if installed(summary, hosts.get(name) or {}, now):
                    result[name] = "ok"
            except (TypeError, AttributeError, ValueError):
                continue
    return result

def overview(hosts, now):
    current = [e["window"] for e in hosts.values() if isinstance(e.get("window"), dict)]
    if not current:
        return ""
    fresh = [w for w in current if recent(w.get("checked"), now)]
    full = sum(w.get("full") is True for w in fresh)
    return ("Сверка клиентов за 24 часа · полное окно %d/%d · неполное %d · нет свежих данных %d"
            % (full, len(current), len(fresh) - full, len(current) - len(fresh)))
