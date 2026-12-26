"""Single local VPN input, bounded polling and notification-only integration."""
from contextlib import closing
import datetime as dt
import json
from pathlib import Path
import re
import secrets
import sys
import time

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))

import events
import internal_activity
import inventory as inv
import observe_buttons as buttons
import scanlists
import threats

STORE = buttons.STORE
BASE = Path("/var/lib/channel-watch")
LOG = Path("/var/log/remnanode/access.log")
PILOT = 7 * 86400
MSK = dt.timezone(dt.timedelta(hours=3))
SCHEMA = """
CREATE TABLE IF NOT EXISTS actions(nonce TEXT PRIMARY KEY, message INTEGER, card INTEGER REFERENCES cards(id)
 ON DELETE CASCADE, expires INTEGER, version INTEGER);
CREATE TABLE IF NOT EXISTS digest_pages(nonce TEXT, message INTEGER, page TEXT, text TEXT, expires INTEGER,
 PRIMARY KEY(nonce,page));
CREATE TABLE IF NOT EXISTS coverage(ts INTEGER PRIMARY KEY, limited INTEGER, checked INTEGER, matched INTEGER,
 loaded INTEGER, mode TEXT, trial INTEGER, paid INTEGER, skipped INTEGER);
CREATE TABLE IF NOT EXISTS delivery(k TEXT PRIMARY KEY, ts INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS runs(ts INTEGER PRIMARY KEY, requests INTEGER, accounts INTEGER, resolved INTEGER,
 tagged INTEGER, partial INTEGER, fresh INTEGER, feeds INTEGER, created INTEGER);
"""


def profiles(windows, lookup, now):
    ids = sorted(uid for uid in windows if re.fullmatch("[0-9]{1,10}", uid))
    result = {}
    if ids:
        start = ((now // 300) * 20) % len(ids)
        part = (ids[start:] + ids[:start])[:20]
        source = lookup(part) or {}
        for uid in part:
            row = source.get(uid)
            if not isinstance(row, dict) or str(row.get("id")) != uid:
                continue
            tag = str(row.get("tag") or "").upper()
            if tag in ("CORPORATE", "CORP"):
                windows.pop(uid, None)
                continue
            profile = {"TRIAL":"trial", "PAID":"paid"}.get(tag, "unknown")
            result[uid] = dict(ts=now, profile=profile, flags=[])
    return result


def snapshot(now, lookup, log=LOG, base=BASE, store=STORE, node="local"):
    # Empty input directory prevents importing other nodes' files and histories.
    blank = store / "empty"
    inv.require(not blank.exists() and not blank.is_symlink())
    data = inv.read(base / "ddos_state.json")["hosts"]
    hosts = [v for k, v in data.items() if k.casefold() == node.casefold()]
    inv.require(len(hosts) == 1 and isinstance(hosts[0],dict))
    local = hosts[0]
    windows, stats = internal_activity.read_log(log, now, [])
    signals = profiles(windows, lookup, now)
    shield = (local.get("last_m") or {}).get("shield") or {}
    mode = (shield.get("scan") or {}).get("mode")
    stats["shield_loaded"] = bool(shield.get("loaded"))
    stats["scanner_mode"] = "count" if mode == "count" else "other"
    refs = {}
    report = threats.report(blank, now, refs=refs, local_window=(windows,stats,signals),
                            local_host=local, feeds=base / "scanners")
    active = sum(w.count for w in windows.values())
    info = (active, len(windows), len(signals), sum(v["profile"] != "unknown" for v in signals.values()),
            int(stats["limited"] or stats["truncated"] or len(signals)<len(windows)),
            int(threats.fresh(local.get("last_ts"), now, 120)),
            sum(v in ("ok","partial") for v in report["lists"].values()))
    return (report, refs), info


def ingest(db, prepared, info, now):
    db.executescript(SCHEMA)
    counts = events.collect(db, STORE/"empty", 1, now, prepared=prepared)
    with db:
        db.execute("INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?,?,?,?,?)", (now,*info,counts["new"]))
        report = prepared[0]
        a = report["access"]
        sources = [r for r in report["rows"] if r["scope"] == "source"]
        profiles = report["profiles"]
        db.execute("INSERT OR REPLACE INTO coverage VALUES (?,?,?,?,?,?,?,?,?)",
                   (now, int(a["limited"] or a["truncated"]), len(sources),
                    sum(bool(r["matches"]) for r in sources), int(a["shield_loaded"]),
                    a["scanner_mode"], profiles.get("trial",0), profiles.get("paid",0), a["ignored"]))
        db.execute("DELETE FROM coverage WHERE ts<?",(now-30*86400,))
        db.execute("DELETE FROM digest_pages WHERE expires<=?",(now,))
        db.execute("DELETE FROM actions WHERE expires<=?",(now,))
        db.execute("DELETE FROM delivery WHERE ts<?",(now-30*86400,))
        db.execute("DELETE FROM runs WHERE ts<?",(now-30*86400,))
    return counts


def report_pages(db, now, start, final=False):
    since = start if final else max(start, now-86400)
    runs, peak, partial, missing, incomplete, first, last = db.execute(
        "SELECT count(*),max(accounts),sum(partial),sum(1-fresh),sum(feeds<?),min(ts),max(ts) "
        "FROM runs WHERE ts BETWEEN ? AND ?", (len(threats.SOURCES),since,now)).fetchone()
    if not runs:
        return "⚪ Наблюдение · Нет проверок за период", {k:"Нет данных за период" for k in buttons.PAGES}
    current = db.execute("SELECT accounts,resolved,tagged,partial,fresh,feeds FROM runs WHERE ts=?",
                         (last,)).fetchone()
    accounts, resolved, tagged, limited, fresh, feeds = current
    clients, cases, attacks, critical = db.execute("""
        SELECT count(DISTINCT CASE WHEN c.scope='activity' AND h.risk>=2 THEN c.subject END),
               count(DISTINCT CASE WHEN c.scope='activity' AND h.risk>=2 THEN c.id END),
               count(DISTINCT CASE WHEN c.scope='server' AND h.risk>=2 THEN c.id END),
               count(DISTINCT CASE WHEN h.risk>=3 THEN c.id END)
        FROM history h JOIN cards c ON c.id=h.card
        WHERE h.ts BETWEEN ? AND ?""", (since,now)).fetchone()
    stamp = lambda t: dt.datetime.fromtimestamp(t,MSK).strftime("%d.%m %H:%M")
    extra = db.execute("SELECT limited,checked,matched,loaded,mode,trial,paid,skipped FROM coverage "
                       "WHERE ts=?", (last,)).fetchone()
    problems = []
    if now-last > 900:
        problems.append("данные устарели")
    if limited and (not extra or extra[0]):
        problems.append("журнал проверен частично")
    if accounts > resolved:
        problems.append(f"без сверки в панели — {accounts-resolved}")
    if resolved > tagged:
        problems.append(f"без метки тарифа — {resolved-tagged}")
    if not fresh:
        problems.append("нет свежих метрик")
    if feeds < len(threats.SOURCES):
        problems.append("часть баз недоступна")
    if extra and (not extra[3] or extra[4] != "count"):
        problems.append("проверить режим Shield")
    if extra and extra[7]:
        problems.append("есть неразобранные строки")
    headline = ("🔴 Высокий риск" if critical else "🟠 Есть события для проверки" if clients or attacks
                else "🟡 Явных угроз нет. Есть пробелы в данных" if problems or partial or missing or incomplete
                else "🟢 Признаков угроз не выявлено")
    title = "Итог пилота" if final else "Сводка"
    lines = [f"🛡 Наблюдение · {title}", f"{stamp(first)} — {stamp(last)} МСК", headline,
             f"Проверок — {runs} · максимум профилей за 5 минут — {peak}",
             f"Подозрительных профилей — {clients} · сигналов о проблемах сервера — {attacks}",
             f"Последние 5 минут · в панели найдено {resolved} из {accounts}"]
    if problems:
        lines.append("Последняя проверка\n" + "\n".join("• "+p for p in problems))
    if partial or missing or incomplete:
        lines.append(f"За период · с ограничением журнала или сверки — {partial}, без свежих метрик — {missing}, с нехваткой баз — {incomplete}")
    lines.append("Пилот только наблюдает. Блокировки не применяет.")
    if clients or attacks:
        lines.append("Проверьте карточки событий перед любыми действиями.")
    details = f"Проверок — {runs}. Пик за 5 минут — {peak}. Последний срез — {accounts}. Найдено в панели — {resolved}."
    external = f"Серьёзных сигналов сервера — {attacks}. Это могут быть и сбои."
    defense = f"Без свежих метрик — {missing} из {runs}. Баз доступно — {feeds}/{len(threats.SOURCES)}."
    if extra:
        _, checked, matched, loaded, mode, trial, paid, skipped = extra
        details += f" Пробных — {trial}, платных — {paid}, без точной метки — {resolved-tagged}."
        external += (f" В выборке Shield адресов — {checked}, совпадений — {matched}. Совпадение не доказывает атаку."
                     if loaded and fresh else " Свежего снимка Shield нет.")
        defense += (" Shield включён." if loaded else " Нет подтверждения работы Shield.")
        if mode == "count":
            defense += " Сканеры — только подсчёт."
        defense += f" Неразобранных строк — {skipped}."
    pages = {"d": details, "p": f"Профилей с подозрительной активностью — {clients}. Карточек по ним — {cases}. "
             "Это поведенческие сигналы для проверки, а не доказательство атаки.",
             "x": external, "s": defense}
    return "\n".join(lines), pages


def digest(db, now, start, final=False):
    return report_pages(db, now, start, final)[0]


def deliver(db, now, start, owner, tg):
    inv.require(re.fullmatch("[1-9][0-9]{0,18}",owner))
    d = dt.datetime.fromtimestamp(now,MSK)
    final = now >= start+PILOT
    sent = []
    def send(k, payload, item=None, pages=None):
        with db:
            if not db.execute("INSERT OR IGNORE INTO delivery VALUES(?,?,'attempt')",(k,now)).rowcount:
                return
        nonce = secrets.token_hex(12)
        if item:
            payload["reply_markup"] = buttons.keyboard(nonce)
        if pages:
            payload["reply_markup"] = buttons.report_keyboard(nonce)
        payload["chat_id"] = owner
        response = tg("sendMessage",payload)
        result = (response or {}).get("result") or {}
        if not (response or {}).get("ok") or str((result.get("chat") or {}).get("id")) != owner:
            return
        with db:
            if pages:
                db.executemany("INSERT INTO digest_pages VALUES(?,?,?,?,?)",
                               [(nonce,result["message_id"],key,value,now+7*86400) for key,value in pages.items()])
            if item:
                db.execute("DELETE FROM actions WHERE card=?", (item["id"],))
                db.execute("INSERT INTO actions VALUES(?,?,?,?,?)",
                           (nonce, result["message_id"], item["id"], min(now+86400,start+PILOT), item["last"]))
            db.execute("UPDATE delivery SET state='sent' WHERE k=?",(k,))
        sent.append(k)
    if final or (d.hour>=10 and now-start>=3600):
        text, pages = report_pages(db, now, start, final)
        send("final" if final else "day:"+d.date().isoformat(),{"text":text},pages=pages)
    if not final and not db.execute("SELECT 1 FROM delivery WHERE k LIKE 'card:%' AND ts>?",(now-1800,)).fetchone():
        item = db.execute("""SELECT id FROM cards WHERE risk>=2 AND state='new' AND last>=?
            AND NOT EXISTS (SELECT 1 FROM delivery WHERE k='card:'||cards.id||':'||cards.risk)
            ORDER BY risk DESC,last DESC LIMIT 1""",(now-900,)).fetchone()
        if item:
            card = events.cards(db,item[0])[0]
            send(f'card:{item[0]}:{card["risk"]}',{"text":"Пилот · только наблюдение\n"+events.preview(card)},card)
    return len(sent)


def run():
    now = int(time.time())
    start = int((STORE/"start").read_text("ascii"))
    inv.require(0 < start <= now)
    if now > start + PILOT + 900:
        return
    sys.path.append("/opt/channel-watch")
    import shieldbot
    owner = shieldbot.owner_chat()
    inv.require(isinstance(owner,str) and owner.isascii() and owner.isdigit() and int(owner)>0)
    with closing(events.database(STORE,True)) as db:
        if now < start+PILOT:
            prepared,info = snapshot(now, scanlists.panel_users, node=(STORE / "node").read_text(encoding="utf-8").strip())
            counts = ingest(db,prepared,info,now)
            print(json.dumps({"coverage":info,"cards":counts}))
        if (STORE/"notify").is_file() and db.execute("SELECT count(*) FROM runs").fetchone()[0]:
            print("sent",deliver(db, now,start,owner,shieldbot.tg_call))


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        print("Pilot failed",type(exc).__name__)
        sys.exit(1)
