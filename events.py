"""Private, local event history. Only explicit CLI operations write to SQLite."""
import argparse
from contextlib import closing
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time

import inventory as inv
import threats

STATES = {"new": "Новое", "watch": "Наблюдать", "confirmed": "Подтверждено",
          "false_positive": "Ложная тревога", "resolved": "Закрыто"}
SCOPES = {"activity": "Подписка", "server": "Сервер", "channel": "Канал", "monitor": "Мониторинг",
          "scanner": "Списки", "isolation": "Изоляция"}
SCHEMA = """
CREATE TABLE config(secret BLOB NOT NULL);
CREATE TABLE cards(id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL, scope TEXT NOT NULL,
 label TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, risk INTEGER NOT NULL,
 state TEXT NOT NULL, details TEXT NOT NULL, repeats INTEGER NOT NULL);
CREATE INDEX recent ON cards(subject,label,last);
CREATE TABLE history(card INTEGER REFERENCES cards(id) ON DELETE CASCADE,
 ts INTEGER NOT NULL, action TEXT NOT NULL, risk INTEGER NOT NULL, details TEXT NOT NULL);
CREATE INDEX card_history ON history(card);
"""


def database(folder, create=False):
    if create:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = folder.lstat()
    inv.require(stat.S_ISDIR(info.st_mode))
    if os.name == "posix":
        inv.require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    file = folder / "events.sqlite"
    new = not os.path.lexists(file)
    if new:
        inv.require(create)
        os.close(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    meta = file.lstat()
    inv.require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
    if os.name == "posix":
        inv.require(meta.st_uid == os.geteuid() and not meta.st_mode & 0o077)
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(file) + suffix)
        if os.path.lexists(side):
            inv.require(stat.S_ISREG(side.lstat().st_mode) and side.lstat().st_nlink == 1)
    db = sqlite3.connect(file, timeout=5)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA secure_delete=ON")
        if new:
            db.executescript("BEGIN IMMEDIATE;" + SCHEMA)
            db.execute("INSERT INTO config VALUES (?)", (secrets.token_bytes(32),))
            db.commit()
        inv.require(len(db.execute("SELECT secret FROM config").fetchone()[0]) == 32)
        return db
    except Exception:
        db.close()
        raise


def token(secret, origin, scope, key):
    raw = json.dumps([origin, scope, key], ensure_ascii=True).encode()
    return hmac.digest(secret, raw, hashlib.sha256).hex()


def channels(folder, now):
    state = inv.read(folder / "state.json")
    actual = state["channels"]
    inv.require(isinstance(actual, dict))
    expected = [r["name"] for r in inv.rows(inv.read(folder / "channels.json")["channels"])]
    inv.require(expected and len(set(expected)) == len(expected) and all(isinstance(n, str) and n for n in expected))
    if not threats.fresh(state.get("last_run"), now, 600):
        yield "monitor", "probe", threats.finding("Устарел снимок каналов", 1, 2)
        return
    for name in expected:
        value = actual.get(name) or {}
        if value.get("status") in ("DOWN", "FAIL"):
            yield "channel", name, threats.finding("Активный канал недоступен", 2, 1)
        elif value.get("status") != "OK":
            yield "channel", name, threats.finding("Нет актуального результата канала", 1, 0)
        elif value.get("quality") != "OK":
            yield "channel", name, threats.finding("Проверить качество канала", 1, 0)


def record(db, subject, scope, event, context, now):
    label, risk = event["label"], event["risk"]
    details = json.dumps(dict(confidence=event["confidence"], reasons=event["reasons"], **context),
                         ensure_ascii=False, sort_keys=True)
    old = db.execute("SELECT * FROM cards WHERE subject=? AND label=? ORDER BY last DESC,id DESC LIMIT 1",
                     (subject, label)).fetchone()
    if old and now < old["last"]:
        return None
    if old and now-old["last"] < 3600 and old["state"] not in ("resolved", "false_positive"):
        if old["last"]//300 == now//300 and old["details"] == details and risk == old["risk"]:
            return None
        cid = old["id"]
        action = "escalated" if risk > old["risk"] else "observed"
        db.execute("UPDATE cards SET last=?,risk=?,details=?,repeats=repeats+1 WHERE id=?",
                   (now, risk, details, cid))
    else:
        if old and old["last"]//300 == now//300 and risk <= old["risk"] and old["details"] == details:
            return None
        cid = db.execute("INSERT INTO cards(subject,scope,label,first,last,risk,state,details,repeats) "
                         "VALUES(?,?,?,?,?,?,'new',?,1)", (subject,scope,label,now,now,risk,details)).lastrowid
        action = "new"
    db.execute("INSERT INTO history VALUES(?,?,?,?,?)", (cid,now,action,risk,details))
    return action


def collect(db, folder, origin, now, log=None, *, prepared=None):
    inv.require(type(origin) is int and 1 <= origin <= 65535)
    secret = db.execute("SELECT secret FROM config").fetchone()[0]
    counts = dict(new=0, escalated=0, observed=0)
    def push(scope, key, event, context=None):
        k = record(db, token(secret, origin, scope, key), scope, event, dict(origin=origin, **(context or {})), now)
        if k:
            counts[k] += 1
    has_channels = (folder/"channels.json").exists() or (folder/"state.json").exists()
    inputs = ("ddos_state.json", "torrent_state.json", "signals.json", "session_metrics.json",
              "routing-profiles.json", "clients.json", "behavior.json", "scanners/summary.json")
    with db:
        db.execute("BEGIN IMMEDIATE")
        if has_channels:
            for scope, key, event in channels(folder, now):
                push(scope, key, event)
        if prepared is not None or log or any((folder/f).exists() for f in inputs):
            refs = {}
            if prepared is None:
                report = threats.report(folder, now, log, refs=refs)
            else:
                report, refs = prepared
            shield = {}
            for row in report["rows"]:
                if row["scope"] == "source":
                    item = shield.setdefault(row["server"], dict(total=0, matched=0, sources=set()))
                    item["total"] += 1
                    item["matched"] += bool(row["matches"])
                    item["sources"].update(row["matches"])
            for row in report["rows"]:
                if row["scope"] == "source":
                    continue
                context = dict(profile=row["profile"], matches=row["matches"], coverage=row["coverage"])
                if row["number"] in shield:
                    source = shield[row["number"]]
                    context.update(checked=source["total"], matched=source["matched"],
                                   matches=sorted(source["sources"]), coverage=report["lists"] and (
                                       "full" if all(v == "ok" for v in report["lists"].values()) else "partial"))
                if row.get("timeline"):
                    context["timeline"] = row["timeline"]
                for event in row["events"]:
                    if event["risk"] > 0:
                        push(row["scope"], refs[row["number"]], event, context)
                if row["scope"] == "activity" and row["matches"] and not row["risk"]:
                    push("scanner", ["activity", refs[row["number"]]],
                         threats.finding("Справочное совпадение сети", 0, 0, "Принадлежность не установлена"), context)
            for scope, group in report["groups"].items():
                if scope == "summary" and (group["checked_hosts"] is None or group["checked_hosts"] < group["hosts"]):
                    push("monitor", "client_checks", threats.finding("Охват проверки клиентов неполный", 1, 1,
                         "Проверить наличие журналов и версии агентов"))
                if group["coverage"] != "full":
                    push("monitor", scope, threats.finding("Неполная сверка списков", 1, 1, group["coverage"]))
                if group["matches"]:
                    push("scanner", scope, threats.finding("Совпадения в выборке", 0, 0,
                         f'Записей с совпадениями — {group["matches"]}'), dict(group=scope, sources=group["sources"]))
            for item in report["isolation"] or []:
                if item["private"] != "declared":
                    push("isolation", item["number"], threats.finding("Проверить изоляцию профиля", 1, 1,
                         item["private"], f'Профиль {item["number"]}'))
            a = report["access"]
            if a and (a["limited"] or a["truncated"]):
                push("monitor", "window", threats.finding("Неполное окно журнала", 1, 1))
        else:
            inv.require(has_channels)
        purge(db, now)
    return counts


def purge(db, now):
    db.execute("DELETE FROM history WHERE ts < ?", (now - 30*86400,))
    db.execute("DELETE FROM cards WHERE last < ? AND NOT EXISTS "
               "(SELECT 1 FROM history WHERE card=cards.id)", (now - 30*86400,))


def decide(db, cid, action, now):
    inv.require(action in STATES and action != "new")
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT state,risk FROM cards WHERE id=?", (cid,)).fetchone()
        inv.require(row is not None)
        if row["state"] != action:
            db.execute("UPDATE cards SET state=? WHERE id=?", (action,cid))
            db.execute("INSERT INTO history VALUES(?,?,?,?,?)", (cid,now,action,row["risk"],"{}"))


def cards(db, cid=None, state=None, minimum=0):
    sql = "SELECT id,substr(subject,1,12) AS reference,scope,label,first,last,risk,state,repeats,details FROM cards WHERE risk>=?"
    values = [minimum]
    if state:
        sql += " AND state=?"
        values.append(state)
    if cid is not None:
        sql += " AND id=?"
        values.append(cid)
    result = []
    for row in db.execute(sql+" ORDER BY last DESC,risk DESC,id DESC LIMIT 100", values):
        item = dict(row)
        item["details"] = json.loads(item["details"])
        if cid is not None:
            item["history"] = [dict(h, details=json.loads(h["details"])) for h in db.execute(
                "SELECT ts,action,risk,details FROM history WHERE card=? ORDER BY rowid DESC LIMIT 200", (cid,))]
        result.append(item)
    return result


def stamp(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%d.%m %H:%M UTC")


def preview(item):
    d = item["details"]
    labels = {"review":"Проверить порядок и условия правил", "missing":"Общий запрет не найден",
              "unknown":"Не удалось оценить данные", "stale":"Устаревший снимок", "partial":"Часть баз недоступна",
              "invalid":"Есть ошибки входных данных", "unavailable":"Нет доступных баз"}
    lines = [f'Сторож · #{item["id"]} · {SCOPES[item["scope"]]} · {STATES[item["state"]]}',
             item["label"], f'Уровень — {threats.LEVEL[item["risk"]]} · уверенность {d["confidence"]}',
             f'Первое наблюдение {stamp(item["first"])} · последнее {stamp(item["last"])}',
             f'Наблюдений — {item["repeats"]}', *(labels.get(x,x) for x in d["reasons"])]
    lines.append(f'Источник {d["origin"]} · код {item["reference"]}')
    if "checked" in d:
        lines.append(f'Адресов в снимке Shield {d["checked"]} · совпадений {d["matched"]}')
    if d.get("profile") in ("trial","corporate","paid"):
        lines.append("Профиль — " + threats.PROFILES[d["profile"]])
    if d.get("matches"):
        lines.append("Совпадение сети не подтверждает личность · " + ", ".join(d["matches"]))
    if d.get("coverage") in ("partial", "unavailable", "invalid_ip"):
        lines.append("Сверка адресов неполная")
    for minute in d.get("timeline", []):
        lines.append(f'{stamp(minute["minute_utc"]*60)} · запросов {minute["requests"]} · служебных {minute.get("service", 0)}')
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Сторож М3.3 · локальный центр событий")
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("collect")
    p.add_argument("--sources", required=True, type=Path)
    p.add_argument("--origin", required=True, type=int)
    p.add_argument("--access-log", type=Path)
    p = sub.add_parser("list")
    p.add_argument("--state", choices=STATES)
    p.add_argument("--minimum", type=int, choices=range(5), default=0)
    for cmd in ("show","preview","mark"):
        p = sub.add_parser(cmd)
        p.add_argument("id", type=int)
        if cmd == "mark":
            p.add_argument("action", choices=list(STATES)[1:])
    a = parser.parse_args(argv)
    now = int(time.time())
    try:
        with closing(database(a.store, a.cmd == "collect")) as db:
            if a.cmd == "collect":
                result = collect(db, a.sources, a.origin, now, a.access_log)
                text = "Новых {new} · повысился риск {escalated} · повторных наблюдений {observed}".format(**result)
            elif a.cmd == "list":
                result = cards(db, state=a.state, minimum=a.minimum)
                text = "\n".join(f'#{x["id"]} · {x["reference"]} · {stamp(x["last"])} · {STATES[x["state"]]} · '
                                  f'{threats.LEVEL[x["risk"]]} · {x["label"]}' for x in result) or "Нет событий"
            else:
                if a.cmd == "mark":
                    decide(db, a.id, a.action, now)
                found = cards(db, a.id)
                inv.require(found)
                result = found[0]
                text = preview(result)
                if a.cmd == "show":
                    actions = dict(STATES, escalated="Повышение риска", observed="Повтор")
                    for h in result["history"]:
                        text += f'\n{stamp(h["ts"])} · {actions[h["action"]]} · {threats.LEVEL[h["risk"]]}'
                if a.cmd == "preview":
                    result = {"preview":text, "sent":False}
        print(json.dumps(result, ensure_ascii=False) if a.json else text)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError):
        parser.exit(2, "Проверьте входные файлы, права каталога и номер события.\n")


if __name__ == "__main__":
    main()
