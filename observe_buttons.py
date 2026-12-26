"""Owner-only observation labels. No firewall or subscription actions."""
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import stat

STORE = Path("/var/lib/channel-watch/events-pilot")
ACTIONS = {"w": ("watch", "Наблюдать"), "y": ("confirmed", "Подтверждено"),
           "n": ("false_positive", "Ложная тревога"), "r": ("resolved", "Закрыто")}


def keyboard(nonce):
    buttons = [dict(text=label, callback_data=f"ev:{nonce}:{code}") for code, (_, label) in ACTIONS.items()]
    return {"inline_keyboard": [buttons[:2], buttons[2:]]}


PAGES = {"d": "Подробнее", "p": "Подозрительные клиенты",
         "x": "Внешние угрозы", "s": "Состояние защиты"}


def report_keyboard(nonce):
    keys = [dict(text=label, callback_data=f"ev:{nonce}:{code}") for code, label in PAGES.items()]
    return {"inline_keyboard": [keys[:2], keys[2:]]}


def mark(cq, owner, now, folder):
    actor = str((cq.get("from") or {}).get("id"))
    msg = cq.get("message") or {}
    chat = msg.get("chat") or {}
    if (not re.fullmatch("[1-9][0-9]{0,18}", owner) or actor != owner or str(chat.get("id")) != owner
            or chat.get("type") != "private" or type(msg.get("message_id")) is not int):
        return "Нет доступа"
    match = re.fullmatch(r"ev:([0-9a-f]{24}):([wynrdpxs])", str(cq.get("data") or ""))
    if not match:
        return "Неизвестная кнопка"
    token, code = match.groups()
    path = folder / "events.sqlite"
    for f in (folder, path):
        st = f.lstat()
        if not (stat.S_ISDIR(st.st_mode) if f == folder else stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
            return "Журнал недоступен"
        if os.name == "posix" and (st.st_uid != os.geteuid() or st.st_mode & 0o077):
            return "Журнал недоступен"
    if code in PAGES:
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=2)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            row = db.execute("SELECT text FROM digest_pages WHERE nonce=? AND message=? "
                             "AND page=? AND expires>?", (token, msg["message_id"], code, now)).fetchone()
            return row[0][:195] if row else "Отчёт устарел или недоступен"
    with closing(sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, timeout=2)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT a.card,c.risk,c.state FROM actions a JOIN cards c ON c.id=a.card "
                         "WHERE a.nonce=? AND a.message=? AND a.expires>? AND NOT EXISTS (SELECT 1 FROM history h WHERE h.card=a.card AND h.action='escalated' AND h.ts>a.version)",
                         (token,msg["message_id"],now)).fetchone()
        if not row:
            return "Кнопка устарела или уже использована"
        cid, risk, previous = row
        action, title = ACTIONS[code]
        db.execute("DELETE FROM actions WHERE card=?", (cid,))
        if previous != action:
            db.execute("UPDATE cards SET state=? WHERE id=?", (action,cid))
            db.execute("INSERT INTO history VALUES(?,?,?,?,?)", (cid,now,action,risk,"{}"))
    return f"Событие #{cid} · {title}"


def handle_event(cq, owner, tg, now, folder=STORE):
    try:
        text = mark(cq, str(owner), int(now), folder)
    except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError, OverflowError):
        text = "Журнал недоступен"
    page = str(cq.get("data") or "").split(":")[-1] in PAGES
    tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": text, "show_alert": page})
    if page:
        return "Центр событий · просмотр отчёта"
    return "Центр событий · " + text
