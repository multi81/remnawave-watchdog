"""Private, observation-only Telegram notes. No management commands or subscriber IDs."""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import time
from contextlib import closing, contextmanager
from pathlib import Path

DB = Path('/var/lib/storozh-watch/cards/watch.sqlite')
TTL = 3 * 86400
ACTIONS = {'w': 'Наблюдать', 'y': 'Подтверждено', 'n': 'Ложная тревога', 'r': 'Закрыто'}
PAGES = {'d': 'Подробнее', 'p': 'Подозрительные клиенты',
         'x': 'Внешние угрозы', 's': 'Состояние защиты'}
DENIED = 'Кнопка недоступна или срок истёк.'


def _short(text, limit):
    b = text.encode('utf-16-le')
    return text if len(b) <= limit*2 else b[:2*(limit-1)].decode('utf-16-le', 'ignore')+'…'


def _hash(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


@contextmanager
def _db():
    if os.name == 'posix':
        st = DB.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise PermissionError('unsafe card directory')
        fd = os.open(DB, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise PermissionError('unsafe card file')
        finally:
            os.close(fd)
    with closing(sqlite3.connect(DB, timeout=1)) as db:
        db.executescript("""
            PRAGMA trusted_schema=OFF;
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS watch_cards(
                nonce TEXT PRIMARY KEY, owner TEXT, message INTEGER, made INTEGER, items TEXT, pages TEXT);
            CREATE TABLE IF NOT EXISTS watch_seen(receipt TEXT PRIMARY KEY, ts INTEGER);
            CREATE TABLE IF NOT EXISTS watch_notes(
                code TEXT, ts INTEGER, risk INTEGER, note TEXT, receipt TEXT UNIQUE);
            CREATE INDEX IF NOT EXISTS watch_notes_code ON watch_notes(code,ts);
        """)
        yield db
        db.commit()


def _purge(db, now):
    db.execute('DELETE FROM watch_cards WHERE made<=?', (now-TTL,))
    db.execute('DELETE FROM watch_notes WHERE ts<=?', (now-30*86400,))
    db.execute('DELETE FROM watch_seen WHERE ts<=?',(now-TTL,))
    for table, cap in (('watch_seen', 65536),('watch_cards', 2048), ('watch_notes', 16384)):
        db.execute(f'DELETE FROM {table} WHERE rowid <= '
                   f'(SELECT rowid FROM {table} ORDER BY rowid DESC LIMIT 1 OFFSET ?)', (cap,))


def record(code, risk, at, reasons=''):
    """Use only the displayed pseudonym and bounded, non-identifying diagnostics."""
    if not re.fullmatch('[A-F0-9]{10}', code) or type(risk) is not int or not 0 <= risk <= 4 or type(at) is not int:
        raise ValueError('bad observation')
    note = _short(reasons.strip(), 300)
    with _db() as db:
        row = db.execute('SELECT ts,risk,note FROM watch_notes WHERE code=? AND risk IS NOT NULL '
                         'ORDER BY ts DESC,rowid DESC LIMIT 1', (code,)).fetchone()
        if row and (row[0] >= at or (row[1:] == (risk, note) and row[0] > at-21600)):
            return False
        db.execute('INSERT INTO watch_notes VALUES(?,?,?,?,NULL)', (code, at, risk, note))
        _purge(db, at)
        return True


def prepare(chat, body, pages=None, now=None):
    if not re.fullmatch('[1-9][0-9]{0,18}', str(chat)):
        return None, None
    items = list(dict.fromkeys(re.findall(r'^Профиль ([0-9A-F]{10}) · ', body, re.M)))[:16]
    pages = {k: _short(pages[k], 3500) for k in PAGES if pages and pages.get(k)}
    if not items and not pages:
        return None, None
    now = int(time.time()) if now is None else now
    nonce = secrets.token_urlsafe(12)
    keyboard = []

    def button(text, op):
        return dict(text=text, callback_data=f'w28:{nonce}:{op}')

    for i, code in enumerate(items):
        actions = [button(label, str(i)+k) for k, label in ACTIONS.items()]
        keyboard.extend([[button(f'Профиль {code} · История', str(i)+'h')], actions[:2], actions[2:]])
    buttons = [button(PAGES[k], k) for k in pages]
    keyboard += [buttons[i:i+2] for i in range(0, len(buttons), 2)]
    with _db() as db:
        db.execute('INSERT INTO watch_cards VALUES(?,?,NULL,?,?,?)',
                   (nonce, _hash(chat), now, json.dumps(items), json.dumps(pages, ensure_ascii=False)))
        _purge(db, now)
    return nonce, {'inline_keyboard': keyboard}


def bind(nonce, chat, message_id):
    if not nonce or type(message_id) is not int or message_id <= 0:
        return False
    with _db() as db:
        return db.execute('UPDATE watch_cards SET message=? WHERE nonce=? AND owner=? AND message IS NULL',
                          (message_id, nonce, _hash(chat))).rowcount == 1


def _history(db, code, now):
    lines = [f'Сторож · профиль {code}', 'Последние события · МСК']
    for ts, risk, note in db.execute('SELECT ts,risk,note FROM watch_notes WHERE code=? AND ts>? '
                                     'ORDER BY ts DESC,rowid DESC LIMIT 10', (code, now-30*86400)):
        title = 'Отметка' if risk is None else f'Риск {risk}/4'
        stamp = time.strftime('%d.%m %H:%M', time.gmtime(ts+10800))
        lines.append(f'{stamp} · {title}'+(' · '+note if note else ''))
    if len(lines) == 2:
        lines.append('Отметок пока нет.')
    return _short('\n'.join(lines), 3500)


def _resolve(cq, owner, now):
    msg, sender = cq['message'], cq['from']
    chat = msg['chat']
    m = re.fullmatch(r'w28:([a-zA-Z0-9_-]{16}):([dpxs]|(?:[0-9]|1[0-5])[wynrh])', cq['data'])
    if (not m or not re.fullmatch('[1-9][0-9]{0,18}', str(owner)) or chat['type'] != 'private'
            or str(chat['id']) != str(owner) or str(sender['id']) != str(owner) or sender.get('is_bot')
            or type(msg['message_id']) is not int or msg['message_id'] <= 0):
        return DENIED, None
    nonce, op = m.groups()
    with _db() as db:
        row = db.execute('SELECT items,pages FROM watch_cards WHERE nonce=? AND owner=? AND message=? '
                         'AND made>? AND made<=?', (nonce, _hash(owner), msg['message_id'], now-TTL, now)).fetchone()
        if not row:
            return DENIED, None
        items, pages = map(json.loads, row)
        if op in PAGES:
            return (PAGES[op], pages[op]) if op in pages else (DENIED, None)
        index, action = int(op[:-1]), op[-1]
        if index >= len(items):
            return DENIED, None
        code = items[index]
        if action == 'h':
            return 'История профиля', _history(db, code, now)
        receipt = _hash(cq['id'])
        label = ACTIONS[action]
        if not db.execute('INSERT OR IGNORE INTO watch_seen VALUES(?,?)',(receipt,now)).rowcount:
            return 'Запрос уже обработан.', None
        prev = db.execute('SELECT note FROM watch_notes WHERE code=? ORDER BY rowid DESC LIMIT 1', (code,)).fetchone()
        if prev != (label,):
            db.execute('INSERT INTO watch_notes VALUES(?,?,NULL,?,?)', (code, now, label, receipt))
            _purge(db, now)
        return f'{code} · {label}. Только отметка, блокировки нет.', None


def handle(cq, owner, tg, now=None):
    """Consume only w28 callbacks. Never send text supplied by the caller."""
    if not isinstance(cq, dict) or not str(cq.get('data', '')).startswith('w28:'):
        return False
    if not isinstance(cq.get('id'), str) or not 1 <= len(cq['id']) <= 128:
        return True
    try:
        answer, detail = _resolve(cq, owner, int(time.time()) if now is None else now)
    except Exception:
        answer, detail = DENIED, None
    tg('answerCallbackQuery', dict(callback_query_id=cq['id'], text=answer))
    if detail:
        tg('sendMessage', dict(chat_id=owner, text=detail, disable_web_page_preview=True))
    return True
