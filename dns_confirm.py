"""Opt-in Cloudflare A-record handoff. No token in Telegram or callback data."""
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import time
from urllib.parse import urlencode

DB = Path('/var/lib/channel-watch/dns-confirm/events.sqlite')
LIFETIME = 900


def require(ok):
    if not ok:
        raise ValueError('DNS safety check failed')


def ipv4(value):
    addr = ipaddress.IPv4Address(value)
    require(str(addr) == value and addr.is_global and not
            (addr.is_multicast or addr.is_reserved or addr.is_loopback or addr.is_link_local))
    return value


def identifier(value):
    require(re.fullmatch('[a-f0-9]{32}', value))
    return value


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))


class Cloud:
    def __init__(self, token, zone):
        require(re.fullmatch('[A-Za-z0-9_-]{21,140}', token))
        self.token = token
        self.path = '/zones/' + identifier(zone) + '/dns_records'

    def request(self, path, body=None):
        conn = http.client.HTTPSConnection('api.cloudflare.com', timeout=8,
                                           context=ssl.create_default_context())
        try:
            conn.request('GET' if body is None else 'PATCH', '/client/v4' + path,
                         None if body is None else canonical(body),
                         {'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})
            response = conn.getresponse()
            require(response.status == 200)
            result = json.loads(response.read(1048577))
            require(result.get('success') is True)
            return result
        finally:
            conn.close()

    def record(self, name, pin=None):
        require(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', name))
        result = self.request(self.path + '?' + urlencode({'name': name, 'per_page': 100}))
        rows = result['result']
        require(result['result_info']['total_count'] == len(rows) and
                all(x['name'] == name and x['type'] not in ('CNAME', 'AAAA') for x in rows))
        row, = [x for x in rows if x['type'] == 'A']
        require(row['proxied'] is False and row['ttl'] > 0 and row['modified_on'])
        require(pin is None or pin == row['id'])
        return dict(id=identifier(row['id']), name=name, content=ipv4(row['content']),
                    ttl=row['ttl'], proxied=False, modified=row['modified_on'],
                    version=hashlib.sha256(canonical(row).encode()).hexdigest())

    def change(self, before, new):
        # No retries. Re-read the same record immediately before this call.
        result = self.request(self.path + '/' + identifier(before['id']), {'content': ipv4(new)})
        row = result['result']
        require(row['type'] == 'A' and row['content'] == new and row['proxied'] is False)
        require(all(row[k] == before[k] for k in ('id', 'ttl', 'name')))
        after = self.record(before['name'], before['id'])
        require(after['content'] == new and after['ttl'] == before['ttl'])
        return after


def connect(path=DB):
    db = sqlite3.connect(path, timeout=2, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA synchronous=FULL')
    db.execute("""CREATE TABLE IF NOT EXISTS actions (
        nonce TEXT PRIMARY KEY, name TEXT, before_json TEXT, target TEXT, owner INTEGER,
        message INTEGER, created INTEGER, state TEXT, notified INTEGER DEFAULT 0)""")
    db.execute("""CREATE TABLE IF NOT EXISTS observations (
        name TEXT PRIMARY KEY, address TEXT, stamp INTEGER, baseline TEXT, attempted INTEGER)""")
    return db


def decide(db, cq, owner, now):
    require(type(owner) is int and owner > 0)
    msg = cq['message']
    require(cq['from']['id'] == msg['chat']['id'] == owner and msg['chat']['type'] == 'private')
    require(not any(k in msg for k in ('forward_origin', 'forward_date', 'via_bot')))
    match = re.fullmatch('cf:(yes|no):([a-f0-9]{32})', cq['data'])
    require(match and type(msg['message_id']) is int)
    choice, nonce = match.groups()
    state = 'approved' if choice == 'yes' else 'declined'
    cur = db.execute("""UPDATE actions SET state=? WHERE nonce=? AND owner=? AND message=?
                        AND state='offered' AND created<=? AND created>?""",
                     (state, nonce, owner, msg['message_id'], now, now - LIFETIME))
    require(cur.rowcount == 1)
    return state


def callback(cq, chat, tg, now, path=DB):
    text = 'Кнопка недействительна или уже использована.'
    try:
        require(path.is_file())
        db = connect(path)
        try:
            state = decide(db, cq, int(chat), int(now))
        finally:
            db.close()
        text = 'Принято. Сторож перепроверит адрес.' if state == 'approved' else 'DNS оставлен без изменений.'
    except Exception:
        pass
    tg('answerCallbackQuery', {'callback_query_id': cq['id'], 'text': text})
    return 'DNS: ' + text


def card(name, old, target, nonce):
    return dict(text=(f'🌐 Смена IP · {name}\n\nСейчас в DNS   {old}\nНода сообщает   {target}\n\n'
                      'Сертификат, ключ SSH и метрики проверены.\n'
                      'Изменится только A-запись. Кнопка действует 15 минут.'),
                reply_markup={'inline_keyboard': [[
                    {'text': 'Обновить DNS', 'callback_data': 'cf:yes:' + nonce},
                    {'text': 'Оставить', 'callback_data': 'cf:no:' + nonce}]]})


RESULT = {
    'declined': 'Вы оставили прежний адрес.',
    'expired': 'Время подтверждения истекло. Запрос на замену не отправлялся.',
    'cancelled': 'Данные изменились или проверка не пройдена. Запрос на замену не отправлялся.',
    'unknown': '⚠️ Результат записи неизвестен. Проверьте Cloudflare вручную. Повтора не будет.',
    'done': '✅ Cloudflare подтвердил новый адрес. Кэши DNS могут обновиться позже.',
}


class Controller:
    """One serialized worker. Only the Telegram callback may grant an approval."""
    def __init__(self, db, cloud, owner, tg, verify, clock=time.time):
        require(type(owner) is int and owner > 0)
        self.db, self.api, self.owner = db, cloud, owner
        self.tg, self.verify, self.clock = tg, verify, clock

    def now(self):
        return int(self.clock())

    def close(self, action, state):
        self.db.execute("UPDATE actions SET state=? WHERE nonce=?", (state, action['nonce']))

    def notify(self):
        for a in self.db.execute("SELECT * FROM actions WHERE notified=0 AND owner=?", (self.owner,)).fetchall():
            if a['state'] not in RESULT:
                continue
            old = json.loads(a['before_json'])['content']
            text = f"🌐 {a['name']}\n{old} → {a['target']}\n\n" + RESULT[a['state']]
            res = self.tg('editMessageText', dict(chat_id=self.owner, message_id=a['message'],
                                                 text=text, reply_markup={'inline_keyboard': []}))
            if not (res and res.get('ok')):
                res = self.tg('sendMessage', dict(chat_id=self.owner, text=text))
            if res and res.get('ok'):
                self.db.execute('UPDATE actions SET notified=1 WHERE nonce=?', (a['nonce'],))

    def process(self, a, pin):
        before = json.loads(a['before_json'])
        name, new = a['name'], a['target']
        try:
            require(pin and a['owner'] == self.owner and before['id'] == pin['id'])
            require(self.verify(name, new))
            require(self.api.record(name, pin['id']) == before)
            require(0 <= self.now() - a['created'] < LIFETIME)
        except Exception:
            self.close(a, 'cancelled')
            return
        # The durable before_json snapshot and intent precede the only PATCH.
        cur = self.db.execute("""UPDATE actions SET state='writing' WHERE nonce=? AND state='approved'
                               AND created<=? AND created>?""", (a['nonce'], self.now(), self.now()-LIFETIME))
        if cur.rowcount != 1:
            return
        try:
            self.api.change(before, new)
        except Exception:
            self.close(a, 'unknown')
            return
        self.close(a, 'done')
        self.db.execute('UPDATE observations SET baseline=? WHERE name=?', (new, name))

    def drain(self, pins):
        # Worker holds an exclusive process lock. Never repeat an interrupted PATCH.
        self.db.execute("UPDATE actions SET state='unknown' WHERE state='writing'")
        self.db.execute("""UPDATE actions SET state='expired' WHERE state IN ('offered','approved')
                         AND (created<=? OR created>?)""", (self.now()-LIFETIME, self.now()))
        for a in self.db.execute("SELECT * FROM actions WHERE state='approved'").fetchall():
            self.process(a, pins.get(a['name']))
        self.notify()

    def observe(self, name, pin, address, stamp):
        now = self.now()
        ipv4(address)
        require(0 <= now-stamp <= 240)
        row = self.db.execute('SELECT * FROM observations WHERE name=?', (name,)).fetchone()
        if not row or row['address'] != address or stamp-row['stamp'] > 300:
            self.db.execute('INSERT OR REPLACE INTO observations VALUES(?,?,?,?,?)',
                            (name, address, stamp, row['baseline'] if row else ipv4(pin['initial']), 0))
            return
        if stamp <= row['stamp']:
            return
        self.db.execute('UPDATE observations SET stamp=? WHERE name=?', (stamp, name))
        if address == row['baseline'] or now - row['attempted'] < 300:
            return
        last = self.db.execute('SELECT * FROM actions WHERE name=? ORDER BY rowid DESC LIMIT 1', (name,)).fetchone()
        if last and (last['state'] in ('unknown','writing','approved','offered') or
                     (last['target'] == address and now-last['created'] < 86400)):
            return
        self.db.execute('UPDATE observations SET attempted=? WHERE name=?', (now, name))
        before = self.api.record(name, pin['id'])
        if before['content'] == address:
            self.db.execute('UPDATE observations SET baseline=? WHERE name=?', (address, name))
            return
        require(before['content'] == row['baseline'])
        require(self.verify(name, address))
        nonce = secrets.token_hex(16)
        payload = card(name, before['content'], address, nonce)
        result = self.tg('sendMessage', dict(chat_id=self.owner, **payload))
        require(result and result['ok'] and result['result']['chat']['id'] == self.owner)
        msg = result['result']
        require(msg['chat']['type'] == 'private' and type(msg['message_id']) is int)
        self.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?,?,0)',
                        (nonce, name, canonical(before), address, self.owner, msg['message_id'], now, 'offered'))


def evidence(status, proof, pem, now):
    """Match the local address to a freshly observed, pinned mTLS peer."""
    require(status['health'] == 'ok' and 0 <= now-status['ip_at'] <= 240)
    require(0 <= now-proof['at'] <= 420 and proof['protocol'] == 'TLSv1.3')
    der = ssl.PEM_cert_to_DER_cert(pem)
    require(proof['fp'] == hashlib.sha256(der).hexdigest())
    require(status['ipv4'] == [proof['peer']])
    return ipv4(proof['peer']), status['ip_at']


def load(path):
    return json.loads(Path(path).read_bytes())


def read_peer(tag):
    status = load('/var/lib/storozh-qga/status.json')['servers'][tag]
    proof = load('/var/lib/storozh-proof/' + tag + '.json')
    cert = Path('/etc/storozh-proof/peers/' + tag + '.pem').read_text()
    return evidence(status, proof, cert, time.time())


def main():
    import fcntl
    import sys
    os.umask(0o077)
    sys.path[:0] = ['/opt/channel-watch', '/opt/storozh-ip']
    import shieldbot
    import dns_local
    lock = (DB.parent/'worker.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    config = load('/etc/storozh-cf/records.json')
    pins = config['records']
    require(pins and len({p['id'] for p in pins.values()}) == len(pins))
    for name, pin in pins.items():
        require(re.fullmatch('[a-z0-9-]{1,63}', pin['tag']))
        require(name == pin['tag'] + '.' + config['domain'])
        identifier(pin['id'])
        ipv4(pin['initial'])
    token = (Path(os.environ['CREDENTIALS_DIRECTORY'])/'cloud').read_text().strip()
    api = Cloud(token, config['zone'])
    db = connect()
    owner = int(shieldbot.owner_chat())

    def verify(name, new):
        tag = pins[name]['tag']
        if read_peer(tag)[0] != new or not dns_local.check(name, tag, new):
            return False
        return read_peer(tag)[0] == new

    def send(method, payload):
        return shieldbot.tg_call(method, payload, timeout=7)

    worker = Controller(db, api, owner, send, verify)
    worker.drain(pins)
    valid = errors = 0
    for name, pin in pins.items():
        try:
            ip, stamp = read_peer(pin['tag'])
        except Exception:
            continue
        valid += 1
        try:
            worker.observe(name, pin, ip, stamp)
        except Exception:
            errors += 1
    print('DNS evidence', valid, 'of', len(pins), 'errors', errors, flush=True)
    if errors or not valid:
        raise SystemExit(1)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Never log network payloads or credentials.
        raise SystemExit('DNS check failed: ' + type(exc).__name__) from None
