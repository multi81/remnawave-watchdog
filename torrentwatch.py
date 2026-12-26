#!/usr/bin/env python3
"""channel-watch: похоже ли поведение пользователя на торрент — по разделу torrent маячков нод (только наблюдение).

Счётчик встроен в node_beacon.py. Включается отдельно на каждой ноде.

Откуда данные: новых соединений не открываем. Маячки нод раз в 10 минут забирает главная проверка (probe.py) и
кладёт целиком в /var/lib/channel-watch/state.json (nodes.<нода>.data); отсюда каждый прогон берём последний свежий
раздел torrent каждой ноды; ts маячка — только чтобы писать историю, когда пришло новое. Маячок без раздела (старый или нода без счётчика) — нода «без счётчика», не ошибка.
Раздел (v2, с 07.12): «cols» — имена столбцов, «u» — {псевдоним пользователя: числа}; незнакомые столбцы пропускаем,
недостающие — 0. Псевдоним — HMAC с ключом ноды (выведен из /etc/channel-watch/torrent.key по имени ноды) и неделей ep
(маячок лежит на открытом сайте-прикрытии, номеров в нём нет); номер возвращаем перебором (reverse_map), незнакомый —
«неизвестный пользователь» без кнопок.
Раздел v1 (сырые номера, маячок до 07.12) в счёт не берём и предупреждаем в сводке.

Как считаем: балл 0–100 (функция score()) по каждой ноде пользователя отдельно, берём лучший (ноды не складываем:
пики и суточные счёты разных нод в сумме завышены); прогон с новым маячком пишем в историю за сутки. Раз в день в summary_hour МСК (11:xx) — одна сводка:
пользователи с баллом ≥ min_score (40) и причины простыми словами, под ней кнопки разметки «торрент / не торрент /
не знаю» (вид предложения «torrent-label» в файле щита, нажатия разбирает shieldbot.py → handle_cb здесь). Кнопка
только записывает метку в /var/lib/channel-watch/torrent_labels.jsonl (для подбора порогов), ничего не выполняет.
По понедельникам после сводки — короткий отчёт по меткам за неделю.

Исключения в torrent.json: skip_users, skip_prefixes (по имени) и skip_ids (по номеру).
имя по номеру — через watch-user-info на панели (scanlists.panel_users, тот же ключ только на чтение). Имя не узнать —
пользователь в сводке номером, без кнопок. Доля отдачи по суткам из панели: права на чтение nodes_user_usage_history
у роли watch_ro нет (роль не меняем) — признак пропущен, в сводке пометка TODO.
В сообщениях нет адресов: маячок их и не отдаёт.

Настройки — /etc/channel-watch/torrent.json (необязательный): summary_hour, min_score, max_rows, skip_ids, nodes
(пусто — все ноды с разделом; имена без учёта регистра, незнакомое имя — предупреждение в сводке), quiet_empty
(true — пустую сводку без ошибок нод не слать; по умолчанию false: ежедневное «нет» показывает, что счётчик жив).
Сводка за день уходит один раз: при «нет ответа» Telegram (сообщение могло дойти) не повторяется; повтор — только при
явном отказе Telegram или когда связи не было вовсе, не больше SUMMARY_TRIES попыток в день.
Состояние — /var/lib/channel-watch/torrent_state.json.
Запуск: torrentwatch.py [--dry] [--summary] [--week]   (--dry — печатает, ничего не шлёт и не сохраняет)
"""
import datetime as dt
import stat
import tempfile
from contextlib import contextmanager
import html
import json
import os
import re
import sys
import time

ETC = "/etc/channel-watch"
PROBE_STATE = "/var/lib/channel-watch/state.json"
STATE_FILE = "/var/lib/channel-watch/torrent_state.json"
LABELS_FILE = "/var/lib/channel-watch/torrent_labels.jsonl"
MSK = dt.timezone(dt.timedelta(hours=3))
DEFAULTS = {"summary_hour": 11, "min_score": 40, "max_rows": 8, "skip_ids": [], "nodes": [], "quiet_empty": False}
FRESH = 1800              # маячок старше — в этот прогон не берём
HIST_KEEP = 26 * 3600     # история баллов — чуть больше суток
HIST_PER_USER = 200
HIST_MIN_SCORE = 20       # в историю — только с таким баллом и выше (или скан, или «медленный»)
LABEL_TTL = 36 * 3600     # кнопки разметки живут 36 ч (файл предложений щита чистит записи старше 2 суток)
LABELS = {"t": "торрент", "n": "не торрент", "u": "не знаю"}
COLS = ("p5", "pp5", "n5", "p30", "pp30", "d24", "npm", "c30", "g30", "udp", "ud", "tl", "ta", "boot", "trk", "lch",
        "blk", "lines")
MAX_USERS_PER_NODE = 200  # с одной ноды больше не берём (маячку не доверяем)
UID = re.compile(r"\d{1,10}\Z")   # маячок отдаёт только числовые номера (email в Remnawave — номер)
SUMMARY_TRIES = 3         # сводка за день: повтор только при явном отказе или нет связи, не больше стольких попыток
TEXT_MAX = 3800           # Telegram берёт до 4096 символов; длиннее — меньше причин, потом меньше строк
LOOKUP_MAX = 40           # имён с панели за сводку не больше (по 20 за вызов, до 40 с каждый; служба ждёт 120 с)
STREAK_SHOW = 4           # маячок отдаёт пик за 30 мин — один всплеск виден в ~3 пробах подряд; серию пишем с 4
# флаги раздела, о которых владельцу стоит знать и при ok=true (счёт неполный или сбились часы); прочие (truncated,
# rotated, read_cap, trimmed, salt_rotated) — обычная работа
NOTE_FLAGS = {"rot_lost": "хвост журнала после ротации потерян", "mem_cap": "упёрся в предел памяти",
              "future": "строки «из будущего» отброшены", "clock_back": "часы журнала ушли назад",
              "clock_ahead": "часы журнала ушли вперёд", "skipped": "отстал и пропустил часть журнала",
              "time_cap": "не успел дочитать журнал", "day_full": "суточный предел пиров",
              "state_reset": "состояние начато заново", "bad_lines": "много неразобранных строк",
              "key_mode": "файл ключа псевдонимов читают не только root (права не 600)"}
VOLUME_TODO ="доля отдачи из панели не учитывается: у роли watch_ro нет чтения nodes_user_usage_history (TODO)"


def msk(ts):
    return dt.datetime.fromtimestamp(ts, MSK)


def cfg(etc=None):
    etc = etc or ETC
    c = dict(DEFAULTS)
    try:
        with open(os.path.join(etc, "torrent.json"), encoding="utf-8") as fh:
            settings = json.load(fh)
    except FileNotFoundError:
        settings = {}
    if not isinstance(settings, dict):
        raise ValueError("torrent.json: ожидается объект")
    for field in ("nodes", "skip_ids", "skip_users", "skip_prefixes"):
        if not isinstance(settings.get(field, []), list):
            raise ValueError("torrent.json: ожидается список " + field)
    days = settings.get("label_retention_days", 0)
    if type(days) is not int or not (days == 0 or 7 <= days <= 3650):
        raise ValueError("label_retention_days: 0 или целое число от 7 до 3650")
    c.update(settings)
    for field in ("skip_users", "skip_prefixes"):
        c[field] = [str(x) for x in c.get(field) or [] if x]
    c["skip_ids"] = {str(x) for x in c.get("skip_ids") or []}
    return c


# ---------- псевдонимы пользователей (раздел v2, с 07.12.2026) ----------
# Маячок лежит на открытом сайте-прикрытии, поэтому номер пользователя в нём заменён псевдонимом: 16 hex от
# HMAC-SHA256(ключ ноды, "ep:" + неделя + "|uid:" + номер). Общий ключ — /etc/channel-watch/torrent.key (root 600,
# 64 hex) — есть только здесь; ключ ноды = HMAC-SHA256(общий, "node:" + имя ноды), его администратор кладёт на ноду в
# /etc/node-beacon/torrent.key. Имя для ключа — первое слово имени ноды строчными (node_label: «edge1 Example 2» и «EDGE1» —
# «edge1»), одинаково здесь и при настройке. Неделя ep — из раздела, не дальше ±1 от наших часов. Свой ключ у ноды и смена
# псевдонима раз в неделю — чтобы по открытым маячкам нельзя было связать человека между нодами и дольше недели.
# «kc» раздела — метка ключа ноды (HMAC(ключ ноды, "check")[:8]): не совпала — на ноде не тот ключ (ошибка key_mismatch).
# Обратно — перебором: считаем псевдонимы номеров-кандидатов и ищем совпадение; карта — своя на каждую (ноду, неделю).
# Кандидаты: 1 … max(id_max, наибольший «надёжный» известный номер + ID_MARGIN), не дальше ID_CAP, и все известные
# номера сверх того — поштучно. id_max — из torrent.json (по умолчанию ID_MAX = 20000). «Надёжные» номера (поднимают
# перебор): поля id/uid/user_id в devices_state.json, метки разметки, своя история, skip_ids. Числовые ключи словарей
# devices_state.json (там могут быть и метки времени) — только поштучно, перебор не поднимают.
# Стоимость построения карты зависит от диапазона номеров и числа нод.
# предел ID_CAP — ~2,5 с на карту; считается только когда есть раздел v2 с пользователями. Номер вне перебора —
# «неизвестный пользователь», без имени и без кнопок.
ID_MAX = 20000
ID_MARGIN = 5000          # запас над наибольшим известным номером (новые пользователи с прошлой выгрузки)
ID_CAP = 500000           # дальше не перебираем (время службы); известные номера сверх него — всё равно в карте
KEY_NAME = "torrent.key"
DEVICES_STATE = "/var/lib/channel-watch/devices_state.json"
PSEUDO = re.compile(r"[0-9a-f]{16}\Z")
KEY_HEX = re.compile(r"[0-9a-f]{64}\Z")
LABEL = re.compile(r"[a-z0-9]{1,16}\Z")
EPOCH = 7 * 86400         # неделя псевдонимов (как node_beacon.TOR_EPOCH)
UNKNOWN = "?"             # uid незнакомого псевдонима — «?» + псевдоним (в имени и кнопках не участвует)


def load_key(etc=None):
    """Ключ псевдонимов (32 байта) или None: файла нет, не читается, не 64 hex. Ключ никуда не печатается."""
    try:
        with open(os.path.join(etc or ETC, KEY_NAME), encoding="ascii") as f:
            s = f.read(200).strip().lower()
    except (OSError, ValueError):
        return None
    return bytes.fromhex(s) if KEY_HEX.match(s) else None


def node_label(name):
    """Имя ноды для вывода её ключа: первое слово строчными («edge1 Example 2» — «edge1», «SOUTH2» — «south2»); не [a-z0-9] — None."""
    w = str(name).split()
    lab = w[0].lower() if w else ""
    return lab if LABEL.match(lab) else None


def node_key(master, label):
    """Ключ ноды: HMAC-SHA256(общий ключ, "node:" + имя ноды) — 32 байта (на ноде лежат 64 hex)."""
    import hashlib
    import hmac
    return hmac.new(master, ("node:" + label).encode("ascii"), hashlib.sha256).digest()


def key_check(nkey):
    """Метка ключа ноды (node_beacon.tor_check)."""
    import hashlib
    import hmac
    return hmac.new(nkey, b"check", hashlib.sha256).hexdigest()[:8]


def pseudo(key, uid, ep):
    """Тот же псевдоним, что у маячка (node_beacon.tor_pseudo): key — ключ ноды, ep — неделя."""
    import hashlib
    import hmac
    return hmac.new(key, ("ep:%d|uid:%s" % (int(ep), uid)).encode("ascii"), hashlib.sha256).hexdigest()[:16]


def known_ids(c, paths=None, labels=None):
    """Все номера, которые сторож уже знает (объединение known_ids_split)."""
    strong, weak = known_ids_split(c, paths, labels)
    return strong | weak


def known_ids_split(c, paths=None, labels=None):
    """Номера пользователей, которые сторож уже знает: (надёжные, поштучные). Надёжные (поднимают перебор): поля
    id/uid/user_id в devices_state.json, номера в метках разметки и в своей истории (torrent_state.json: hist, best),
    skip_ids. Поштучные: числовые ключи словарей devices_state.json (среди них могут быть метки времени — перебор до
    ID_CAP на каждом прогоне от них не нужен). Обход JSON ограничен глубиной и числом узлов (файл чужой службы)."""
    out = {int(x) for x in c.get("skip_ids") or () if UID.match(str(x))}
    weak = set()
    budget = [200000]

    def walk(o, depth):
        if budget[0] <= 0 or depth > 5:
            return
        budget[0] -= 1
        if isinstance(o, dict):
            for k, v in o.items():
                if UID.match(str(k)):
                    weak.add(int(k))
                if k in ("id", "uid", "user_id") and UID.match(str(v)):
                    out.add(int(v))
                walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o[:5000]:
                walk(v, depth + 1)
    if paths is None:   # своё состояние: номера, уже узнанные раньше (ключи hist/best) — бесплатно
        st = load_json(STATE_FILE)
        for part in ("hist", "best"):
            for k in (st.get(part) if isinstance(st, dict) and isinstance(st.get(part), dict) else {}):
                if UID.match(str(k)):
                    out.add(int(k))
    for p in (DEVICES_STATE,) if paths is None else paths:
        walk(load_json(p), 0)
    for r in load_labels(labels) if labels is not None or paths is None else ():
        if UID.match(str(r.get("uid"))):
            out.add(int(r["uid"]))
    return out, weak - out


def reverse_map(key, c, known=None, ep=0, weak=()):
    """{псевдоним: номер} для номеров-кандидатов (см. выше): key — ключ ноды, ep — неделя; known — надёжные номера
    (поднимают перебор), weak — поштучные."""
    if known is None:
        known, weak = known_ids_split(c)
    known = set(known)
    try:
        id_max = max(1, min(int(c.get("id_max") or ID_MAX), ID_CAP))
    except (TypeError, ValueError):
        id_max = ID_MAX
    top = min(ID_CAP, max(id_max, max(known, default=0) + ID_MARGIN))
    out = {pseudo(key, i, ep): str(i) for i in range(1, top + 1)}
    for i in known | set(weak):
        if i > top:
            out[pseudo(key, i, ep)] = str(i)
    return out


def is_own(c, uid, name):
    if str(uid) in c["skip_ids"]:
        return True
    name = name or ""
    return bool(name) and (name in c["skip_users"] or any(name.startswith(p) for p in c["skip_prefixes"]))


# ---------- данные маячков ----------
def section_rows(sec, rmap=None):
    """Раздел torrent маячка (v2: псевдонимы) -> {uid: {столбец: число}} или None (раздела нет / испорчен / старый v1).
    rmap — {псевдоним: номер}; незнакомый псевдоним (номер вне перебора, чужой ключ, ключа нет) — uid «?псевдоним».
    Раздел v1 (сырые номера, маячок до 07.12) не берём: такой маячок выдаёт номера на открытом сайте — его надо обновить."""
    if not isinstance(sec, dict) or sec.get("v") != 2:
        return None
    cols = sec.get("cols") if isinstance(sec.get("cols"), list) else list(COLS)
    users = sec.get("u") if isinstance(sec.get("u"), dict) else {}
    rmap = rmap or {}
    out = {}
    for p, row in list(users.items())[:MAX_USERS_PER_NODE]:
        if not PSEUDO.match(str(p)) or not isinstance(row, list):
            continue
        f = {k: 0 for k in COLS}
        for k, v in zip(cols, row):
            if k in f and isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < 1e9:
                f[k] = int(v)
        out[rmap.get(p) or UNKNOWN + p] = f
    return out


def is_unknown(uid):
    return str(uid).startswith(UNKNOWN)


def collect(probe_state, state, c, now, key=None):
    """Последний свежий раздел torrent каждой ноды из состояния probe.py (каждый прогон — все свежие, а не только
    пришедшие с прошлого раза: иначе состав нод в прогоне плавал бы от смещения таймеров).
    -> ({uid: {"per": {нода: признаки}, "nodes": [...]}}, сводка по нодам; info["new"] — сколько маячков новых).
    Ноды не складываем: пик за 30 мин у разных нод в разное время, а сутки каждая нода считает сама — сумма завышала
    бы и то, и другое; балл считается по каждой ноде, берётся лучший (step).
    Псевдонимы -> номера: key — общий ключ (None — из ETC/torrent.key); карта считается на (ноду, неделю), только когда
    встретился раздел с пользователями. info["unknown"] — {нода: сколько незнакомых псевдонимов}, info["no_key"] —
    ключа у сторожа нет, info["old"] — ноды со старым маячком (v1, номера открыто), info["key_mismatch"] — ноды, где
    ключ не тот (метка kc не совпала); неделя ep вне ±1 от наших часов — ошибка bad_ep."""
    last = state.setdefault("last_ts", {})
    nodes = (probe_state or {}).get("nodes") or {}
    want = {str(n).lower() for n in c.get("nodes") or []}
    info = {"with": [], "without": [], "stale": [], "bad": [], "flags": {}, "note": {}, "new": 0,
            "unmatched": sorted(want - {str(n).lower() for n in nodes}), "unknown": {}, "no_key": False, "old": [],
            "key_mismatch": []}
    per = {}
    lazy = {"maps": {}}

    def master():
        if "m" not in lazy:
            lazy["m"] = load_key() if key is None else key
            info["no_key"] = lazy["m"] is None
        return lazy["m"]

    def node_map(name, sec):
        """-> (карта, ошибка или None) для раздела с пользователями."""
        m = master()
        if m is None:
            return {}, None
        lab, ep = node_label(name), sec.get("ep")
        if lab is None:
            return None, "bad_name"
        if not isinstance(ep, int) or isinstance(ep, bool) or abs(ep - int(now // EPOCH)) > 1:
            return None, "bad_ep"
        nk = node_key(m, lab)
        if "kc" in sec and sec.get("kc") != key_check(nk):
            return None, "key_mismatch"
        if "known" not in lazy:
            lazy["known"] = known_ids_split(c)
        if (lab, ep) not in lazy["maps"]:
            lazy["maps"][(lab, ep)] = reverse_map(nk, c, lazy["known"][0], ep, lazy["known"][1])
        return lazy["maps"][(lab, ep)], None
    notes = state.setdefault("notes", {})
    for name in sorted(nodes):
        if want and name.lower() not in want:
            continue
        data = (nodes.get(name) or {}).get("data")
        if not isinstance(data, dict) or not isinstance(data.get("ts"), (int, float)):
            info["stale"].append(name)
            continue
        sec = data.get("torrent")
        if sec is None:
            info["without"].append(name)
            continue
        if now - data["ts"] > FRESH:
            info["stale"].append(name)
            continue
        if isinstance(sec, dict) and sec.get("v") == 1:   # маячок до 07.12: номера открыто — в счёт не берём
            info["bad"].append(name)
            info["old"].append(name)
            info["flags"][name] = ["old_v1"]
            continue
        users = sec.get("u") if isinstance(sec, dict) else None
        rmap, err = node_map(name, sec) if isinstance(users, dict) and users and sec.get("v") == 2 else ({}, None)
        if err:   # неделя не та или ключ на ноде не тот — номера не восстановить, в счёт не берём
            info["bad"].append(name)
            info["flags"][name] = [err]
            if err == "key_mismatch":
                info["key_mismatch"].append(name)
            continue
        rows = section_rows(sec, rmap)
        if rows is None or not sec.get("ok", False):
            info["bad"].append(name)
            fl = sec.get("flags") if isinstance(sec, dict) else None
            info["flags"][name] = [str(x)[:24] for x in fl[:6]] if isinstance(fl, list) else ["?"]
            continue
        unk = sum(1 for u in rows if is_unknown(u))
        if unk:
            info["unknown"][name] = unk
        info["with"].append(name)
        fl = [str(x)[:24] for x in (sec.get("flags") or [])[:12]] if isinstance(sec.get("flags"), list) else []
        bad, lines = sec.get("bad"), sec.get("lines")
        if isinstance(bad, int) and isinstance(lines, int) and bad > max(50, lines):
            fl.append("bad_lines")   # строки с «accepted» не разбираются (email не номер, скобки в теге) — счёт неполный
        if fl:
            info["flags"][name] = fl
        for x in fl:   # заметные флаги — копим за сутки: сводка раз в день, а флаг мог быть в маячке ночью
            if x in NOTE_FLAGS:
                notes.setdefault(name, {})[x] = int(now)
        if last.get(name) != data["ts"]:
            last[name] = data["ts"]
            info["new"] += 1
        for uid, f in rows.items():
            per.setdefault(uid, {})[name] = f
    for k in [k for k in last if k not in nodes]:
        del last[k]
    for n in list(notes):
        notes[n] = {x: ts for x, ts in (notes[n] if isinstance(notes[n], dict) else {}).items()
                    if x in NOTE_FLAGS and isinstance(ts, int) and now - ts <= 86400}
        if not notes[n]:
            del notes[n]
    info["note"] = {n: sorted(fl) for n, fl in notes.items()}
    return {uid: {"per": d, "nodes": sorted(d)} for uid, d in per.items()}, info


# ---------- баллы ----------
def score(f):
    """Балл 0–100 по признакам одного пользователя на одной ноде. -> dict(score, cat, reasons, scan, slow, launcher).
    Метка TORRENT (+45 при ≥ 3 адресах и ≥ 1,5 события
    на адрес, +20 при 2 и больше событиях, +10 за одно — разовое открытие магнет-ссылки само в сводку не выводит);
    поиск пиров +25 и трекер +15, вместе не больше 35 (без роя и меток — ниже порога 40); рой за 5 мин 30/100/300 → 20/30/40, за 30 мин
    60/300 → 20/35 (большее); «каждый пир на своём порту» (портов ≥ половины пиров при рое ≥ 30) +20; разброс по сетям
    (/16 ≥ половины пиров при рое ≥ 30) +10; UDP-пиров 10/50 → 10/15 (журнал пишет строку на сокет — срабатывает
    редко); новых пиров > 20 в минуту +5; «корзина» BLOCK +5 только при поведении ≥ 20; больше половины разных пиров
    на портах игр и звонков — минус 30, но не ниже половины; обращения к сайтам лаунчера игры — балл пополам, но только
    если и игровых портов заметная доля (зашёл на сайт игры и качает торрент — балл не снижается, только пометка).
    Рой ≥ 30 при портов < 10 % — это скан, не торрент: балл за рой не идёт, отдельная строка."""
    reasons, sc = [], 0
    if f["tl"]:
        ta = max(1, f["ta"])
        epa = f["tl"] / ta
        v = 45 if (f["ta"] >= 3 and epa >= 1.5) else 20 if f["tl"] >= 2 else 10
        sc += v
        reasons.append("метка TORRENT: %d раз на %d адрес%s (клиент без шифрования)" % (f["tl"], f["ta"], _end(f["ta"])))
    v = (25 if f["boot"] else 0) + (15 if f["trk"] else 0)
    if v:
        sc += min(v, 35)
        what = [x for x, y in (("серверы поиска пиров", f["boot"]), ("трекеры", f["trk"])) if y]
        reasons.append("обращения: %s" % " и ".join(what))
    p5, p30 = f["p5"], f["p30"]
    ratio = f["pp5"] / p5 if p5 else 0.0
    scan = p5 >= 30 and ratio < 0.1
    beh = 0
    if not scan:
        r5 = 40 if p5 >= 300 else 30 if p5 >= 100 else 20 if p5 >= 30 else 0
        r30 = 35 if p30 >= 300 else 20 if p30 >= 60 else 0
        rv = max(r5, r30)
        if rv:
            beh += rv
            reasons.append("рой: %d разных пиров за 5 мин, %d за 30 мин" % (p5, p30))
        if p5 >= 30 and ratio >= 0.5:
            beh += 20
            reasons.append("почти каждый пир на своём порту (портов %d на %d пиров)" % (f["pp5"], p5))
        if p5 >= 30 and f["n5"] / p5 >= 0.5:
            beh += 10
            reasons.append("пиры разбросаны по %d разным сетям" % f["n5"])
        uv = 15 if f["ud"] >= 50 else 10 if f["ud"] >= 10 else 0
        if uv:
            beh += uv
            reasons.append("UDP-пиров: %d" % f["ud"])
        if f["npm"] > 20:
            beh += 5
            reasons.append("до %d новых пиров в минуту" % f["npm"])
        if beh >= 20 and f["blk"]:
            beh += 5
            reasons.append("есть заблокированные соединения (общая «корзина»)")
    sc += beh
    slow = f["d24"] >= 300 and p5 < 30
    if slow and sc:
        sc += 10
        reasons.append("за сутки %d разных пиров (медленно, но долго)" % f["d24"])
    if f["c30"] and f["g30"] * 2 > f["c30"] and sc:
        new = max(sc - 30, sc // 2)
        reasons.append("больше половины пиров на портах игр и звонков (%d из %d) — балл снижен" % (f["g30"], f["c30"]))
        sc = new
    # игровые порты — заметная доля (≥ 10 % кандидатов и не меньше 3): у роя на случайных портах в игровые диапазоны
    # (7000–8000, 27000–27100 …) попадает ~2 % пиров само собой
    launcher = bool(f["lch"]) and sc > 0 and f["g30"] >= 3 and f["g30"] * 10 >= f["c30"]
    if launcher:
        sc //= 2
        reasons.append("похоже на лаунчер игры (обращения к его сайтам и игровые порты) — балл пополам")
    elif f["lch"] and sc > 0:
        reasons.append("были обращения к сайтам лаунчера игры, но игровых портов почти нет — балл не снижен")
    sc = max(0, min(sc, 100))
    cat = "BitTorrent" if (f["tl"] or f["boot"] or f["trk"]) else ("P2P" if beh else "-")
    return {"score": sc, "cat": cat, "reasons": reasons, "scan": scan, "slow": slow, "launcher": launcher}


def _end(n):
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return ""
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return "а"
    return "ов"


def step(state, merged, now):
    """Записать баллы этого прогона в историю (state["hist"]: {uid: [[ts, балл, кат, скан, медл]]}) и лучшее за
    сутки (state["best"]: {uid: {ts, score, cat, reasons, f, nodes}}). Балл — лучший из нод пользователя (по каждой
    ноде отдельно). Звать только когда пришёл хоть один новый маячок — иначе серия и «сколько раз ≥ 40» росли бы на
    тех же данных."""
    hist, best = state.setdefault("hist", {}), state.setdefault("best", {})
    for uid, m in merged.items():
        per = m.get("per") or {"": m.get("f") or {}}
        r, f = max(((score(fv), fv) for fv in per.values()), key=lambda x: x[0]["score"])
        m = {"f": f, "nodes": m.get("nodes") or []}
        if r["score"] < HIST_MIN_SCORE and not r["scan"] and not r["slow"]:
            continue
        h = hist.setdefault(uid, [])
        h.append([int(now), r["score"], r["cat"], int(r["scan"]), int(r["slow"])])
        del h[:-HIST_PER_USER]
        b = best.get(uid)
        if not b or r["score"] >= b["score"] or now - b["ts"] > 86400:
            best[uid] = {"ts": int(now), "score": r["score"], "cat": r["cat"], "reasons": r["reasons"][:8],
                         "f": m["f"], "nodes": sorted(set(m["nodes"]))[:6], "launcher": r["launcher"]}
    for uid in list(hist):
        hist[uid] = [x for x in hist[uid] if now - x[0] <= HIST_KEEP]
        if not hist[uid]:
            del hist[uid]
    for uid in [u for u, b in best.items() if now - b["ts"] > 86400 and u not in hist]:
        del best[uid]


def streak(h, level=70, gap=25 * 60):
    """Самая длинная серия проверок подряд с баллом ≥ level (разрыв больше gap — новая серия)."""
    run = top = 0
    prev = None
    for ts, sc, *_ in h:
        if sc >= level and (run == 0 or prev is None or ts - prev <= gap):
            run += 1
        elif sc >= level:
            run = 1
        else:
            run = 0
        prev = ts
        top = max(top, run)
    return top


def day_rows(state, c, now):
    """За сутки: (кандидаты с баллом ≥ min_score, скан, медленные) — списки (uid, сведения)."""
    rows, scans, slows = [], [], []
    for uid, h in (state.get("hist") or {}).items():
        h = [x for x in h if now - x[0] <= 86400]
        if not h:
            continue
        top = max(x[1] for x in h)
        b = (state.get("best") or {}).get(uid) or {}
        item = {"uid": uid, "score": top, "cat": b.get("cat", "-"), "reasons": b.get("reasons") or [],
                "nodes": b.get("nodes") or [], "n40": sum(1 for x in h if x[1] >= c["min_score"]),
                "streak": streak(h), "f": b.get("f") or {}, "launcher": b.get("launcher", False)}
        if top >= c["min_score"]:
            rows.append(item)
        elif any(x[3] for x in h):
            scans.append(item)
        elif any(x[4] for x in h):
            slows.append(item)
    rows.sort(key=lambda x: (-x["score"], -x["n40"], x["uid"]))
    return rows, scans, slows


def lookup_names(uids, users=None, limit=LOOKUP_MAX):
    """{uid: имя} через watch-user-info (по 20 за вызов, не больше limit номеров). Панель не ответила — {} (имён нет);
    вызов вернул пусто — дальше не спрашиваем (не ждать ещё 40 с)."""
    if users is None:
        import scanlists
        users = scanlists.panel_users
    out = {}
    uids = [u for u in dict.fromkeys(uids) if UID.match(u)][:limit]
    for i in range(0, len(uids), 20):
        part = uids[i:i + 20]
        got = users(part) or {}
        if not got:
            break
        for u in part:
            v = got.get(u)
            if isinstance(v, dict) and v.get("username"):
                out[u] = str(v["username"])[:64]
    return out


def level_word(sc):
    return "высокая уверенность" if sc >= 90 else "есть основания" if sc >= 70 else "наблюдаю"


def summary(state, c, now, info, names, names_ok=True):
    """-> (текст, строки с кнопками [{uid, name, score, cat, f}]). Свои — пропущены; без имени — без кнопок.
    Текст не длиннее TEXT_MAX: сначала меньше причин на строку, потом меньше строк."""
    out = None
    for reasons in (6, 3, 1):
        rows = c["max_rows"]
        while rows >= 1:
            out = _summary(state, c, now, info, names, names_ok, rows, reasons)
            if len(out[0]) <= TEXT_MAX:
                return out
            rows -= 1
    return out[0][:TEXT_MAX - 1] + "…", out[1]


def _summary(state, c, now, info, names, names_ok, max_rows, max_reasons):
    rows, scans, slows = day_rows(state, c, now)
    own = [r for r in rows if is_own(c, r["uid"], names.get(r["uid"]))]
    rows = [r for r in rows if r not in own]
    scans = [r for r in scans if not is_own(c, r["uid"], names.get(r["uid"]))]
    slows = [r for r in slows if not is_own(c, r["uid"], names.get(r["uid"]))]
    head = "🧲 <b>Сторож · торренты за сутки</b> (только наблюдение, ничего не блокируется)"
    cov = "Ноды со счётчиком: %d" % len(info["with"])
    if info["with"]:
        cov += " (%s)" % ", ".join(html.escape(n) for n in info["with"])
    extra = []
    if info["without"]:
        extra.append("без счётчика %d" % len(info["without"]))
    if info["stale"]:
        extra.append("маячок не свежий %d" % len(info["stale"]))
    if info["bad"]:
        extra.append("счётчик не отработал: %s" % ", ".join(
            "%s (%s)" % (html.escape(n), html.escape(",".join(info["flags"].get(n) or []))) for n in info["bad"]))
    if extra:
        cov += " · " + " · ".join(extra)
    lines = [head, cov]
    if info.get("note"):
        lines.append("⚠️ Счёт неполный: %s." % "; ".join(
            "%s — %s" % (html.escape(n), ", ".join(NOTE_FLAGS[x] for x in fl)) for n, fl in sorted(info["note"].items())))
    if info.get("old"):
        lines.append("⚠️ Маячок старой версии (номера пользователей в открытом виде) на: %s — в счёт не взят, обновить "
                     "(см. torrent/README.md)." % html.escape(", ".join(info["old"])))
    if info.get("key_mismatch"):
        lines.append("⚠️ Ключ псевдонимов на нодах не тот, что выводится из ключа сторожа: %s — в счёт не взяты, "
                     "поставить заново (см. torrent/README.md)." % html.escape(", ".join(info["key_mismatch"])))
    if info.get("no_key"):
        lines.append("⚠️ Нет ключа псевдонимов %s/%s: номера пользователей не восстановить — все «неизвестный "
                     "пользователь», без кнопок." % (html.escape(ETC), KEY_NAME))
    elif info.get("unknown"):
        lines.append("Неизвестных псевдонимов: %s (номер вне перебора — поднять id_max в torrent.json)." % html.escape(
            ", ".join("%s — %d" % (n, k) for n, k in sorted(info["unknown"].items()))))
    if info.get("unmatched"):
        lines.append("⚠️ В torrent.json (nodes) есть ноды, которых сторож не знает: %s — их разделы не читаются." %
                     html.escape(", ".join(info["unmatched"])))
    buttons = []
    if not rows:
        lines.append("Похожих на торрент (балл ≥ %d) нет." % c["min_score"])
    else:
        lines.append("Похоже на торрент (балл ≥ %d): %d" % (c["min_score"], len(rows)))
    for i, r in enumerate(rows[:max_rows], 1):
        name = None if is_unknown(r["uid"]) else names.get(r["uid"])
        who = _who(r, names) if name or is_unknown(r["uid"]) else "№%s (имя не узнать — без кнопок)" % html.escape(r["uid"])
        kind = {"BitTorrent": "похоже на BitTorrent", "P2P": "P2P-сеть, признаков именно торрента нет"}.get(r["cat"], "—")
        held = (", держалось %d проверок подряд" % r["streak"]) if r["streak"] >= STREAK_SHOW else ""
        lines.append("\n<b>%d. %s</b> — %d из 100, %s; %s%s; ноды: %s" % (
            i, who, r["score"], level_word(r["score"]), kind, held, html.escape(", ".join(r["nodes"]) or "—")))
        lines += ["   • " + html.escape(x) for x in r["reasons"][:max_reasons]]
        if name:
            buttons.append({"i": i, "uid": r["uid"], "name": name, "score": r["score"], "cat": r["cat"], "f": r["f"]})
    if len(rows) > max_rows:
        lines.append("…и ещё %d с баллом ≥ %d (в сводку не вошли)" % (len(rows) - max_rows, c["min_score"]))
    if scans:
        lines.append("\nПохоже на скан (много адресов на единицах портов, не торрент): %d — %s" % (
            len(scans), ", ".join(_who(r, names) for r in scans[:6])))
    if slows:
        lines.append("«Медленные» (за сутки ≥ 300 разных пиров, за раз мало): %d — %s" % (
            len(slows), ", ".join(_who(r, names) for r in slows[:6])))
    if own:
        lines.append("Свои (из списков пропуска) не показаны: %d." % len(own))
    if not names_ok:
        lines.append("⚠️ Панель не ответила: имён нет, свои по именам не отсеяны, кнопок нет.")
    lines.append("<i>" + VOLUME_TODO + ".</i>")
    if buttons:
        lines.append("Отметьте кнопками: торрент / не торрент / не знаю — это только разметка для подбора порогов, "
                     "никаких действий с пользователем.")
    return "\n".join(lines), buttons


def _who(r, names):
    if is_unknown(r["uid"]):   # псевдоним не узнан: номера нет — ни имени, ни кнопок; метка — чтобы различать строки
        return "неизвестный пользователь (метка %s)" % html.escape(r["uid"][1:7])
    n = names.get(r["uid"])
    return "%s (№%s)" % (html.escape(n), html.escape(r["uid"])) if n else "№%s" % html.escape(r["uid"])


# ---------- кнопки разметки ----------
def keyboard(oid, rows, done=None):
    done = done or {}
    kb = []
    for r in rows:
        i = str(r["i"])
        if i in done:
            kb.append([{"text": "%s · %s ✓" % (i, LABELS[done[i]]), "callback_data": "tl:%s:%sx" % (oid, i)}])
        else:
            kb.append([{"text": "%s · %s" % (i, LABELS[a]), "callback_data": "tl:%s:%s%s" % (oid, i, a)} for a in "tnu"])
    return {"inline_keyboard": kb}


def send_summary(text, rows, now, tg=None, chat=None, offers_path=None, send=None):
    """Сводка одним сообщением; при строках с именем — с кнопками разметки (предложение «torrent-label»).
    -> "ok"; "нет ответа" — Telegram не ответил (сообщение могло дойти: не повторять, кнопки оставлены);
    "telegram: …" — явный отказ; без кнопок — ответ probe.tg_send ("ok" / "bad" / "fail")."""
    import shieldbot
    if not rows:
        return (send or _probe().tg_send)(text)
    tg = tg or shieldbot.tg_call
    offers_path = offers_path or shieldbot.OFFERS_FILE
    keep = [{"i": r["i"], "uid": r["uid"], "score": r["score"], "cat": r["cat"], "f": r["f"]} for r in rows]
    oid = shieldbot.new_offer("torrent", "torrent-label", [], now=now, offers_path=offers_path,
                              extra={"rows": keep, "done": {}})
    r = tg("sendMessage", {"chat_id": chat or shieldbot.owner_chat(), "parse_mode": "HTML",
                           "disable_web_page_preview": True,
                           "text": text + "\n\n<i>Кнопки разметки действуют 36 часов.</i>",
                           "reply_markup": keyboard(oid, keep)})
    if not isinstance(r, dict):
        return "нет ответа"
    if not r.get("ok"):
        with shieldbot.Offers(offers_path) as d:
            d.pop(oid, None)
        return "telegram: %s" % str(r.get("description") or "отказ")[:120]
    with shieldbot.Offers(offers_path) as d:
        if oid in d:
            d[oid]["message_id"] = r["result"]["message_id"]
    return "ok"


def _private_fd(path, flags, secure=True):
    # The service directory is owned by the operator. Refuse links, devices and foreign files.
    if os.path.islink(path):
        raise OSError("unsafe label path")
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (hasattr(os, "geteuid") and info.st_uid != os.geteuid())):
            raise OSError("unsafe label file")
        if secure and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _label_lock(path):
    # A separate inode keeps writers serialized across atomic replacement on Linux.
    fd = _private_fd(os.fspath(path) + ".lock", os.O_CREAT | os.O_RDWR)
    try:
        if os.name == "posix":
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def save_label(rec, path=None):
    path = path or LABELS_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _label_lock(path):
        fd = _private_fd(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
            file.write(json.dumps(rec, ensure_ascii=False) + "\n")


def maintain_labels(days, now, path=None):
    path = path or LABELS_FILE
    if type(days) is not int or not (days == 0 or 7 <= days <= 3650):
        raise ValueError("invalid label retention")
    if not os.path.lexists(path):
        return 0
    with _label_lock(path):
        with os.fdopen(_private_fd(path, os.O_RDONLY), "rb") as src:
            if not days:
                return 0
            keep, expired = [], 0
            for line in src:
                try:
                    row = json.loads(line)
                    ts = row.get("ts") if isinstance(row, dict) else None
                except ValueError:
                    ts = None
                if type(ts) in (int, float) and 0 < ts < now - days * 86400:
                    expired += 1
                else:
                    keep.append(line)
        if expired:
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".labels-")
            try:
                with os.fdopen(fd, "wb") as out:
                    out.writelines(keep)
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        return expired


def load_labels(path=None, since=0):
    path = path or LABELS_FILE
    out = []
    try:
        with os.fdopen(_private_fd(path, os.O_RDONLY, secure=False), encoding="utf-8", errors="replace") as f:
            for ln in f:
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if isinstance(r, dict) and type(r.get("ts")) in (int, float) and r["ts"] >= since:
                    out.append(r)
    except OSError:
        pass
    return out


def handle_cb(cq, parts, chat, tg=None, now=None, offers_path=None, labels_path=None):
    """Нажатие «tl:<id>:<строка><t|n|u>». Чат и отправитель уже проверены в shieldbot.handle. Только записывает
    метку. -> строка для журнала."""
    import shieldbot
    tg = tg or shieldbot.tg_call
    offers_path = offers_path or shieldbot.OFFERS_FILE
    labels_path = labels_path or LABELS_FILE
    now = now or time.time()
    m = re.fullmatch(r"(\d{1,2})([tnux])", parts[2]) if len(parts) == 3 else None
    if not m or not re.fullmatch(r"[0-9a-f]{10}", parts[1]):
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Не понимаю кнопку"})
        return "торренты: непонятная кнопка"
    oid, idx, act = parts[1], m.group(1), m.group(2)
    with shieldbot.Offers(offers_path) as d:
        o = d.get(oid) if not oid.startswith("_") else None
        if o is not None and o.get("kind") != "torrent-label":
            o = None
        row = next((r for r in (o or {}).get("rows") or [] if isinstance(r, dict) and str(r.get("i")) == idx), None)
        done = o.setdefault("done", {}) if o else {}
        bad = ("кнопка не найдена" if not o else
               "кнопка устарела (больше 36 часов)" if now - o.get("created", 0) > LABEL_TTL else
               "нет такой строки" if not row else
               "уже отмечено: %s" % LABELS.get(done.get(idx), "?") if idx in done or act == "x" else "")
        if not bad:
            # сначала метка в файл, потом «нажато»: запись упала — кнопка остаётся рабочей, метка не теряется молча
            save_label({"ts": int(now), "uid": row["uid"], "label": act, "score": row.get("score"),
                        "cat": row.get("cat"), "f": row.get("f") or {}, "offer": oid}, labels_path)
            done[idx] = act
        rows = list((o or {}).get("rows") or [])
        done = dict(done)
    mid = (cq.get("message") or {}).get("message_id")
    if bad:
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": bad})
        return "торренты, разметка %s%s: %s" % (idx, act, bad)
    tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Записала: %s" % LABELS[act]})
    if mid:
        kb = keyboard(oid, rows, done) if len(done) < len(rows) else {"inline_keyboard": []}
        tg("editMessageReplyMarkup", {"chat_id": chat, "message_id": mid, "reply_markup": kb})
    return "торренты, разметка №%s: %s (балл %s)" % (row["uid"], LABELS[act], row.get("score"))


def week_report(labels, now):
    """Отчёт по меткам за 7 дней: сколько каких и по полосам балла; «ложных» при балле ≥ 70."""
    lab = [r for r in labels if now - r.get("ts", 0) <= 7 * 86400 and r.get("label") in LABELS]
    head = "🧲 <b>Разметка торрентов за неделю</b>"
    if not lab:
        return head + "\nМеток нет."
    cnt = lambda rs, a: sum(1 for r in rs if r["label"] == a)
    lines = [head, "Всего %d: торрент %d · не торрент %d · не знаю %d" % (
        len(lab), cnt(lab, "t"), cnt(lab, "n"), cnt(lab, "u"))]
    for lo, hi in ((40, 69), (70, 89), (90, 100)):
        rs = [r for r in lab if lo <= (r.get("score") or 0) <= hi]
        if rs:
            lines.append("Балл %d–%d: торрент %d · не торрент %d · не знаю %d" % (lo, hi, cnt(rs, "t"), cnt(rs, "n"), cnt(rs, "u")))
    hi = [r for r in lab if (r.get("score") or 0) >= 70 and r["label"] in "tn"]
    lines.append("Ложных при балле ≥ 70: %d из %d" % (cnt(hi, "n"), len(hi)))
    return "\n".join(lines)


# ---------- запуск ----------
def _probe():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import probe
    return probe


def load_json(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state, path=None):
    path = path or STATE_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False)
    os.replace(tmp, path)


def main(argv):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    c = cfg()
    now = time.time()
    dry = "--dry" in argv
    if not dry:
        maintain_labels(c.get("label_retention_days", 0), now)
    state = load_json(STATE_FILE)
    if not isinstance(state, dict):
        state = {}
    probe_state = load_json(PROBE_STATE)
    merged, info = collect(probe_state if isinstance(probe_state, dict) else {}, state, c, now)
    if info["new"]:
        step(state, merged, now)
    state["volume"] = "todo"
    log = (lambda line: None) if dry else _probe().log
    if not dry:
        save_state(state)   # баллы прогона сохранены до сводки: долгий опрос панели не теряет их по таймауту службы
    today = msk(now).strftime("%Y-%m-%d")
    due = msk(now).hour == c["summary_hour"] and state.get("summary_day") != today
    if "--summary" in argv or due:
        rows, scans, slows = day_rows(state, c, now)
        uids = [r["uid"] for r in rows + scans + slows if not is_unknown(r["uid"])]   # незнакомым имени не спросить
        names = lookup_names(uids) if uids else {}
        names_ok = bool(names) or not uids
        text, buttons = summary(state, c, now, info, names, names_ok)
        empty = not (rows or scans or slows or info["bad"] or info.get("unmatched") or info.get("note")
                     or info.get("no_key") or info.get("unknown"))
        tries = state.get("summary_tries") if isinstance(state.get("summary_tries"), dict) else {}
        n_try = int(tries.get(today) or 0) + (1 if due else 0)
        if due:
            state["summary_tries"] = {today: n_try}
        if dry:
            print("[не отправлено, --dry]\n" + text)
            for b in buttons:
                print("  кнопки %d: торрент / не торрент / не знаю" % b["i"])
            res = "ok"
        elif due and empty and c.get("quiet_empty"):
            res = "ok"
            log("торренты: за сутки никого, сводка не отправлена (quiet_empty)")
        else:
            res = send_summary(text, buttons, now)
            log("торренты: сводка %s (строк %d, с кнопками %d)" % ("отправлена" if res == "ok" else "НЕ отправлена: " + res,
                                                                  len(rows), len(buttons)))
        # повтор в тот же час — только если сообщение точно не ушло (явный отказ с кнопками или нет связи вовсе)
        # и попыток меньше SUMMARY_TRIES; «нет ответа» и «bad» (Telegram отверг текст) не повторяем — дубли кнопок
        retry = (res.startswith("telegram:") or res == "fail") and n_try < SUMMARY_TRIES
        if due and (res == "ok" or not retry):
            state["summary_day"] = today
        if res == "ok" and due:
            if msk(now).weekday() == 0 or "--week" in argv:
                wr = week_report(load_labels(since=now - 7 * 86400), now)
                if dry:
                    print(wr)
                else:
                    log("торренты: недельный отчёт меток %s" % _probe().tg_send(wr))
    elif "--week" in argv:
        wr = week_report(load_labels(since=now - 7 * 86400), now)
        print(wr) if dry else log("торренты: недельный отчёт меток %s" % _probe().tg_send(wr))
    if dry:
        print("нод со счётчиком %d, без %d, не свежих %d, с ошибкой %d; пользователей в этом прогоне %d" % (
            len(info["with"]), len(info["without"]), len(info["stale"]), len(info["bad"]), len(merged)))
        return 0
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
