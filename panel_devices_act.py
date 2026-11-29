#!/usr/bin/env python3
"""Сторож · устройства: исполнитель кнопок на сервере панели (/usr/local/sbin/watch-devices-act).

Задание 29.11: кнопки к превышению лимита устройств — только по нажатию владельца в Telegram, не авто. Нажатие
принимает shieldbot на rf1 и вызывает эту программу отдельным ключом /etc/channel-watch/panel_act_ed25519, у которого
на панели одна строка в /root/.ssh/authorized_keys:
  from="<rf1>",command="/usr/local/sbin/watch-devices-act",restrict <ключ> channel-watch-act@rf1
Команда — из SSH_ORIGINAL_COMMAND, строго одна из (одиночные пробелы, больше ничего):
  status                     — API панели и база отвечают? список своих на месте? сколько действий сегодня из предела
  list <userId>              — устройства подписки (только чтение): метка устройства (первые 16 знаков sha256 от HWID),
                               модель, система, когда появилось и когда было в последний раз; полного HWID в выдаче нет
  prune <userId> <дней>      — удалить устройства, не появлявшиеся <дней> (30–365) и больше; ключи не меняются
  drop <userId> <метка>      — удалить это устройство и сменить ключи подписки (revokeOnlyPasswords: ссылка та же,
                               меняются vless uuid / пароль trojan). Последнее средство: остальные устройства клиента
                               без связи до 5 часов, пока программа сама не обновит подписку
Перед prune и drop всё перепроверяется здесь же, а не берётся на веру из кнопки: пользователь есть и ACTIVE, действующий
лимит (свой или общий запасной FALLBACK_LIMIT, как в watch-devices) от 1 до 998, имени нет в /etc/watch-act/skip.json
(skip_users, skip_prefixes — те же свои, что у сторожа; нет файла или он пустой/испорчен — отказ во всём, кроме status),
устройство принадлежит этому пользователю (поле userId обязательно), панель отдала весь список (total = числу
устройств) и устройств всё ещё больше лимита. drop — только для активного устройства (было за ACTIVE_DAYS дней) и
только если АКТИВНЫХ больше лимита: если лишние — одни неактивные, хватает prune, ключи менять незачем. Удалить
устройство без смены ключей бесполезно (оно работает со старым конфигом) — поэтому у drop оба шага. После смены ключей
ссылка подписки (short_uuid из базы) сверяется с прежней: сменилась — итог ok:false и громкая строка в журнале.
Предел: DAILY_CAP действий в сутки (МСК; config.json {"daily_cap": N}, не больше CAP_MAX) и отдельно PRUNE_DAY_MAX
удалённых неактивных устройств в сутки (одно prune — не больше PRUNE_MAX). Счётчик /var/lib/watch-act/cap.json сверяется
с журналом (берётся большее), испорченный счётчик — отказ. Журнал — только дописывается: /var/log/watch-devices-act.log
(время, действие, userId, метка устройства 8 знаков, итог); строка «начинаю» пишется ДО первого изменения в панели, не
записалась — ничего не делается. Сбой записи журнала ПОСЛЕ действия итог не портит (в выдаче log_ok: false).
Время: каждое обращение к API — не больше API_TIMEOUT с, prune не начинает новых удалений после PRUNE_BUDGET с от
старта; весь вызов укладывается примерно в 90–100 с (rf1 ждёт 150 с).
Токен API — /etc/watch-act/token (root, 600; другие права — отказ): читается из файла, уходит только заголовком в urllib
(перенаправления запрещены, чтобы заголовок не ушёл дальше), нигде не печатается и в argv не попадает. Выдача — одна
строка JSON; ни токена, ни полного HWID, ни ссылки подписки в ней нет.
Пользователь читается из базы (как watch-devices: роль watch_ro, если есть, транзакция только на чтение), устройства,
удаление и смена ключей — через API панели (контейнер remnawave, порт 3000, как hwid_retail.py / hwid_prune.py).
"""
import datetime as dt
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

try:
    import fcntl
except ImportError:   # Windows (тесты на ПК)
    fcntl = None

ETC = "/etc/watch-act"
TOKEN_FILE = ETC + "/token"
SKIP_FILE = ETC + "/skip.json"
CONF_FILE = ETC + "/config.json"
STATE_FILE = "/var/lib/watch-act/cap.json"
LOG_FILE = "/var/log/watch-devices-act.log"
FALLBACK_LIMIT = 999   # общий запасной лимит панели — как в watch-devices (panel_devices.sh)
DAILY_CAP = 10
CAP_MAX = 50
PRUNE_MAX = 20         # за одно prune удаляется не больше
PRUNE_DAY_MAX = 50     # неактивных устройств за сутки — не больше
ACTIVE_DAYS = 30       # активное — было за 30 дней (как у кнопок в devicebot.split)
API_TIMEOUT = 10
PRUNE_BUDGET = 60      # с от старта: дальше prune новых удалений не начинает
MSK = dt.timezone(dt.timedelta(hours=3))
GRAMMAR = re.compile(r"(status)|(list) ([1-9][0-9]{0,9})|(prune) ([1-9][0-9]{0,9}) ([1-9][0-9]{1,2})"
                     r"|(drop) ([1-9][0-9]{0,9}) ([0-9a-f]{16})")


class Refuse(Exception):
    pass


class NoAnswer(Refuse):
    """Запрос ушёл, ответа нет (время вышло, связь оборвалась, ответ не разобрался): панель могла всё сделать."""


def parse(cmd):
    """-> (действие, [аргументы]) или None. Только точная грамматика, никаких других символов."""
    if not isinstance(cmd, str) or len(cmd) > 64:
        return None
    m = GRAMMAR.fullmatch(cmd)
    if not m:
        return None
    g = [x for x in m.groups() if x is not None]
    act, args = g[0], g[1:]
    if act == "prune" and not 30 <= int(args[1]) <= 365:
        return None
    return act, args


def dev_tag(hwid):
    return hashlib.sha256(str(hwid).encode("utf-8")).hexdigest()[:16]


def ts_of(s):
    """ISO-время панели ('2026-11-01T10:00:00.000Z') -> секунды; плохое — 0."""
    if isinstance(s, (int, float)):
        return int(s)
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})", str(s or ""))
    if not m:
        return 0
    return int(dt.datetime(*map(int, m.groups()), tzinfo=dt.timezone.utc).timestamp())


def seen_ts(x):
    return ts_of(x.get("updatedAt"))


def is_active(x, now):
    """Было за ACTIVE_DAYS дней. Без даты — ни активное, ни неактивное (как в devicebot.split)."""
    return seen_ts(x) >= now - ACTIVE_DAYS * 86400


def clean(s, n=40):
    return re.sub(r"[^\w .,()+/-]", "", str(s or ""))[:n]


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, type(default)) else default
    except (OSError, ValueError):
        return default


def daily_cap(conf_path=CONF_FILE):
    try:
        n = int(load_json(conf_path, {}).get("daily_cap", DAILY_CAP))
    except (TypeError, ValueError):
        n = DAILY_CAP
    return max(0, min(n, CAP_MAX))


def skip_ok(skip):
    """Список своих годится: skip_users — непустой список строк, skip_prefixes — список строк (можно пустой)."""
    if not isinstance(skip, dict):
        return False
    su, sp = skip.get("skip_users"), skip.get("skip_prefixes", [])
    return (isinstance(su, list) and len(su) > 0 and all(isinstance(x, str) and x for x in su)
            and isinstance(sp, list) and all(isinstance(x, str) for x in sp))


# ---------- панель ----------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):   # перенаправление -> HTTPError, заголовок с токеном дальше не уходит
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class Panel:
    """База (только чтение) и API панели. В тестах подменяется (или подменяется urlopen)."""

    def __init__(self, token_file=TOKEN_FILE, urlopen=None, strict_perms=None):
        self.token_file = token_file
        self.urlopen = urlopen or _OPENER.open
        self.strict_perms = hasattr(os, "geteuid") if strict_perms is None else strict_perms
        self._base = None
        self._db_user = None

    def _token(self):
        try:
            if self.strict_perms:
                st = os.stat(self.token_file)
                if st.st_uid != 0 or st.st_mode & 0o077:
                    raise Refuse("файл токена %s: нужны владелец root и права 600" % self.token_file)
            with open(self.token_file, encoding="utf-8") as f:
                t = f.read().strip()
        except OSError:
            t = ""
        if not t or any(ch.isspace() for ch in t):
            raise Refuse("нет токена API в %s" % self.token_file)
        return t

    def base(self):
        if self._base is None:
            try:
                r = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                                    "remnawave"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                raise Refuse("docker не ответил")
            ip = [x for x in r.stdout.split() if re.fullmatch(r"[0-9.]{7,15}", x)]
            if not ip:
                raise Refuse("не нашла адрес контейнера панели")
            self._base = "http://%s:3000/api" % ip[0]
        return self._base

    def call(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base() + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token(), "Content-Type": "application/json",
            "Accept": "application/json", "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"})
        try:
            with self.urlopen(req, timeout=API_TIMEOUT) as r:
                out = json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            raise Refuse("API %s %s: HTTP %d" % (method, path.split("/")[1] if "/" in path else path, e.code))
        except urllib.error.URLError as e:
            if isinstance(e.reason, (ConnectionRefusedError, socket.gaierror)):
                raise Refuse("API не ответил: %s" % type(e.reason).__name__)   # запрос не дошёл — ничего не сделано
            raise NoAnswer("API не ответил: %s" % type(e.reason).__name__)
        except ConnectionRefusedError as e:
            raise Refuse("API не ответил: %s" % type(e).__name__)
        except (OSError, ValueError) as e:   # время вышло, обрыв, ответ не разобрался — итог неизвестен
            raise NoAnswer("API не ответил: %s" % type(e).__name__)
        return out.get("response") if isinstance(out, dict) and "response" in out else out

    def ping(self):
        self.call("GET", "/subscription-settings")
        return True

    def _psql(self, sql):
        if self._db_user is None:
            try:
                ok = subprocess.run(["timeout", "10", "docker", "exec", "remnawave-db", "psql", "-U", "watch_ro", "-d",
                                     "postgres", "-At", "-v", "ON_ERROR_STOP=1", "-c", "select 1 from users limit 0"],
                                    capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=12)
                self._db_user = "watch_ro" if ok.returncode == 0 else "postgres"
            except subprocess.TimeoutExpired:
                self._db_user = "postgres"
        try:
            r = subprocess.run(["docker", "exec", "-e", "PGOPTIONS=-c default_transaction_read_only=on "
                                "-c statement_timeout=10000", "remnawave-db", "psql", "-U", self._db_user, "-d",
                                "postgres", "-At", "-v", "ON_ERROR_STOP=1", "-c", sql],
                               capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise Refuse("база панели не ответила")
        if r.returncode != 0:
            raise Refuse("база панели не ответила")
        return r.stdout.strip()

    def user(self, uid):
        """Из базы (как watch-devices): {id, username, status, limit (NULL -> None), su (ссылка подписки — только для
        сверки до/после смены ключей, наружу не выдаётся)} или None."""
        line = self._psql("select json_build_object('id', id, 'username', username, 'status', status, "
                          "'limit', hwid_device_limit, 'su', short_uuid) from users where id = %d" % int(uid))
        return json.loads(line) if line else None

    def any_user_id(self):
        line = self._psql("select min(id) from users")
        return int(line) if re.fullmatch(r"[0-9]+", line or "") else None

    def devices(self, uid):
        r = self.call("GET", "/hwid/devices/%d" % int(uid))
        devs = r.get("devices") if isinstance(r, dict) else None
        if not isinstance(devs, list):
            raise Refuse("API: устройства не того вида")
        total = r.get("total")
        if not isinstance(total, int) or total != len(devs):
            raise Refuse("API отдал не весь список устройств (total %s, в ответе %d) — стоп" % (clean(total, 8), len(devs)))
        return devs

    def delete(self, uid, hwid):
        self.call("POST", "/hwid/devices/delete", {"userId": int(uid), "hwid": hwid})

    def revoke(self, uid):
        self.call("POST", "/users/%d/actions/revoke" % int(uid), {"revokeOnlyPasswords": True})


# ---------- предел и журнал ----------
def log_counts(day, path):
    """Сколько за сутки day (МСК, 'YYYY-MM-DD') по журналу: (начатых действий, удалённых неактивных устройств)."""
    n = devs = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.startswith(day):
                    continue
                w = line.split()
                if " начинаю" in line:
                    n += 1
                elif len(w) > 1 and w[1] == "prune" and " удалено" in line:
                    devs += 1
    except OSError:
        pass
    return n, devs


class Cap:
    """Счётчик за сутки МСК под блокировкой файла: действий (limit) и удалённых неактивных устройств (dev_limit).
    Сверяется с журналом (берётся большее): удалённый cap.json счёт не обнуляет; испорченный — отказ."""

    def __init__(self, path=STATE_FILE, limit=DAILY_CAP, log_path=LOG_FILE, dev_limit=PRUNE_DAY_MAX):
        self.path, self.limit, self.log_path, self.dev_limit = path, limit, log_path, dev_limit

    def _locked(self, now, fn):
        day = dt.datetime.fromtimestamp(now, MSK).strftime("%Y-%m-%d")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path + ".lock", "w") as lk:
            if fcntl:
                fcntl.flock(lk, fcntl.LOCK_EX)
            d = {}
            if os.path.exists(self.path):
                try:
                    with open(self.path, encoding="utf-8") as f:
                        d = json.load(f)
                    if not isinstance(d, dict) or not isinstance(d.get("n", 0), int) or not isinstance(d.get("devs", 0), int):
                        raise ValueError
                except (OSError, ValueError):
                    raise Refuse("счётчик предела %s испорчен — разобраться вручную, пока ничего не делаю" % self.path)
            if d.get("day") != day:
                d = {"day": day, "n": 0, "devs": 0}
            ln, ldevs = log_counts(day, self.log_path) if self.log_path else (0, 0)
            d["n"], d["devs"] = max(int(d.get("n", 0)), ln), max(int(d.get("devs", 0)), ldevs)
            out = fn(d)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(tmp, self.path)
            return out

    def used(self, now):
        return self._locked(now, lambda d: d["n"])

    def take(self, now):
        """Взять одно действие из предела. -> True / False (предел исчерпан)."""
        def fn(d):
            if d["n"] >= self.limit:
                return False
            d["n"] += 1
            return True
        return self._locked(now, fn)

    def take_prune(self, now, want):
        """Одно действие и до want устройств. -> сколько устройств можно удалить (0 — предел исчерпан)."""
        def fn(d):
            k = min(want, self.dev_limit - d["devs"])
            if d["n"] >= self.limit or k <= 0:
                return 0
            d["n"] += 1
            d["devs"] += k
            return k
        return self._locked(now, fn)

    def give_back(self, now, k):
        """Вернуть неиспользованные устройства prune (остановка по времени или ошибка)."""
        if k > 0:
            def fn(d):
                d["devs"] = max(0, d["devs"] - k)
            self._locked(now, fn)


def audit(action, uid, tag, result, now, path=LOG_FILE):
    """Одна строка в журнал, только дописывается. tag — метка устройства (в журнал — 8 знаков)."""
    line = "%s %s user=%s dev=%s %s\n" % (dt.datetime.fromtimestamp(now, MSK).strftime("%Y-%m-%dT%H:%M:%S%z"),
                                          action, uid, (tag or "-")[:8], re.sub(r"\s+", " ", str(result))[:200])
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


# ---------- перепроверки ----------
def effective_limit(u):
    lim = u.get("limit")
    return FALLBACK_LIMIT if lim is None else int(lim)


def is_skip(name, skip):
    name = name or ""
    return name in (skip.get("skip_users") or []) or any(name.startswith(p) for p in (skip.get("skip_prefixes") or []) if p)


def check_user(panel, uid, skip):
    """-> (пользователь, лимит, устройства) или Refuse."""
    if not skip_ok(skip):
        raise Refuse("нет списка своих (%s пуст или испорчен) — не трогаю никого" % SKIP_FILE)
    u = panel.user(uid)
    if not u:
        raise Refuse("нет такого пользователя")
    if u.get("status") != "ACTIVE":
        raise Refuse("подписка не активна (%s)" % clean(u.get("status"), 12))
    lim = effective_limit(u)
    if not 1 <= lim <= 998:
        raise Refuse("лимит устройств %d — не действует (нужен 1–998)" % lim)
    if is_skip(u.get("username"), skip):
        raise Refuse("своя подписка (skip.json) — не трогаю")
    devs = [x for x in panel.devices(uid) if isinstance(x, dict) and x.get("hwid")]
    for x in devs:
        if "userId" not in x or str(x.get("userId")) != str(uid):
            raise Refuse("API вернул устройство без владельца или чужое — стоп")
    return u, lim, devs


def dev_view(x):
    return {"h": dev_tag(x["hwid"]), "model": clean(x.get("deviceModel")), "platform": clean(x.get("platform"), 20),
            "os": clean(x.get("osVersion"), 20), "created": ts_of(x.get("createdAt")), "seen": seen_ts(x)}


def status(panel, skip, cap, now):
    """Только чтение: API, база (с нужными полями), список устройств через API, список своих."""
    out = {"action": "status", "api": False, "db": False, "devices_api": None, "skip": skip_ok(skip), "cap": cap.limit}
    try:
        out["api"] = panel.ping()
    except Refuse:
        pass
    try:
        uid = panel.any_user_id()
        if uid is not None:
            u = panel.user(uid)
            out["db"] = bool(u) and "su" in u and "limit" in u
            try:
                panel.devices(uid)   # только проверка пути и вида ответа; наружу — да/нет
                out["devices_api"] = True
            except Refuse:
                out["devices_api"] = False
        else:
            out["db"] = True
    except Refuse:
        pass
    try:
        out["used_today"] = cap.used(now)
    except Refuse as e:
        out["used_today"], out["error"] = None, str(e)
    out["ok"] = bool(out["api"] and out["db"] and out["skip"] and out["devices_api"] is not False
                     and out["used_today"] is not None)
    return out


def act(cmd, panel, skip, cap, now, log=audit, clock=time.monotonic):
    """Одна команда. -> dict для выдачи (без токена, полного HWID и ссылки подписки)."""
    t0 = clock()
    p = parse(cmd)
    if not p:
        return {"ok": False, "error": "команда не разрешена"}
    action, args = p
    if action == "status":
        return status(panel, skip, cap, now)
    uid = int(args[0])
    tag = args[1] if action == "drop" else ""

    def note(result, t=None):
        """Журнал ПОСЛЕ изменения в панели: сбой записи итог не портит. -> True/False."""
        try:
            log(action, uid, tag if t is None else t, result, now)
            return True
        except OSError:
            return False

    try:
        u, lim, devs = check_user(panel, uid, skip)
    except Refuse as e:
        if action != "list":
            note("отказ: %s" % e)
        return {"ok": False, "action": action, "user": uid, "error": str(e)}
    over = len(devs) > lim
    active = [x for x in devs if is_active(x, now)]
    base = {"action": action, "user": uid, "username": clean(u.get("username"), 64), "limit": lim, "count": len(devs),
            "active": len(active)}
    if action == "list":
        return dict(base, ok=True, over=over, devices=sorted((dev_view(x) for x in devs), key=lambda v: -v["seen"]))
    if not over:
        note("отказ: уже не больше лимита")
        return dict(base, ok=False, error="устройств уже не больше лимита (%d из %d) — ничего не делаю" % (len(devs), lim))
    try:
        if action == "prune":
            return _prune(panel, uid, int(args[1]), devs, base, cap, now, log, note, clock, t0)
        return _drop(panel, u, uid, tag, devs, active, lim, base, cap, now, log, note)
    except Refuse as e:   # до первого изменения в панели (предел, журнал «начинаю»)
        note("отказ: %s" % e)
        return dict(base, ok=False, error=str(e))


def _start(log, action, uid, tag, text, now):
    """Строка «начинаю» до первого изменения в панели. Не записалась — Refuse (ничего не делаем)."""
    try:
        log(action, uid, tag, "начинаю: %s" % text, now)
    except OSError as e:
        raise Refuse("журнал %s не пишется (%s) — ничего не делаю" % (LOG_FILE, type(e).__name__))


def _prune(panel, uid, days, devs, base, cap, now, log, note, clock, t0):
    old = [x for x in devs if 0 < seen_ts(x) < now - days * 86400]   # без даты — не трогать
    if not old:
        return dict(base, ok=True, deleted=0, left=len(devs), more=0)
    k = cap.take_prune(now, min(len(old), PRUNE_MAX))
    if not k:
        raise Refuse("предел исчерпан (%d действий или %d удалённых устройств в сутки)" % (cap.limit, cap.dev_limit))
    _start(log, "prune", uid, "", "до %d устр. (не было %d+ дн.)" % (k, days), now)
    done, err, log_ok, stopped, unknown, tried = 0, "", True, False, False, 0
    for x in old[:k]:
        if clock() - t0 > PRUNE_BUDGET:
            stopped = True
            break
        tried += 1
        try:
            panel.delete(uid, x["hwid"])
            done += 1
            log_ok = note("удалено (не было %d+ дн.)" % days, dev_tag(x["hwid"])) and log_ok
        except NoAnswer as e:
            err, unknown = "панель не ответила на удаление (%s) — итог по этому устройству неизвестен" % e, True
            log_ok = note("итог неизвестен: %s" % e, dev_tag(x["hwid"])) and log_ok
            break
        except Refuse as e:
            err = str(e)
            log_ok = note("ошибка: %s" % e, dev_tag(x["hwid"])) and log_ok
            break
    try:
        cap.give_back(now, k - tried)
    except (Refuse, OSError):
        pass
    out = dict(base, ok=not err, deleted=done, left=len(devs) - done, more=len(old) - done, log_ok=log_ok)
    if unknown:
        out["unknown"] = True
    if stopped:
        out["note"] = "остановлено по времени — остальные следующим нажатием"
    if err:
        out["error"] = err
    return out


def _drop(panel, u, uid, tag, devs, active, lim, base, cap, now, log, note):
    dev = [x for x in devs if dev_tag(x["hwid"]) == tag]
    if not dev:
        raise Refuse("этого устройства у пользователя уже нет")
    if not is_active(dev[0], now):
        raise Refuse("устройство неактивно (не было %d+ дней) — хватит «Убрать неактивные», ключи менять незачем"
                     % ACTIVE_DAYS)
    if len(active) <= lim:
        raise Refuse("активных устройств %d при лимите %d — лишние только неактивные, хватит «Убрать неактивные»"
                     % (len(active), lim))
    su0 = u.get("su")   # ссылка подписки до смены ключей (из той же перепроверки, наружу не выдаётся)
    if not su0:
        raise Refuse("не прочиталась ссылка подписки для сверки — не трогаю")
    if not cap.take(now):
        raise Refuse("предел %d действий в сутки исчерпан" % cap.limit)
    _start(log, "drop", uid, tag, "удалить устройство и сменить ключи", now)
    try:
        panel.delete(uid, dev[0]["hwid"])
    except NoAnswer as e:   # ключи не трогаем: неизвестно, удалено ли устройство
        log_ok = note("итог удаления неизвестен (%s), ключи не трогала" % e)
        return dict(base, ok=False, unknown=True, deleted=None, revoked=False, log_ok=log_ok,
                    error="панель не ответила на удаление (%s), ключи не трогала" % e)
    except Refuse as e:
        log_ok = note("ошибка удаления: %s" % e)
        return dict(base, ok=False, deleted=False, revoked=False, error=str(e), log_ok=log_ok)
    revoke_unknown = ""
    try:
        panel.revoke(uid)
    except NoAnswer as e:
        revoke_unknown = str(e)   # ключи могли смениться — ссылку всё равно сверяем
    except Refuse as e:
        log_ok = note("удалено, ключи НЕ сменены: %s" % e)
        return dict(base, ok=False, deleted=True, revoked=False, left=len(devs) - 1, log_ok=log_ok,
                    error="устройство удалено, но ключи сменить не вышло: %s" % e)
    try:
        u2 = panel.user(uid) or {}
        base_su = u2.get("su")
    except Refuse:
        base_su = None
    if base_su is not None and base_su != su0:
        log_ok = note("!!! ССЫЛКА ПОДПИСКИ СМЕНИЛАСЬ после смены ключей — клиенту нужна новая ссылка")
        return dict(base, ok=False, deleted=True, revoked=True, link_checked=True, link_changed=True,
                    left=len(devs) - 1, log_ok=log_ok,
                    error="ССЫЛКА ПОДПИСКИ СМЕНИЛАСЬ: панель не приняла revokeOnlyPasswords — клиенту нужна новая ссылка")
    if revoke_unknown:
        log_ok = note("удалено, итог смены ключей неизвестен (%s); ссылка %s" % (
            revoke_unknown, "прежняя" if base_su is not None else "не сверена"))
        return dict(base, ok=False, unknown=True, deleted=True, revoked=None, link_checked=base_su is not None,
                    link_changed=False if base_su is not None else None, left=len(devs) - 1, log_ok=log_ok,
                    error="устройство удалено, панель не ответила на смену ключей (%s) — итог неизвестен" % revoke_unknown)
    if base_su is None:
        log_ok = note("удалено, ключи сменены, ссылку подписки сверить не вышло — проверить в панели")
        return dict(base, ok=False, deleted=True, revoked=True, link_checked=False, left=len(devs) - 1, log_ok=log_ok,
                    error="устройство удалено и ключи сменены, но ссылку подписки сверить не вышло — проверить в панели")
    log_ok = note("удалено, ключи сменены, ссылка прежняя")
    return dict(base, ok=True, deleted=True, revoked=True, link_checked=True, link_changed=False, left=len(devs) - 1,
                log_ok=log_ok)


def main(argv):
    if len(argv) > 0:
        print(json.dumps({"ok": False, "error": "аргументы не принимаются"}, ensure_ascii=False))
        return 1
    skip = load_json(SKIP_FILE, {})
    try:
        out = act(os.environ.get("SSH_ORIGINAL_COMMAND", ""), Panel(), skip, Cap(limit=daily_cap()), time.time())
    except Exception as e:   # без трассировки: в ней могли бы оказаться данные запроса
        out = {"ok": False, "error": "сбой: %s" % type(e).__name__}
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
