#!/usr/bin/env python3
"""channel-watch: кнопки щита в Telegram (ваш бот). Блокировки — только с подтверждением, без
автоматики. Сторож (ddoswatch) предлагает — эта служба выполняет только то, что владелец нажал:
  * предложение = сообщение с кнопками; кнопка одноразовая и живёт OFFER_TTL; нажатие принимается только от того, кому
    сторож пишет (BW_TG_CHAT — личный чат владельца, проверяется и чат, и отправитель);
  * выполнение — на сервере по SSH отдельным ключом /etc/channel-watch/shield_ed25519, который на сервере умеет только
    `shield-ctl --ssh` (status, block, unblock, mode); адреса из списка своих и частные там отказываются ещё раз;
  * команды в чате: /shield — что где заблокировано и включено, /unblock — снять блокировки (тоже кнопкой);
  * сверка с нашими клиентами: перед предложением ноды отвечают, кто из подозрительных — наш клиент
    (по журналу Xray за сутки); «Заблокировать» берёт только чужих, наших — отдельная кнопка «всех» с предупреждением.
  * кнопки к превышению лимита устройств (задание 29.11) — вид «devices», callback «dv:…», разбирает devicebot.py
    (те же проверки чата, отправителя, одноразовости и срока; выполняет watch-devices-act на панели своим ключом).
Работает постоянно (служба channel-watch-shieldbot): читает обновления бота длинным опросом. Без внешних зависимостей.
Запуск: shieldbot.py           — служба
        shieldbot.py --status  — то же, что /shield, в консоль
"""
import datetime as dt
import html
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time

# Telegram идёт и через SOCKS-порты каналов сторожа (маршруты probe.tg_routes): там логин и пароль из socks.auth —
# строкой proxy-user в том же конфиге curl на stdin (proxy_cfg). Метка для build_channels.py --socks-auth.
SOCKS_AUTH_READY = True

try:
    import fcntl
except ImportError:   # Windows (тесты на ПК) — без блокировки файла
    fcntl = None

ETC = "/etc/channel-watch"
OFFERS_FILE = "/var/lib/channel-watch/shield_offers.json"
BOT_STATE = "/var/lib/channel-watch/shieldbot.json"
KEY = ETC + "/shield_ed25519"
KNOWN = ETC + "/shield_known_hosts"
CONFLICT_ALERT_AFTER = 600  # столько секунд подряд Telegram отвечает «другой getUpdates» — пишем владельцу
CONFLICT_ALERT_EVERY = 6 * 3600
OFFER_TTL = 12 * 3600       # кнопка живёт 12 ч: ночное предложение должно дожить до утра
RECHECK_AFTER = 1800        # нажали позже 30 мин — сначала перепроверить, шумят ли адреса сейчас
INCIDENT_WINDOW = 3600      # повтор по тому же серверу в течение часа — правим прежнее сообщение, не шлём новое
FOLLOWUP_AFTER = 600        # итог блокировки — через 10 минут
OVERRIDE_DAYS = 7           # «Это не атака» — порог сервера выше на неделю
DDOS_STATE = "/var/lib/channel-watch/ddos_state.json"
OVERRIDES_FILE = "/var/lib/channel-watch/ddos_overrides.json"
MSK = dt.timezone(dt.timedelta(hours=3))
ACTIONS = {"b1": ("block", 3600, "заблокированы на 1 час"), "b24": ("block", 86400, "заблокированы на сутки"),
           "b1a": ("block_all", 3600, "заблокированы на 1 час, вместе с нашими клиентами"),
           "na": ("not_attack", 0, "это не атака"), "y": ("confirm", 0, "подтверждено"),
           "on2": ("on", 2, "щит включён на 2 часа"), "ua": ("unblock", 0, "блокировки сняты"),
           "no": ("none", 0, "оставлено как есть")}


def msk(ts):
    return dt.datetime.fromtimestamp(ts, MSK)


def cnt(v):
    return "{:,}".format(int(v)).replace(",", " ")


# ---------- Telegram ----------
def _probe():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import probe
    return probe


def curl_quote(s):
    """Строка в кавычках для конфига curl (-K): экранируются \\ и кавычка; переводов строки в s быть не должно."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def curl_config(url, body):
    """Конфиг curl для stdin (-K -): адрес с токеном и тело не попадают в argv, их не видно в ps и /proc/*/cmdline."""
    return "url = %s\ndata-binary = %s\n" % (curl_quote(url), curl_quote(body))


def proxy_cfg(proxy):
    """Строка proxy-user для конфига curl, если proxy — порт канала сторожа (127.0.0.1:2100x) и есть socks.auth;
    '' — пароль не нужен (напрямую, мост 10809, пароля ещё нет)."""
    if not proxy:
        return ""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import netprobe  # лежит рядом (/opt/channel-watch)
    return netprobe.curl_proxy_cfg(proxy)


def tg_call(method, payload, timeout=20):
    """-> ответ Telegram (dict) или None. Маршруты — как у сторожа (напрямую, через свой канал, мост)."""
    probe = _probe()
    token, _ = probe.tg_env()
    if not token:
        return None
    url = "https://api.telegram.org/bot%s/%s" % (token, method)
    # json.dumps без отступов — одна строка ASCII, начинается с «{» (не «@файл»)
    conf = curl_config(url, json.dumps(payload))
    for proxy in probe.tg_routes():
        cmd = ["curl", "-s", "-m", str(timeout), "-X", "POST", "-H", "Content-Type: application/json", "-K", "-"]
        if proxy:
            cmd[1:1] = ["-x", proxy]
        try:
            # через порт канала сторожа — ещё логин и пароль SOCKS, в том же конфиге на stdin (не в argv)
            r = subprocess.run(cmd, input=conf + proxy_cfg(proxy), capture_output=True, text=True,
                               timeout=timeout + 5)
            d = json.loads(r.stdout or "null")
        except (subprocess.TimeoutExpired, ValueError, OSError):
            continue
        if isinstance(d, dict):
            return d
    return None


def owner_chat():
    return str(_probe().tg_env()[1] or "")


# ---------- предложения ----------
class Offers:
    """Файл предложений с блокировкой (пишут ddoswatch и эта служба)."""

    def __init__(self, path=OFFERS_FILE):
        self.path = path

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.f = open(self.path + ".lock", "w")
        if fcntl:
            fcntl.flock(self.f, fcntl.LOCK_EX)
        try:
            self.data = json.load(open(self.path, encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}
        return self.data

    def __exit__(self, *a):
        offers = {k: v for k, v in self.data.items() if not k.startswith("_")}
        t = max([v.get("created", 0) for v in offers.values()] or [0])   # от самой свежей записи, не от часов (тесты, сбитые часы)
        for k in [k for k, v in offers.items() if t - v.get("created", 0) > 2 * 86400]:
            del self.data[k]
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False)
        os.replace(tmp, self.path)
        if fcntl:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


ALLOWED = {"block": {"b1", "b24", "on2", "no"}, "attack": {"b1", "b24", "on2", "na", "no"},
           "unblock": {"ua", "no"}, "confirm": {"y", "no"}}


def keyboard(oid, kind, host="", n_ips=0, n_clients=0):
    if kind == "confirm":
        return {"inline_keyboard": [[{"text": "✅ Да, заблокировать", "callback_data": "sh:%s:y" % oid},
                                     {"text": "Нет", "callback_data": "sh:%s:no" % oid}]]}
    if kind == "unblock":
        return {"inline_keyboard": [[{"text": "🔓 Снять все блокировки: %s" % host, "callback_data": "sh:%s:ua" % oid}],
                                    [{"text": "Отмена", "callback_data": "sh:%s:no" % oid}]]}
    rows = []
    if n_ips > n_clients:
        what = "чужих" if n_clients else ""
        rows.append([{"text": ("🛡 Заблокировать %s на 1 ч" % what).replace("  ", " "), "callback_data": "sh:%s:b1" % oid},
                     {"text": "🛡 На сутки", "callback_data": "sh:%s:b24" % oid}])
    rows.append([{"text": "🛡 Включить щит на 2 ч", "callback_data": "sh:%s:on2" % oid}])
    if kind == "attack":
        rows.append([{"text": "Это не атака (поднять порог)", "callback_data": "sh:%s:na" % oid}])
    rows.append([{"text": "Не трогать", "callback_data": "sh:%s:no" % oid}])
    return {"inline_keyboard": rows}


def new_offer(host, kind, ips, now=None, offers_path=OFFERS_FILE, clients=None, extra=None):
    oid = secrets.token_hex(5)
    with Offers(offers_path) as d:
        d[oid] = dict({"host": host, "kind": kind, "ips": list(ips), "clients": list(clients or []),
                       "created": int(now or time.time()), "used": False}, **(extra or {}))
    return oid


def send_incident(host, kind, ips, text, tg=tg_call, chat=None, offers_path=OFFERS_FILE, now=None, clients=None, peak=None):
    """Одно сообщение на случай: если по этому серверу за последний час уже было — правим его (текст и кнопки),
    прежние кнопки гасим. -> id предложения или None."""
    now = now or time.time()
    chat = chat or owner_chat()
    clients = [a for a in (clients or []) if a in ips]
    with Offers(offers_path) as d:
        prev = (d.get("_msgs") or {}).get(host)
    if prev and now - prev.get("first", 0) < INCIDENT_WINDOW and prev.get("mid"):
        oid = new_offer(host, kind, ips, now=now, offers_path=offers_path, clients=clients, extra={"peak": peak or {}})
        r = tg("editMessageText", {"chat_id": chat, "message_id": prev["mid"], "parse_mode": "HTML",
                                   "disable_web_page_preview": True,
                                   "text": text + "\n\n<i>Обновлено %s МСК. Кнопки действуют 12 часов.</i>" % msk(now).strftime("%H:%M"),
                                   "reply_markup": keyboard(oid, kind, host, len(ips), len(clients))})
        if (r or {}).get("ok"):
            with Offers(offers_path) as d:
                if prev.get("oid") in d and not d[prev["oid"]].get("used"):
                    d[prev["oid"]].update(used=True, act="replaced", used_at=int(now))
                d.setdefault("_msgs", {})[host] = dict(prev, oid=oid, ts=int(now))
                d[oid]["message_id"] = prev["mid"]
            return oid
        with Offers(offers_path) as d:   # не вышло (сообщение удалено и т.п.) — новое
            d.pop(oid, None)
            old = d.get(prev.get("oid"))
            if old and not old.get("used"):
                old.update(used=True, act="replaced", used_at=int(now))
    oid = send_offer(host, kind, ips, text, tg=tg, chat=chat, offers_path=offers_path, now=now, clients=clients,
                     extra={"peak": peak or {}})
    if oid:
        with Offers(offers_path) as d:
            d.setdefault("_msgs", {})[host] = {"mid": d[oid].get("message_id"), "oid": oid, "first": int(now), "ts": int(now)}
    return oid


def send_offer(host, kind, ips, text, tg=tg_call, chat=None, offers_path=OFFERS_FILE, now=None, clients=None, extra=None):
    """Предложение с кнопками владельцу. -> id или None (не отправилось). clients — кто из ips наш клиент."""
    clients = [a for a in (clients or []) if a in ips]
    oid = new_offer(host, kind, ips, now=now, offers_path=offers_path, clients=clients, extra=extra)
    r = tg("sendMessage", {"chat_id": chat or owner_chat(), "text": text + "\n\n<i>Кнопки действуют 12 часов.</i>",
                           "parse_mode": "HTML", "disable_web_page_preview": True,
                           "reply_markup": keyboard(oid, kind, host, len(ips), len(clients))})
    if not (r or {}).get("ok"):
        return None
    with Offers(offers_path) as d:
        if oid in d:
            d[oid]["message_id"] = r["result"]["message_id"]
    return oid


# ---------- выполнение на сервере ----------
def hosts():
    try:
        with open(os.path.join(ETC, "ddos.json"), encoding="utf-8") as f:
            entries = json.load(f)["hosts"]
        if not isinstance(entries, list) or not entries:
            return {}
        result, names = {}, set()
        for h in entries:
            if not isinstance(h, dict) or not isinstance(h.get("host"), str) or not h["host"].strip():
                return {}
            name = h.get("name")
            if not isinstance(name, str) or not name.strip() or name.strip() != name or name.casefold() in names:
                return {}
            result[name] = h
            names.add(name.casefold())
        return result
    except (OSError, ValueError, KeyError, TypeError):
        return {}


POLICY_DIR = "/etc/storozh-ip"
ROUTE_STATE = "/var/lib/storozh-ip/state.json"


def _routing_file(path):
    import stat
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or meta.st_mode & 0o022 or meta.st_size > 1048576):
            raise ValueError("untrusted route metadata")
        return json.loads(f.read(1048577))


def _scan_command(host, h, args, original):
    """Only the monitoring calls may follow an independently verified move."""
    import ipaddress
    if not args or args[0] not in ("scan-clients", "clients", "scanners-load", "allow-sync"):
        return original
    try:
        policy = _routing_file(os.path.join(POLICY_DIR, "policy.json"))
    except FileNotFoundError:
        return original  # Optional DNS watcher not installed.
    matches = [(d, p) for d, p in policy.items() if p["name"] == host and p["mode"] == "auto"]
    if not matches:
        return original
    if len(matches) != 1:
        raise ValueError("ambiguous policy")
    (domain, policy), = matches
    tag = policy["tag"]
    port = policy["port"]
    if (not re.fullmatch(r"[a-z][a-z0-9_-]{0,40}", tag) or tag == "monitor"
            or policy["base"] != h["host"] or port != h.get("port", 22)
            or type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("inventory mismatch")
    state = _routing_file(ROUTE_STATE)
    target = state["routes"].get(domain, policy["base"])
    age = time.time() - state["last_run"]
    ip = ipaddress.IPv4Address(target)
    if (str(ip) != target or not ip.is_global or ip.is_multicast or ip.is_reserved
            or not -15 <= age <= 900 or state.get("locked") or domain in state["pending"]
            or domain in state.get("warnings", {}) or state["answers"].get(domain) != target
            or list(state["answers"].values()).count(target) != 1):
        raise ValueError("route not confirmed")
    if target == policy["base"]:
        return original
    if args[0] == "allow-sync":
        raise ValueError("trust requires separate review")
    opts = ["BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "ForwardAgent=no",
            "ClearAllForwardings=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
            "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile=" + os.path.join(POLICY_DIR, "pins"),
            "HostKeyAlias=node-" + tag, "HostKeyAlgorithms=ssh-ed25519", "VerifyHostKeyDNS=no",
            "PasswordAuthentication=no", "ConnectTimeout=12", "ConnectionAttempts=1"]
    return (["/usr/bin/ssh", "-T", "-F", "/dev/null", "-i", KEY, "-p", str(port)]
            + [part for opt in opts for part in ("-o", opt)]
            + ["root@" + target] + [str(a) for a in args])


def run_ctl(host, args, hs=None, inp=None):
    """shield-ctl на сервере (через ключ щита). inp — на stdin (список сканеров). -> dict ответа или {"ok": False, …}."""
    h = (hs or hosts()).get(host)
    if not h:
        return {"ok": False, "error": "нет такого сервера в ddos.json"}
    cmd = ["ssh", "-i", KEY, "-p", str(h.get("port", 22)), "-o", "BatchMode=yes", "-o", "ConnectTimeout=12",
           "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + KNOWN, "root@" + h["host"]] + [str(a) for a in args]
    try:
        try:
            cmd = _scan_command(host, h, args, cmd)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return {"ok": False, "error": "маршрут не подтверждён или нужна отдельная сверка доверия"}
        r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=120 if inp else 60)
        return json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {"ok": False, "error": "нет ответа (код %d)" % r.returncode}
    except (subprocess.TimeoutExpired, ValueError, OSError, IndexError) as e:
        return {"ok": False, "error": "сервер не ответил: %s" % str(e)[:100]}


def lookup_clients(ips, hs=None, run=None):
    """Спросить все серверы со щитом, кто из адресов — наш клиент. -> {адрес: {user, last, n, node}} (самое свежее)."""
    run = run or run_ctl
    hs = hs or hosts()
    out, th, lock, answered = {}, [], threading.Lock(), []

    def ask(name):
        try:
            r = run(name, ["clients"] + list(ips), hs)
            data = r.get("clients")
            if r.get("ok") is not True or r.get("coverage") != "ok" or not isinstance(data, dict):
                return
            with lock:
                for a, v in data.items():
                    if a not in ips or not isinstance(v, dict) or type(v.get("last")) is not int:
                        return
                    if a not in out or v["last"] > out[a]["last"]:
                        out[a] = dict(v, node=name)
                answered.append(name)
        except Exception:
            return
    deadline = time.monotonic() + 70
    for name in hs:
        t = threading.Thread(target=ask, args=(name,), daemon=True)
        t.start()
        th.append(t)
    for t in th:
        t.join(max(0, deadline - time.monotonic()))
    return out if hs and set(answered) == set(hs) else None


def result_text(host, act, res, now):
    if act == "na":
        if not res.get("ok"):
            return "⚠️ <b>Щит, %s:</b> %s" % (html.escape(host), html.escape(str(res.get("error"))))
        return ("✅ <b>%s:</b> понял, это не атака. Порог тревоги поднят до %.0f Мбит/с и %s пак/с до %s — такой трафик "
                "больше не тревожит; если будет сильнее — сообщу." % (html.escape(host), res["rx_bps"] / 1e6,
                                                                      cnt(res["rx_pps"]), msk(res["until"]).strftime("%d.%m")))
    what = ACTIONS[act][2]
    if not res.get("ok"):
        return "⚠️ <b>Щит, %s:</b> не вышло — %s" % (html.escape(host), html.escape(str(res.get("error"))))
    if act in ("b1", "b24", "b1a"):
        n = len(res.get("blocked") or [])
        word = "адрес" if n % 10 == 1 and n % 100 != 11 else "адреса" if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else "адресов"
        what = what.replace("заблокированы", "заблокирован") if word == "адрес" else what
        lines = ["✅ <b>Щит, %s:</b> %d %s %s, до %s МСК" % (html.escape(host), n, word, what,
                                                                  msk(res.get("until") or now).strftime("%d.%m %H:%M"))]
        if res.get("refused"):
            lines.append("Не тронуты: " + ", ".join("%s (%s)" % (html.escape(a), html.escape(w)) for a, w in res["refused"]))
        lines.append("Снять раньше — /unblock")
        return "\n".join(lines)
    if act == "on2":
        return ("✅ <b>Щит, %s:</b> %s — до %s МСК режется всё сверх порога с одного адреса; потом сам вернётся в "
                "наблюдение. Выключить раньше — /unblock" % (html.escape(host), what, msk(res.get("until") or now).strftime("%H:%M")))
    if act == "ua":
        return "✅ <b>Щит, %s:</b> %s (%d), щит в режиме наблюдения" % (html.escape(host), what, len(res.get("unblocked") or []))
    return "Щит, %s: %s" % (html.escape(host), what)


def attack_now(host, path=None):
    try:
        return (json.load(open(path or DDOS_STATE, encoding="utf-8")).get("hosts", {}).get(host) or {}).get("verdict") == "attack"
    except (OSError, ValueError):
        return False


def raise_threshold(host, peak, now, path=None):
    """«Это не атака»: порог сервера = пик ×1,5 на неделю (только вверх). -> что поставили или ошибка."""
    rx, pps = float(peak.get("rx_bps") or 0), float(peak.get("rx_pps") or 0)
    if rx <= 0 and pps <= 0:
        return {"ok": False, "error": "в сообщении нет пика трафика — порог не поднять"}
    path = path or OVERRIDES_FILE
    try:
        d = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    cur = d.get(host) or {}
    v = {"rx_bps": max(rx * 1.5, float(cur.get("rx_bps") or 0)), "rx_pps": max(pps * 1.5, float(cur.get("rx_pps") or 0)),
         "until": int(now + OVERRIDE_DAYS * 86400), "set": int(now)}
    d[host] = v
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(d, f)
    os.replace(path + ".tmp", path)
    return dict(v, ok=True)


def execute(offer, act, run=run_ctl):
    host, kind = offer["host"], ACTIONS[act][0]
    if kind == "confirm":
        return execute(dict(offer, kind=offer.get("for_kind", "block")), offer["act"], run)
    if kind == "block":
        hs = hosts()
        matches = lookup_clients(offer.get("ips") or [], hs, run) if host in hs else None
        if matches is None:
            return {"ok": False, "error": "Нет полной свежей сверки клиентов, блокировка отменена"}
        ips = [a for a in offer.get("ips") or [] if a not in (offer.get("clients") or []) and a not in matches]
        if not ips:
            return {"ok": False, "error": "чужих адресов нет — все подозрительные наши клиенты"}
        return run(host, ["block", ACTIONS[act][1]] + ips, hs)
    if kind == "block_all":
        return {"ok": False, "error": "Блокировка клиентов отключена"}
    if kind == "on":
        return run(host, ["mode", "on", ACTIONS[act][1]])
    if kind == "unblock":
        r1 = run(host, ["unblock", "all"])
        r2 = run(host, ["mode", "watch"])
        return r1 if not r1.get("ok") else r2 if not r2.get("ok") else r1
    return {"ok": True}


# ---------- обработка обновлений ----------
def mode_text(s):
    """Режим щита словами. until=0 при on — срока нет (ядро режет, а state об этом не знает): не «до 03:00»."""
    if s.get("mode") != "on":
        return "наблюдение"
    until = int(s.get("until") or 0)
    return "включён до %s" % msk(until).strftime("%H:%M") if until > 0 else "включён, срок неизвестен"


def warn_lines(s):
    """Предупреждения щита (status.warn) и таймер tick, если он не active. -> строки под строкой сервера."""
    warn = [str(w) for w in (s.get("warn") if isinstance(s.get("warn"), list) else [])]
    out = ["   ⚠️ " + html.escape(w[:200]) for w in warn[:5]]
    tick = s.get("tick")
    if tick and tick != "active" and not any("таймер" in w for w in warn):
        out.append("   ⚠️ таймер снятия режима (tick): " + html.escape(str(tick)[:20]))
    return out


def status_text(statuses, now):
    lines = ["🛡 <b>Щит: состояние</b> (%s МСК)" % msk(now).strftime("%d.%m %H:%M")]
    for host, s in sorted(statuses.items()):
        if not s.get("ok"):
            lines.append("• %s — %s" % (html.escape(host), "щит не стоит" if s.get("loaded") is False else
                                        "не ответил: " + html.escape(str(s.get("error"))[:80])))
            continue
        part = "• <b>%s</b> — %s" % (html.escape(host), mode_text(s))
        if s.get("blocked"):
            part += " · заблокировано %d" % len(s["blocked"])
        if s.get("suspects"):
            part += " · подозрительных %d (больше всех %s — %s лишних)" % (
                s.get("suspects_total", len(s["suspects"])), html.escape(s["suspects"][0][0]), cnt(s["suspects"][0][1]))
        lines.append(part)
        lines += warn_lines(s)
    return "\n".join(lines)


def all_status(hs=None, run=run_ctl):
    hs = hs or hosts()
    out, th = {}, []
    for name in hs:
        t = threading.Thread(target=lambda n=name: out.__setitem__(n, run(n, ["status"], hs)))
        t.start()
        th.append(t)
    for t in th:
        t.join(70)
    return out


def handle(upd, chat, tg=tg_call, run=run_ctl, status=all_status, now=None, offers_path=OFFERS_FILE, dv_run=None):
    """Одно обновление Telegram. -> что сделано (строка для журнала) или None. dv_run — исполнитель кнопок
    устройств (watch-devices-act на панели; None — devicebot.run_act)."""
    now = now or time.time()
    cq = upd.get("callback_query")
    if cq:
        frm = str((cq.get("from") or {}).get("id"))
        cchat = str(((cq.get("message") or {}).get("chat") or {}).get("id"))
        parts = str(cq.get("data") or "").split(":")
        if frm != chat or cchat != chat:
            tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Нет доступа"})
            return "кнопка от чужого (%s) — отказ" % frm
        if parts and parts[0] == "cf":
            try:
                import dns_confirm
            except ImportError:
                tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Модуль DNS отключён"})
                return "DNS offline"
            return dns_confirm.callback(cq, chat, tg, now)
        if parts and parts[0] == "tz":
            import tg_reports
            return tg_reports.callback(cq, chat, tg, now)
        if parts and parts[0] == "dv":   # кнопки к превышению лимита устройств (devicebot, предлагает devicewatch)
            import devicebot
            return devicebot.handle_cb(cq, parts, chat, tg=tg, now=now, offers_path=offers_path, run=dv_run)
        if parts and parts[0] == "w28":
            try:
                import watch_cards
                watch_cards.handle(cq,chat,tg,now)
                return "Сторож · просмотр и отметки"
            except Exception:
                return "Сторож · карточка недоступна"
        if parts and parts[0] == "ev":
            try:
                from observe_buttons import handle_event
                return handle_event(cq, chat, tg, now)
            except Exception:
                return "Центр событий недоступен"
        if parts and parts[0] == "tl":   # разметка торрентов (torrentwatch): только запись метки, никаких действий
            try:
                import torrentwatch
            except ModuleNotFoundError as exc:
                if exc.name != "torrentwatch":
                    raise
                tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Модуль не установлен"})
                return "разметка недоступна"
            return torrentwatch.handle_cb(cq, parts, chat, tg=tg, now=now, offers_path=offers_path)
        if len(parts) != 3 or parts[0] != "sh" or parts[2] not in ACTIONS:
            tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Не понимаю кнопку"})
            return "непонятная кнопка"
        oid, act = parts[1], parts[2]
        mid = (cq.get("message") or {}).get("message_id")
        with Offers(offers_path) as d:
            o = d.get(oid) if not oid.startswith("_") else None
            bad = ("кнопка не найдена" if not o else
                   "это сообщение уже обновлено — нажмите кнопку в новом" if o.get("act") == "replaced" else
                   "уже выполнено" if o.get("used") else
                   "кнопка устарела (больше 12 часов)" if now - o.get("created", 0) > OFFER_TTL else
                   "эта кнопка не для этого предложения" if act not in ALLOWED.get(o.get("kind"), set()) else "")
            if not bad and (type(mid) is not int or mid <= 0 or mid != o.get("message_id")):
                return "кнопка другого сообщения отклонена"
            if not bad:
                o["used"], o["act_done"], o["used_at"] = True, act, int(now)
                o = dict(o)
        if bad:
            tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": bad, "show_alert": True})
            if mid:
                tg("editMessageReplyMarkup", {"chat_id": chat, "message_id": mid, "reply_markup": {"inline_keyboard": []}})
            return "кнопка %s: %s" % (act, bad)
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Выполняю…" if act != "no" else "Хорошо"})
        if mid:
            tg("editMessageReplyMarkup", {"chat_id": chat, "message_id": mid, "reply_markup": {"inline_keyboard": []}})
        if act in ("b1", "b24", "b1a") and now - o.get("created", now) > RECHECK_AFTER:
            st = run(o["host"], ["status"])
            noisy = {a for a, _ in (st.get("suspects") or [])} if st.get("ok") else set(o["ips"])
            if not (noisy & set(o["ips"])) and not attack_now(o["host"]):
                cid = new_offer(o["host"], "confirm", o["ips"], now=now, offers_path=offers_path, clients=o.get("clients"),
                                extra={"act": act, "for_kind": o.get("kind"), "peak": o.get("peak") or {}})
                reply = tg("sendMessage", {"chat_id": chat, "parse_mode": "HTML", "reply_to_message_id": mid,
                                   "text": "⏳ <b>%s:</b> предложение от %s МСК — эти адреса сейчас уже не шумят, атаки на сервере нет. "
                                           "Всё равно заблокировать?" % (html.escape(o["host"]), msk(o["created"]).strftime("%H:%M")),
                                   "reply_markup": keyboard(cid, "confirm")})
                with Offers(offers_path) as d:
                    if cid in d and (reply or {}).get("ok"):
                        d[cid]["message_id"] = reply["result"]["message_id"]
                    else:
                        d.pop(cid, None)
                return "кнопка %s %s: перепроверка — уже тихо, спросила подтверждение" % (act, o["host"])
        if act == "na":
            res = raise_threshold(o["host"], o.get("peak") or {}, now)
        else:
            base = None
            eff = o.get("act") if act == "y" else act
            if eff in ("b1", "b24", "b1a"):
                st0 = run(o["host"], ["status"])
                base = (st0.get("counters") or {}).get("dropped_blocked", 0) if st0.get("ok") else None
            res = execute(o, act, run)
            if res.get("ok") and eff in ("b1", "b24", "b1a") and res.get("blocked"):
                with Offers(offers_path) as d:
                    d.setdefault("_follow", []).append({"host": o["host"], "at": int(now + FOLLOWUP_AFTER), "base": base,
                                                        "n": len(res["blocked"]), "mid": mid, "ts": int(now)})
            act = eff if act == "y" else act
        tg("sendMessage", {"chat_id": chat, "text": result_text(o["host"], act, res, now), "parse_mode": "HTML",
                           "reply_to_message_id": mid} if mid else
           {"chat_id": chat, "text": result_text(o["host"], act, res, now), "parse_mode": "HTML"})
        return "кнопка %s %s: %s" % (act, o["host"], "ok" if res.get("ok") else res.get("error"))
    msg = upd.get("message") or {}
    if str((msg.get("chat") or {}).get("id")) != chat or str((msg.get("from") or {}).get("id")) != chat:
        return None
    text = (msg.get("text") or "").strip().split("@")[0]
    if text == "/shield":
        tg("sendMessage", {"chat_id": chat, "text": status_text(status(), now), "parse_mode": "HTML"})
        return "/shield"
    if text == "/unblock":
        st = status()
        targets = [h for h, s in st.items() if s.get("ok") and (s.get("blocked") or s.get("mode") == "on")]
        if not targets:
            tg("sendMessage", {"chat_id": chat, "text": "🛡 Блокировок нет, щит везде в режиме наблюдения."})
        for h in targets:
            s = st[h]
            send_offer(h, "unblock", [], "🔓 <b>%s</b>: заблокировано %d%s. Снять всё и вернуть щит в наблюдение?" % (
                html.escape(h), len(s.get("blocked") or []), ", щит включён" if s.get("mode") == "on" else ""),
                tg=tg, chat=chat, offers_path=offers_path, now=now)
        return "/unblock: %d" % len(targets)
    return None


def process_followups(chat, tg=tg_call, run=run_ctl, now=None, offers_path=OFFERS_FILE, state_path=None):
    """Итоги блокировок, которым пора (через 10 минут): сколько отрезано и идёт ли атака. -> сколько отправлено."""
    now = now or time.time()
    with Offers(offers_path) as d:
        due = [f for f in d.get("_follow", []) if f["at"] <= now]
        d["_follow"] = [f for f in d.get("_follow", []) if f["at"] > now]
    for f in due:
        st = run(f["host"], ["status"])
        if st.get("ok") and f.get("base") is not None:
            cut = max(int((st.get("counters") or {}).get("dropped_blocked", 0)) - int(f["base"]), 0)
            part = "отрезано %s пакетов от %d адресов" % (cnt(cut), f["n"])
        else:
            part = "сколько отрезано — сервер не ответил"
        tail = ("атака на сервере ещё идёт — можно включить щит на 2 ч (/shield)" if attack_now(f["host"], state_path)
                else "атаки на сервере сейчас нет")
        tg("sendMessage", dict({"chat_id": chat, "parse_mode": "HTML",
                                "text": "📋 <b>Итог блокировки, %s</b> (через 10 минут): %s; %s." % (html.escape(f["host"]), part, tail)},
                               **({"reply_to_message_id": f["mid"]} if f.get("mid") else {})))
    return len(due)


def conflict_step(st, r, now):
    """Учёт ответа getUpdates: 409 «terminated by other getUpdates request» подряд дольше CONFLICT_ALERT_AFTER —
    кто-то ещё забирает обновления этого бота (кнопки не доходят). -> текст сообщения владельцу или None."""
    if (r or {}).get("error_code") == 409:
        st.setdefault("since", now)
        if now - st["since"] >= CONFLICT_ALERT_AFTER and ("alerted" not in st or now - st["alerted"] >= CONFLICT_ALERT_EVERY):
            st["alerted"] = now
            return ("⚠️ <b>Кнопки щита могут не срабатывать</b>\n\nTelegram отвечает: этим ботом опрашивает ещё кто-то "
                    "(«terminated by other getUpdates request») — уже %d мин. Нажатия уходят туда, а не сторожу.\n"
                    "Что сделать: найти и остановить вторую копию (старый сервер сторожа?) или выпустить новый токен бота "
                    "в @BotFather (/revoke) и вписать его сторожу." % ((now - st["since"]) // 60))
    elif (r or {}).get("ok"):
        if "alerted" in st:
            st.clear()
            return "🟢 <b>Кнопки щита снова доходят</b> — второй опрос бота прекратился."
        st.clear()
    return None


def main(argv):
    probe = _probe()
    chat = owner_chat()
    if "--status" in argv:
        print(status_text(all_status(), time.time()))
        return 0
    if not chat:
        print("нет BW_TG_CHAT")
        return 1
    try:
        offset = json.load(open(BOT_STATE)).get("offset", 0)
    except (OSError, ValueError):
        offset = 0
    tg_call("setMyCommands", {"commands": [{"command": "shield", "description": "Щит: что заблокировано"},
                                           {"command": "unblock", "description": "Щит: снять блокировки"}]})
    conflict = {}
    while True:
        r = tg_call("getUpdates", {"offset": offset, "timeout": 50, "allowed_updates": ["message", "callback_query"]},
                    timeout=60)
        note = conflict_step(conflict, r, time.time())
        if note:
            probe.log("shield: " + re.sub(r"<[^>]+>", "", note.split("\n", 1)[0]))
            probe.tg_send(note)
        if not (r or {}).get("ok"):
            time.sleep(10)
            continue
        for upd in r.get("result", []):
            offset = max(offset, upd["update_id"] + 1)
            try:
                what = handle(upd, chat)
            except Exception as e:  # служба не должна падать от одного кривого обновления
                what = "ошибка: %s" % str(e)[:200]
            if what:
                probe.log("shield: " + what)
        with open(BOT_STATE + ".tmp", "w") as f:
            json.dump({"offset": offset, "reports_at": int(time.time())}, f)
        os.replace(BOT_STATE + ".tmp", BOT_STATE)
        try:
            n = process_followups(chat)
            if n:
                probe.log("shield: итогов блокировки отправлено %d" % n)
        except Exception as e:  # итог не должен ронять службу
            probe.log("shield: итог блокировки — ошибка %s" % str(e)[:200])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
