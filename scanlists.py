#!/usr/bin/env python3
"""channel-watch: единый список сканеров (в первую очередь сканеров РКН) для щита на всех серверах: пять внешних
списков и свой «по поведению».

Раз в сутки (таймер channel-watch-scanlists) на сервере сторожа:
  1. скачивает 5 списков (LISTS): antiscanner, government_networks, skipa из shadow-netlab/traffic-guard-lists, госорганы
     C24Be и AntiScanner sngvy; плюс свой список «по поведению» (behavscan.py пишет behavior.list рядом);
  2. проверяет каждый: разобрался, не пустой, не уменьшился больше чем на SHRINK_MAX и не вырос больше чем в GROW_MAX
     раза (по числу сетей или адресов) против прошлой удачной копии — иначе берётся прошлая копия (и приходит сообщение);
     сети шире MIN_PREFIX отбрасываются;
  3. добавляет свои сети (/etc/channel-watch/scanners-extra.txt), вырезает исключения (scanners-exclude.txt), ваши адреса
     (owner.txt), все наши серверы и NEVER_LIST (Telegram, Cloudflare, GitHub, ip-api, публичные DNS); склеенное шире
     MIN_PREFIX дробит обратно (щит шире не принимает); итог больше ADDR4_MAX адресов IPv4, ADDR6_MAX сетей /32 IPv6
     или ADDR6_NETS_MAX сетей IPv6 (behavior.list — по /64 на адрес) не рассылает;
  4. рассылает итог на все серверы щита (ключ щита, команда scanners-load) и спрашивает, кто из наших клиентов попал в
     список (scan-clients) — это строка в отчёте сторожа, решение за вами; щитам, принявшим список, тем же
     проходом — свои адреса (allow-sync: ваши адреса из owner.txt, ddos.json и свой адрес — то, что установщик щита и
     так кладёт в allow; ноды и точки — нет: адрес выхода ноды — трафик клиентов VPN; старый щит команды не знает —
     пометка);
  5. пишет итог в /var/lib/channel-watch/scanners/summary.json (для отчёта 3 раза в день).
Сообщение — только когда что-то не так (список не скачался, резко уменьшился или вырос, сервер не принял или
отверг часть сетей) или в списке появились новые наши клиенты.
Если итог не рассылается (больше ADDR4_MAX, ADDR6_MAX или ADDR6_NETS_MAX, пустой), summary.json всё равно пишется с заметкой и вам
уходит сообщение; щиты остаются на прошлом списке, копии списков «прошлыми» не сохраняются.
Запуск: scanlists.py [--dry] [--only ИМЯ] [--accept СПИСОК:SHA256]
  --dry — скачать и проверить, никуда не слать; --only — один сервер; --accept — принять сохранённую копию по SHA-256 вопреки
  «резко вырос» или «резко уменьшился» (можно несколько раз).
"""
import datetime as dt
import hashlib
import tempfile
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

# Списки качаются и через SOCKS-порты каналов сторожа (маршруты probe.tg_routes): там логин и пароль из socks.auth
# идут конфигом curl на stdin (proxy_cfg). Метка для build_channels.py --socks-auth: этот модуль пароль умеет.
SOCKS_AUTH_READY = True

ETC = "/etc/channel-watch"
DIR = "/var/lib/channel-watch/scanners"
BASE = "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/"
LISTS = {"antiscanner": "сканеры", "government_networks": "государственные сети", "skipa": "СКИПА (РКН)",
         "c24be_gov": "госорганы РФ (C24Be)", "antiscanner_sngvy": "сканеры и парсеры подписок (AntiScanner)"}
# списки не из shadow-netlab — свой адрес (C24Be/AS_Network_List, BSD-2, обновляется ежедневно; IPv4 и IPv6).
URLS = {"c24be_gov": "https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists/blacklist.txt",
        # sngvy/AntiScanner: ГРЧЦ/CyberOK, ЕСПД, Censys, Shodan, Netlas, «парсеры подписок» и др. (точечные сети)
        "antiscanner_sngvy": "https://gist.githubusercontent.com/sngvy/07cee7ac810c9d222fbebddff8c1d1b8/raw/blacklist.txt"}


# свой список «по поведению» (behavscan.py: кто стучался в закрытые порты наших серверов) — не скачивается, лежит рядом
BEHAVIOR = "behavior"
LOCAL_NAMES = {BEHAVIOR: "по поведению на наших серверах"}


def list_url(name):
    return URLS.get(name) or BASE + name + ".list"
SHRINK_MAX = 0.3
GROW_MAX = 1.5         # вырос больше чем в 1,5 раза (сетей или адресов) — подозрительно, берём прошлую копию
GROW_ADD = {4: 65536, 6: 2 ** 96}   # рост по адресам считаем, только если прибавилось больше /16 IPv4 или /32 IPv6
MIN_PREFIX = {4: 16, 6: 32}   # IPv6 шире /32 — это уже выделение целого оператора
ADDR4_MAX = 2000000    # предел адресов IPv4 в итоге: 22.11 по пяти спискам ~691 тыс., предел с запасом в ~3 раза
ADDR6_MAX = 40         # предел IPv6 в итоге, в сетях /32: 23.11 по пяти спискам ~14 /32 (250 сетей), запас ~3 раза
ADDR6_NETS_MAX = 10000   # предел числа сетей IPv6 в итоге: behavior.list даёт по /64 на адрес — охват мал, а записей
#                          в наборе щита много (23.11 по пяти спискам ~250 сетей IPv6)
ACCEPT = "python3 /opt/channel-watch/scanlists.py --accept %s"   # как принять «резко вырос» или «резко уменьшился»
# никогда не вносить: при «отбрасывать» иначе отрежем себе Telegram, Cloudflare, GitHub, ip-api и DNS
NEVER_LIST = [
    # Telegram
    "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
    "91.108.56.0/22", "95.161.64.0/20", "185.76.151.0/24",
    # Cloudflare (официальные диапазоны IPv4)
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    # GitHub
    "140.82.112.0/20", "185.199.108.0/22", "192.30.252.0/22", "143.55.64.0/20",
    # Telegram (ещё одна сеть из официального cidr.txt)
    "91.105.192.0/23",
    # ip-api
    "208.95.112.0/24",
    # публичные DNS
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32", "77.88.8.8/32",
    "77.88.8.1/32", "208.67.222.222/32", "208.67.220.220/32",
    # IPv6: Telegram
    "2001:67c:4e8::/48", "2001:b28:f23c::/48", "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2a0a:f280::/32",
    # IPv6: Cloudflare (официальные диапазоны)
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
    # IPv6: GitHub (2606:50c0::/32 — raw.githubusercontent.com, откуда качаются списки)
    "2a0a:a440::/29", "2606:50c0::/32",
    # IPv6: публичные DNS (Google, Cloudflare, Quad9, Яндекс, OpenDNS)
    "2001:4860:4860::8888/128", "2001:4860:4860::8844/128", "2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
    "2620:fe::fe/128", "2620:fe::9/128", "2a02:6b8::feed:0ff/128", "2a02:6b8:0:1::feed:0ff/128", "2620:119:35::35/128",
    "2620:119:53::53/128",
]


def never_networks():
    return [ipaddress.ip_network(x) for x in NEVER_LIST]


def owner_addrs():
    """Ваши адреса, которые никогда не должны попасть в список сканеров: /etc/channel-watch/owner.txt (адрес или сеть
    в строке, # — комментарий). Серверы из ddos.json добавляются сами."""
    try:
        lines = open(os.path.join(ETC, "owner.txt"), encoding="utf-8").read().splitlines()
    except OSError:
        return []
    return [x for x in (ln.split("#")[0].strip() for ln in lines) if x]


def parse(text, wide=False):
    """-> (список сетей, число мусорных строк). Слишком широкие — в мусор; wide=True — любой ширины (исключения)."""
    nets, bad = [], 0
    for ln in text.splitlines():
        x = ln.split("#")[0].strip()
        if not x:
            continue
        try:
            n = ipaddress.ip_network(x, strict=False)
        except ValueError:
            bad += 1
            continue
        if not wide and n.prefixlen < MIN_PREFIX[n.version]:
            bad += 1
            continue
        nets.append(n)
    return nets, bad


def proxy_cfg(proxy):
    """Конфиг curl для stdin (-K -) с логином и паролем SOCKS, если proxy — порт канала сторожа (127.0.0.1:2100x)
    и есть socks.auth; '' — пароль не нужен (напрямую, мост 10809, пароля ещё нет). Логин и пароль — не в argv."""
    if not proxy:
        return ""
    import netprobe  # лежит рядом (/opt/channel-watch); маршруты через каналы и так даёт probe, который его импортирует
    return netprobe.curl_proxy_cfg(proxy)


def fetch(name, routes=(None,)):
    url = list_url(name)
    for proxy in routes:
        cmd = ["curl", "-s", "-f", "-m", "40", url]
        cfg = proxy_cfg(proxy)
        if proxy:
            cmd[1:1] = ["-x", proxy] + (["-K", "-"] if cfg else [])
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=50,
                               **({"input": cfg} if cfg else {}))  # stdin — только когда есть пароль
        except (subprocess.TimeoutExpired, OSError):
            continue
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout
    return None


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def approval_command(name, text):
    return ACCEPT % (name + ":" + digest(text))


def approved_copies(argv, base, now):
    copies = {}
    for i, flag in enumerate(argv):
        if flag != "--accept":
            continue
        name, _, sha = (argv[i + 1] if i + 1 < len(argv) else "").partition(":")
        if name not in LISTS or name in copies or not re.fullmatch("[0-9a-f]{64}", sha):
            raise ValueError("ожидается --accept ИМЯ:SHA256 из последнего предупреждения")
        try:
            with open(os.path.join(base, name + ".pending.json"), encoding="utf-8") as file:
                record = json.load(file)
            text = record["text"]
            with open(os.path.join(base, name + ".list"), encoding="utf-8") as file:
                previous = file.read()
            if (not isinstance(text, str) or digest(text) != sha or record["name"] != name
                    or record["previous"] != digest(previous)
                    or not 0 <= now - record["ts"] <= 86400 or not parse(text)[0]):
                raise ValueError
        except (OSError, KeyError, TypeError, ValueError):
            raise ValueError(name + ": нет действующей копии с этим SHA-256, нужен новый замер") from None
        copies[name] = text
    return copies


def choose(name, text, prev_text, accept=False):
    """Новая копия или прошлая. -> (текст, сети, заметка или ''). accept=True (--accept) — ни рост, ни уменьшение не
    проверять (вы посмотрели и приняли копию)."""
    prev_nets = parse(prev_text)[0] if prev_text else []
    if text is None:
        return prev_text or "", prev_nets, "%s: не скачался — взята прошлая копия" % name if prev_text else "%s: не скачался, прошлой копии нет" % name
    nets, bad = parse(text)
    if not nets:
        return prev_text or "", prev_nets, "%s: пустой или не разобрался — взята прошлая копия" % name
    if prev_nets and not accept and len(nets) < (1 - SHRINK_MAX) * len(prev_nets):
        return prev_text, prev_nets, ("%s: резко уменьшился (%d → %d сетей) — взята прошлая копия; если уменьшение законное,"
                                      " принять: %s") % (name, len(prev_nets), len(nets), approval_command(name, text))
    if prev_nets and not accept:
        grew = len(nets) > GROW_MAX * len(prev_nets)
        for v in (4, 6):   # охват — по семействам, иначе IPv6 заслонит IPv4; мелкая добавка к маленькому списку —
            pv, nv = volume(prev_nets, v), volume(nets, v)   # не рост; семейства не было, а стало много — рост
            grew = grew or (nv - pv > GROW_ADD[v] and nv > GROW_MAX * pv)
        if grew:
            return prev_text, prev_nets, ("%s: резко вырос (%d → %d сетей, %d → %d адресов IPv4, %s → %s сетей /32 IPv6)"
                                          " — взята прошлая копия; если рост законный, принять: %s") % (
                name, len(prev_nets), len(nets), volume(prev_nets, 4), volume(nets, 4), v6_32(prev_nets), v6_32(nets),
                approval_command(name, text))
    return text, nets, ""


def volume(nets, v=4):
    """Сколько адресов в сетях семейства v (пересечения не вычитаются)."""
    return sum(n.num_addresses for n in nets if n.version == v)


def v6_32(nets):
    """Охват IPv6 в сетях /32 (для заметок и предела ADDR6_MAX), округлён до сотых."""
    return round(volume(nets, 6) / 2 ** 96, 2)


def _load_json(etc, name):
    try:
        return json.load(open(os.path.join(etc, name), encoding="utf-8"))
    except (OSError, ValueError):
        return []


def host_names(etc=None, load=None):
    """Хосты nodes.json (host) и vantage.json (хост из url) — адреса и имена как есть."""
    etc = etc or ETC
    load = load or (lambda name: _load_json(etc, name))
    names = []
    nodes, vantage = load("nodes.json"), load("vantage.json")
    for n in nodes if isinstance(nodes, list) else []:
        if isinstance(n, dict) and n.get("host"):
            names.append(str(n["host"]))
    for a in vantage if isinstance(vantage, list) else []:
        if isinstance(a, dict) and a.get("url"):
            try:
                h = urllib.parse.urlparse(str(a["url"])).hostname
            except ValueError:
                h = None
            if h:
                names.append(h)
    return names


def resolve_names(names, resolve=None, failed=None):
    """Адреса и имена -> сети (/32, /128 или как записано). Имена разрешаются в адреса (v4 и v6); что не разрешилось —
    молча пропускаем, имя добавляется в failed (счётчик в summary)."""
    resolve = resolve or socket.getaddrinfo
    out = []
    for h in dict.fromkeys(x for x in names if x):
        try:
            out.append(ipaddress.ip_network(h, strict=False))
            continue
        except ValueError:
            pass
        got = []
        try:
            for info in resolve(h, None):
                try:
                    got.append(ipaddress.ip_network(info[4][0].split("%")[0]))
                except (ValueError, IndexError, TypeError):
                    pass
        except (OSError, UnicodeError, ValueError):
            pass
        if not got and failed is not None:
            failed.append(h)
        out += got
    return list(dict.fromkeys(out))


def own_hosts(etc=None, resolve=None, load=None, failed=None):
    """Хосты nodes.json и vantage.json как сети (имена разрешены). Только чтение файлов и getaddrinfo."""
    return resolve_names(host_names(etc, load), resolve, failed)


def own_networks(hosts, etc=None, resolve=None, load=None, failed=None):
    """Свои: ваши адреса (owner.txt), серверы ddos.json, хосты nodes.json и vantage.json. Имена разрешаются в адреса,
    а не теряются; неразрешённые — в failed."""
    names = owner_addrs() + [str(h.get("host") or "") for h in hosts if isinstance(h, dict)] + host_names(etc, load)
    return resolve_names(names, resolve, failed)


def sync_networks(hosts, self_addrs=(), resolve=None):
    """Свои для allow-sync щита: ровно то, что установщик щита и так кладёт в allow, — ваши адреса (owner.txt),
    серверы ddos.json — и свой внешний адрес сторожа. Без хостов nodes.json и vantage.json: адрес выхода ноды — это
    трафик клиентов VPN, а свой в allow проходит мимо калитки и блокировок щита."""
    names = owner_addrs() + [str(h.get("host") or "") for h in hosts if isinstance(h, dict)] + [str(x) for x in self_addrs or []]
    return resolve_names(names, resolve)


def self_addresses(connect=None):
    """Свой внешний адрес (IPv4 и IPv6): адрес, с которого сторож выходит наружу (UDP connect пакетов не шлёт).
    Только глобальные адреса: за NAT частный адрес щитам не нужен. connect — подстановка для тестов."""
    def probe(fam, target):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            s.connect((target, 53))
            return s.getsockname()[0]
        finally:
            s.close()
    connect = connect or probe
    out = []
    for fam, target in ((socket.AF_INET, "1.1.1.1"), (getattr(socket, "AF_INET6", None), "2606:4700:4700::1111")):
        if fam is None:
            continue
        try:
            a = ipaddress.ip_address(str(connect(fam, target)).split("%")[0])
        except (OSError, ValueError):
            continue
        if a.is_global:
            out.append(str(a))
    return out


def allow_status(r, sent=True):
    """Ответ щита на allow-sync -> строка для summary. Старый щит не знает команды — пометка, а не ошибка прохода."""
    if not sent:
        return "не слали: щит не принял список сканеров"
    r = r if isinstance(r, dict) else {}
    if r.get("ok"):
        s = "ok, своих %s" % r.get("n", "?")
        if r.get("refused_total"):
            s += ", отвергнуто %s" % r["refused_total"]
        if r.get("unblocked"):
            s += ", сняты блокировки своих: %d" % len(r["unblocked"])
        if r.get("applied") is False:
            s += ", таблицы щита нет — подхватит при загрузке"
        return s
    err = str(r.get("error") or "нет ответа")
    if "команда не разрешена" in err or err.startswith("не понимаю"):
        return "старый щит: allow-sync не знает"
    return "ошибка: %s" % err[:80]


def combine(per_list, extra, exclude, own):
    """-> (итоговые сети, сколько вырезано своих/исключений/NEVER_LIST). Пересечения со своими вырезаются из сетей списка.
    Склеенное шире MIN_PREFIX дробится обратно: щит шире не принимает."""
    nets = [n for ns in per_list.values() for n in ns] + extra
    cut = 0
    out = []
    for v in (4, 6):
        res = list(ipaddress.collapse_addresses([n for n in nets if n.version == v]))
        for a in [x for x in own + exclude + never_networks() if x.version == v]:
            nxt = []
            for n in res:
                if n.overlaps(a):
                    cut += 1
                    if not a.supernet_of(n):
                        nxt += list(n.address_exclude(a))
                else:
                    nxt.append(n)
            res = nxt
        for n in ipaddress.collapse_addresses(res):
            out += list(n.subnets(new_prefix=MIN_PREFIX[v])) if n.prefixlen < MIN_PREFIX[v] else [n]
    return out, cut


PANEL_USERS = "panel_users.json"   # {"host", "port", "key", "known_hosts"} — сервер панели и ключ только для чтения


def panel_users(names, conf=None):
    """Данные клиентов из панели Remnawave (скрипт watch-user-info на сервере панели, ключ с command=):
    {username: {...}}. Нет настроек или панель не ответила — {} (в отчёте останется имя из журнала Xray)."""
    names = [n for n in dict.fromkeys(names) if n and re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", n)][:20]
    if conf is None:
        try:
            conf = json.load(open(os.path.join(ETC, PANEL_USERS), encoding="utf-8"))
        except (OSError, ValueError):
            return {}
    if not names or not conf.get("host"):
        return {}
    cmd = ["ssh", "-i", conf.get("key", os.path.join(ETC, "panel_users_ed25519")), "-p", str(conf.get("port", 22)),
           "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes",
           "-o", "UserKnownHostsFile=" + conf.get("known_hosts", os.path.join(ETC, "panel_known_hosts")),
           "root@" + conf["host"]] + names
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
        return {str(k): u for u in json.loads(r.stdout).get("users", []) for k in (u.get("username"), u.get("id")) if k}
    except (OSError, ValueError, subprocess.TimeoutExpired, AttributeError, TypeError):
        return {}


def _date(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone(dt.timedelta(hours=3))).strftime("%d.%m.%Y")


def client_text(addr, v, now=None):
    """Одна строка о нашем клиенте в списке сканеров: кто он (ник и имя в Telegram, ID), подписка, где и когда был."""
    now = now or time.time()
    info = v.get("info") or {}
    who = [str(info.get("username") or v.get("user") or "?")]
    if info.get("username") and str(v.get("user")) != str(info["username"]):
        who[0] += " (№%s)" % v.get("user")   # в журнале Xray клиент записан номером в панели
    desc = str(info.get("desc") or "")
    nick = re.search(r"@([A-Za-z0-9_]{3,32})", desc)
    name = re.sub(r"^\s*Bot user:\s*", "", desc)
    name = re.sub(r"@[A-Za-z0-9_]{3,32}", "", name).strip(" ,;·-")
    if nick:
        who.append("@" + nick.group(1))
    if name:
        who.append(name[:60])
    if info.get("tg"):
        who.append("TG %s" % info["tg"])
    parts = [" · ".join(who), "адрес %s" % addr, "список: %s" % (v.get("list") or "?")]
    if info:
        st = {"ACTIVE": "подписка активна", "DISABLED": "отключён", "LIMITED": "лимит трафика",
              "EXPIRED": "подписка истекла"}.get(info.get("status"), str(info.get("status") or ""))
        if info.get("expire"):
            st += (" до " if info["expire"] > now else " с ") + _date(info["expire"])
        parts.append(st)
        if info.get("node") or info.get("online"):
            parts.append("последний раз: " + ", ".join(x for x in (info.get("node"), _date(info["online"]) if info.get("online") else "") if x))
        if info.get("devices"):
            parts.append("устройств: %s" % info["devices"])
        if info.get("traffic_gb") is not None:
            parts.append("трафик за всё время: %s ГБ" % info["traffic_gb"])
        if info.get("ua"):
            parts.append("приложение: %s" % str(info["ua"]).split(" ")[0][:40])
    elif v.get("node"):
        parts.append("нода: %s" % v["node"])
    return "; ".join(parts)


def which_list(addr, per_list):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return ""
    names = [dict(LISTS, **LOCAL_NAMES).get(k, k) for k, ns in per_list.items() if any(a in n for n in ns if n.version == a.version)]
    return ", ".join(names) or "свои добавки"


def read(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return file.read()
    except OSError:
        return default


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".scan-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
            file.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def run(argv, fetcher=None, run_ctl=None, hosts=None, send=None, now=None, base=DIR, users=None, resolve=None,
        self_addrs=None, approved_sync=None, roster=None):
    """Сводка и рассылка баз. Список доверия сохраняется без отдельного approved_sync.
    Режим симуляции допускает пустую модель узлов. Реальная команда проверяет реестр до вызова run.
    """
    now = now or time.time()
    dry = "--dry" in argv
    accept = approved_copies(argv, base, now)
    notes, per_list, fresh, pending = [], {}, {}, {}
    for name in LISTS:
        try:
            with open(os.path.join(base, name + ".list"), encoding="utf-8") as file:
                prev = file.read()
        except FileNotFoundError:
            prev = ""
        # Approval is offline for list sources. Never mix an approved change with new downloads.
        incoming = accept.get(name, prev) if accept else fetcher(name)
        text, nets, note = choose(name, incoming, prev, accept=name in accept)
        if note:
            notes.append(note)
        if text and not note and (not accept or name in accept):
            fresh[name] = text
        if not accept and not dry:
            path = os.path.join(base, name + ".pending.json")
            if incoming and "--accept " in note:
                pending[name] = (set(parse(incoming)[0]), set(nets))
                write(path, json.dumps(dict(name=name, text=incoming, previous=digest(prev), ts=int(now))))
            elif os.path.exists(path):
                os.unlink(path)
        per_list[name] = nets
    behav = parse(read(os.path.join(base, BEHAVIOR + ".list")))[0]
    if behav:
        per_list[BEHAVIOR] = behav
    extra = parse(read(os.path.join(ETC, "scanners-extra.txt")))[0]
    exclude = parse(read(os.path.join(ETC, "scanners-exclude.txt")), wide=True)[0]
    unresolved = []
    own = own_networks((roster if roster is not None else hosts).values(), resolve=resolve, failed=unresolved)
    own += [n for n in resolve_names(list(self_addrs or []), resolve) if n not in own]
    for name, (new, old) in pending.items():
        trusted = own + exclude
        overlaps = sum(any(n.version == a.version and n.overlaps(a) for a in trusted) for n in new)
        notes.append("%s: добавлено %d, убрано %d, пересечений со своими и исключениями %d" %
                     (name, len(new - old), len(old - new), overlaps))
    final, cut = combine(per_list, extra, exclude, own)
    addrs4, addrs6 = volume(final, 4), v6_32(final)
    nets6 = sum(1 for n in final if n.version == 6)
    summary = {"ts": int(now), "nets": len(final), "addrs4": addrs4, "addrs6_32": addrs6,
               "per_list": {k: len(v) for k, v in per_list.items()}, "extra": len(extra), "cut": cut,
               "unresolved": len(unresolved), "notes": notes, "hosts": {}, "clients": {}, "allow_sync": {}}
    hold = []
    if unresolved:
        hold.append("Не подтверждены все адреса своих серверов. Список сохранён без изменений.")
    if addrs4 > ADDR4_MAX:
        hold.append("в итоге %d адресов IPv4, больше предела %d — не рассылаю" % (addrs4, ADDR4_MAX))
    if addrs6 > ADDR6_MAX:
        hold.append("в итоге IPv6 на %s сетей /32, больше предела %d — не рассылаю" % (addrs6, ADDR6_MAX))
    if nets6 > ADDR6_NETS_MAX:
        hold.append("в итоге %d сетей IPv6, больше предела %d — не рассылаю" % (nets6, ADDR6_NETS_MAX))
    if not final:
        hold.append("итоговый список пуст — не рассылаю")
    notes += hold
    if dry:
        return summary
    try:
        prev = json.loads(read(os.path.join(base, "summary.json"), "{}") or "{}")
    except ValueError:
        prev = {}
    prev = prev if isinstance(prev, dict) else {}
    names = dict(LISTS, **LOCAL_NAMES)
    head = html.escape("Сетей в списке: %d (%s, свои %d)" % (len(final), ", ".join(
        "%s %d" % (names.get(k, k), len(v)) for k, v in per_list.items()), len(extra)))
    unres_line = ("⚠️ Имён наших серверов не разрешилось: %d — их адреса из списка не вырезаны" % len(unresolved)
                  if unresolved else "")
    if hold:   # не рассылаем, но вы должны узнать: сводка для отчёта и сообщение
        summary["sent"] = False
        summary["clients"] = prev.get("clients") or {}   # щиты остались на прошлом списке — и клиенты в нём те же
        write(os.path.join(base, "summary.json"), json.dumps(summary, ensure_ascii=False))
        if send:
            send("\n".join(["🔎 <b>Сканеры: список не разослан</b>", head] + ["⚠️ " + html.escape(n) for n in notes]
                           + ([unres_line] if unres_line else []) + ["Щиты работают на прошлом списке."]))
        return summary
    for name, text in fresh.items():
        path = os.path.join(base, name + ".list")
        previous = read(path)
        if previous and previous != text:
            write(path + ".before", previous)
        write(path, text)
        if name in accept:
            os.unlink(os.path.join(base, name + ".pending.json"))
    body = "".join("%s\n" % n for n in final)
    # Shield collapses adjacent networks before writing the installed file.
    installed = (net for family in (4, 6)
                 for net in ipaddress.collapse_addresses(n for n in final if n.version == family))
    canonical = "".join("%s\n" % net for net in installed)
    summary["sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
    # Scanner delivery cannot authorize new trusted addresses. Keep the existing set
    # unless the caller supplied a complete, independently approved literal list.
    allow_body = ""
    if approved_sync:
        approved = {str(ipaddress.ip_network(x, strict=True)) for x in approved_sync}
        proposed = {str(n) for n in sync_networks(hosts.values(), self_addrs, resolve)}
        if proposed == approved:
            allow_body = "".join("%s\n" % n for n in sorted(approved))
        else:
            notes.append("Состав доверенных адресов не подтверждён. Прежний список сохранён.")
    res, sync, th = {}, {}, []

    def safe_call(h, command, **kwargs):
        try:
            answer = run_ctl(h, [command], **kwargs)
            if isinstance(answer, dict):
                return answer
        except Exception:
            pass
        return {"ok": False, "error": "нет подтверждения"}

    def push(h):
        r = safe_call(h, "scanners-load", inp=body)
        res[h] = r
        # тем же проходом — свои (allow-sync); щит, не принявший сканеры (недоступен), второй раз не ждём
        if (r or {}).get("ok") and allow_body:
            sync[h] = safe_call(h, "allow-sync", inp=allow_body)
    for h in hosts:
        t = threading.Thread(target=push, args=(h,))
        t.start()
        th.append(t)
    for t in th:
        t.join(240)
    for h in hosts:
        summary["allow_sync"][h] = allow_status(sync.get(h), sent=h in sync)
    for h in hosts:
        r = res.get(h) or {"error": "нет подтверждения"}
        if not r.get("ok"):
            summary["hosts"][h] = "ошибка: %s" % str(r.get("error"))[:80]
        elif r.get("refused_total"):   # принял, но часть сетей отверг (например, шире /16) — видно в сводке
            summary["hosts"][h] = "ok, отвергнуто %s" % r["refused_total"]
        else:
            summary["hosts"][h] = "ok"
    summary["client_checks"] = {}
    summary["client_counts"] = {}
    for h in hosts:
        r = safe_call(h, "scan-clients")
        ok = isinstance(r, dict) and r.get("ok") is True and isinstance(r.get("clients"), dict)
        status = r.get("coverage", "legacy") if ok else "unknown"
        if status not in ("legacy", "ok", "partial", "unavailable", "stale", "no_lists"):
            status = "unknown"
        if status == "ok":
            count = r.get("checked")
            if type(count) is int and len(r["clients"]) <= count <= 10**7:
                summary["client_counts"][h] = count
            else:
                status = "legacy"
        summary["client_checks"][h] = status
        if status not in ("legacy", "ok", "partial"):
            continue
        for a, v in r["clients"].items():
            try:
                ipaddress.ip_address(a)
                if not isinstance(v, dict) or type(v.get("last")) is not int:
                    raise ValueError()
            except (TypeError, ValueError):
                summary["client_checks"][h] = "partial"
                summary["client_counts"].pop(h, None)
                continue
            cur = summary["clients"].get(a)
            if not cur or v.get("last", 0) > cur.get("last", 0):
                summary["clients"][a] = dict(v, node=h, list=which_list(a, per_list))
    incomplete = sum(v != "ok" for v in summary["client_checks"].values())
    if incomplete:
        notes.append("Сверка IP клиентов неполная. Узлов с полной проверкой — %d из %d. Получение базы учитывается отдельно." % (len(hosts)-incomplete, len(hosts)))
    if users and summary["clients"]:   # кто это: ник, имя, подписка — из панели (если настроен доступ)
        info = users([v.get("user", "") for v in summary["clients"].values()]) or {}
        for v in summary["clients"].values():
            if v.get("user") in info:
                v["info"] = info[v["user"]]
    new_clients = [a for a in summary["clients"] if a not in (prev.get("clients") or {})]
    failed = [h for h, s in summary["hosts"].items() if not s.startswith("ok")]
    partial = [h for h, s in summary["hosts"].items() if s.startswith("ok") and s != "ok"]
    write(os.path.join(base, "summary.json"), json.dumps(summary, ensure_ascii=False))
    if send and (notes or failed or partial or new_clients):
        lines = ["🔎 <b>Сканеры: список обновлён с замечаниями</b>" if notes or failed or partial
                 else "🔎 <b>Сканеры: в списке наши клиенты</b>", head]
        lines += ["⚠️ " + html.escape(n) for n in notes]
        if unres_line:
            lines.append(unres_line)
        if failed:
            lines.append("⚠️ Не приняли список: " + ", ".join(
                "%s (%s)" % (html.escape(h), html.escape(summary["hosts"][h])) for h in failed))
        if partial:
            lines.append("⚠️ Приняли не всё: " + ", ".join(
                "%s (%s)" % (html.escape(h), html.escape(summary["hosts"][h])) for h in partial))
        if new_clients:
            lines.append("Совпадений клиентских IP с базой — %d. Совпадение не доказывает атаку." % len(new_clients))
            for a in new_clients[:10]:
                lines.append("• " + html.escape(client_text(a, summary["clients"][a], now)))
            lines.append("Оставить в списке или в исключения — решать вам (исключения: /etc/channel-watch/scanners-exclude.txt).")
        send("\n".join(lines))
    return summary


def main(argv):
    import argparse
    parser = argparse.ArgumentParser(description="Списки сканеров", allow_abbrev=False)
    parser.add_argument("--accept", action="append", metavar="NAME:SHA256")
    parser.add_argument("--only")
    parser.add_argument("--dry", action="store_true")
    args = parser.parse_args(argv)
    if any(arg.startswith(("--accept=", "--only=")) for arg in argv):
        parser.error("передайте значение отдельным аргументом")
    if args.accept and args.only:
        parser.error("нельзя менять общую копию только для одного сервера")
    if args.dry:
        return execute(argv)
    # Serialize manual approvals with the periodic systemd job on Linux.
    import fcntl
    os.makedirs(DIR, exist_ok=True)
    with open(os.path.join(DIR, ".sync.lock"), "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("уже идёт синхронизация")
        try:
            return execute(argv)
        except ValueError as exc:
            parser.error(str(exc))


def execute(argv):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import probe
    import shieldbot
    hs = roster = shieldbot.hosts()
    if not hs and "--dry" not in argv:
        raise ValueError("Нет проверенного списка получателей. Базы и ожидающие копии сохранены.")
    if "--only" in argv:   # первый прогон на одном сервере (остальные ещё без команды scanners-load)
        only = argv[argv.index("--only") + 1]
        if only not in hs:
            raise ValueError("неизвестный сервер --only")
        hs = {only: hs[only]}
    routes = [None] + [r for r in probe.tg_routes() if r]
    s = run(argv, fetcher=lambda n: fetch(n, routes), run_ctl=lambda h, a, inp=None: shieldbot.run_ctl(h, a, hs, inp),
            hosts=hs, roster=roster, send=None if "--dry" in argv else probe.tg_send, users=panel_users,
            self_addrs=[] if "--dry" in argv else self_addresses())
    print(json.dumps({k: v for k, v in s.items() if k != "clients"}, ensure_ascii=False))
    print("наших клиентов в списке:", len(s["clients"]))
    if "--dry" not in argv:
        probe.log("scanlists: сетей %d, серверов ok %d из %d, замечаний %d, клиентов в списке %d" % (
            s["nets"], sum(1 for v in s["hosts"].values() if v.startswith("ok")), len(s["hosts"]), len(s["notes"]), len(s["clients"])))
    if "--accept" in argv and (s.get("sent") is False or ("--dry" not in argv and set(s["hosts"]) != set(hs)) or
                              any(status != "ok" for status in s["hosts"].values())):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
