#!/usr/bin/env python3
"""node-beacon: маячок состояния ноды для сторожа каналов (запуск по таймеру раз в 10 минут, от root).

Пишет в файл (путь — первый аргумент) небольшой JSON: диск, память, ждёт ли сервер перезагрузки, версии ядра и Xray,
включён ли файрвол, сколько было неудачных входов по SSH за сутки и сколько пакетов отбил файрвол (счётчики с момента
загрузки правил — сторож сам считает разницу). Ничего не меняет на сервере и никуда не ходит: файл забирает сторож.
Секретов в файле нет.

С 22.11.2026 ещё:
  tune   — сетевой профиль (BBR, очередь fq, таблица соединений, MPTCP и его живые слушатели в сети хоста
           и в контейнерах со своей сетью, synflood): сторож пишет,
           если профиль слетел;
  dns    — свой резолвер Unbound (node_dns.sh): работает ли, на нём ли система, кэш, очередь, уходы на запасной;
           с 23.11 и режим «запасной на каждый запрос» (mode="per-query"): current — реальный путь запросов программ
           по /etc/resolv.conf, а не сервер systemd-resolved; nameservers, resolv_foreign, resolv_card, xray_resolv;
  knocks — кто за сутки стучался в закрытые порты (по журналу ufw, только SYN): адрес, сколько разных портов, сколько
           раз, стучался ли на 80/443/8443. Из этого сторож собирает свой список сканеров «по поведению».

С 06.12.2026 ещё раздел torrent (только там, где создали папку состояния
/var/lib/node-beacon-torrent): признаки торрента по журналу подключений Xray — по пользователю одни числа
(рой пиров, порты, UDP, метка TORRENT, обращения к серверам поиска пиров и трекерам), без адресов и имён сайтов.
С 07.12 (раздел v2) вместо номера пользователя — псевдоним HMAC с ключом /etc/node-beacon/torrent.key (без ключа
раздела с пользователями нет: reason no_key); ключ у каждой ноды свой (выведен из общего ключа сторожа по имени ноды),
псевдоним меняется раз в неделю. Его читает torrentwatch.py на сервере сторожа (у него общий ключ).
Весь маячок держится в 60 КБ (fit_beacon): сторож читает до 64 КБ.

Песочница юнита (beacon_install.sh) ставит ProtectHome=yes: на ноде, где docker настроен своим context в /root/.docker
(docker context use), docker CLI его не увидит, и поля xray и mptcp_listeners_ct будут None. Там ставить маячок с ключом
--home-ro (ProtectHome=read-only).
"""
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time


def proc(cmd, timeout=20):
    """(код возврата, stdout, stderr); не запустилась или не уложилась во время — (None, "", "")."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired):
        return None, "", ""


def run(cmd, timeout=20):
    return proc(cmd, timeout)[1]


def have(cmd):
    return shutil.which(cmd) is not None


def meminfo():
    info = {}
    for line in open("/proc/meminfo"):
        key, value = line.split(":", 1)
        info[key] = int(value.split()[0]) // 1024  # МБ
    return info


def packets(chain, pattern):
    """Сколько пакетов прошло по правилам цепочки, в строке которых есть pattern и действие DROP/REJECT."""
    total = 0
    for line in run(["iptables", "-L", chain, "-v", "-n", "-x"]).splitlines()[2:]:
        parts = line.split()
        if len(parts) > 2 and parts[2] in ("DROP", "REJECT") and pattern in line and parts[0].isdigit():
            total += int(parts[0])
    return total


def policy_drops():
    """Пакеты, которые не подошли ни под одно разрешающее правило: счётчик политики DROP цепочки INPUT."""
    first = run(["iptables", "-L", "INPUT", "-v", "-n", "-x"]).splitlines()[:1]
    m = re.search(r"policy DROP (\d+) packets", first[0]) if first else None
    return int(m.group(1)) if m else None


def sysctl(key):
    try:
        v = open("/proc/sys/" + key.replace(".", "/")).read().strip()
        return int(v) if v.lstrip("-").isdigit() else v
    except OSError:
        return None


PROC_MPTCP = "/proc/sys/net/mptcp"   # нет — ядро без MPTCP
SYS_MODULE = "/sys/module"
MODULES = "/lib/modules"


def mptcp_diag():
    """Есть ли в ядре mptcp_diag. Без него ss -M молча отдаёт пустой список с кодом 0 (ошибку ENOENT от netlink ss не
    печатает) — ложный ноль. Модуль сами не грузим: первый ss -M просит ядро подгрузить его само, поэтому проверять
    после ss. Модуль загружен — есть /sys/module/mptcp_diag; встроен в ядро — строка в modules.builtin."""
    if os.path.isdir(os.path.join(SYS_MODULE, "mptcp_diag")):
        return True
    try:
        with open(os.path.join(MODULES, os.uname().release, "modules.builtin")) as f:
            return any(ln.strip().endswith("/mptcp_diag.ko") for ln in f)
    except (OSError, AttributeError):
        return False


def is_root():
    geteuid = getattr(os, "geteuid", None)   # на Windows (тесты) его нет
    return geteuid is not None and geteuid() == 0


def ulp_mptcp(out):
    """Сколько слушателей в выводе ss -H -tlni помечены tcp-ulp-mptcp: строка сокета, под ней строка сведений
    (с отступом) — как awk в mptcp_ss из node_tune.sh."""
    n, sock = 0, False
    for ln in out.splitlines():
        if ln[:1] in (" ", "\t"):
            if sock and "tcp-ulp-mptcp" in ln:
                n += 1
            sock = False
        else:
            sock = bool(ln.strip())
    return n


def ss_mptcp(prefix=(), timeout=20):
    """Сколько сокетов слушают MPTCP (prefix — например, nsenter в сеть контейнера), как mptcp_ss в node_tune.sh.
    Основной способ — TCP-подпоток слушателя с пометкой tcp-ulp-mptcp (ss -H -tlni): её ядро показывает root и без
    модуля mptcp_diag (в Ubuntu он в linux-modules-extra, на облачных образах его нет). Пометок нет — запасной ss -H
    -lMn: без mptcp_diag он молча отдаёт пусто с кодом 0, поэтому его пусто верно только при mptcp_diag. None — ни тот,
    ни другой не дал надёжного ответа: таймаут, ss нет или ошибка, пусто не от root и без mptcp_diag."""
    rc, out, _ = proc(list(prefix) + ["ss", "-H", "-tlni"], timeout)
    if rc is None:
        return None   # ss не ответил вовремя (или его нет) — второй раз не ждём
    n = ulp_mptcp(out) if rc == 0 else 0
    if n:
        return n
    rc2, out2, err2 = proc(list(prefix) + ["ss", "-H", "-lMn"], timeout)
    m = len([ln for ln in out2.splitlines() if ln.strip()]) if rc2 == 0 else 0
    if m:
        return m
    if rc == 0 and is_root():
        return 0   # пометку ULP root видит всегда: пусто — слушателей нет
    if rc2 == 0 and not err2.strip() and mptcp_diag():
        return 0
    return None


def mptcp_listeners():
    """Сколько сокетов слушают MPTCP в сети хоста. sysctl 0 запрещает только новые: старые слушатели (Xray на Go 1.24+
    включает MPTCP сам) живут до перезапуска владельца. Считаем при любом net.mptcp.enabled. None — не узнать."""
    if not os.path.isdir(PROC_MPTCP):
        return None
    return ss_mptcp()


CT_MAX_S = 30   # на обход контейнеров не больше стольких секунд (юнит маячка ждёт 120)


def mptcp_listeners_ct():
    """MPTCP-слушатели в контейнерах со своей сетью (как node_tune.sh: docker ps → не host → nsenter -n и ss_mptcp; из
    сети хоста ss их не видит, а в их сети net.mptcp.enabled свой, обычно 1). {имя: N}, только ненулевые; None — docker
    нет или не узнать."""
    if not have("docker") or not os.path.isdir(PROC_MPTCP):
        return None
    rc, ids, _ = proc(["docker", "ps", "-q"], timeout=10)
    if rc != 0:
        return None
    ids = ids.split()
    if not ids:
        return {}
    if not have("nsenter"):
        return None
    _, info, _ = proc(["docker", "inspect", "-f", "{{.Name}} {{.HostConfig.NetworkMode}} {{.State.Pid}}"] + ids,
                      timeout=10)   # контейнер мог исчезнуть после ps — код не 0, остальные строки годятся
    out, start = {}, time.monotonic()
    for line in info.splitlines():
        f = line.split()
        if len(f) != 3 or f[1] == "host" or f[1].startswith("container:") or not f[2].isdigit() or f[2] == "0":
            continue
        if time.monotonic() - start > CT_MAX_S:
            break
        k = ss_mptcp(["nsenter", "-t", f[2], "-n"], timeout=5)
        if k:
            out[f[0].lstrip("/")[:64]] = k
    return out


def tune():
    """Сетевой профиль ноды как есть (node_tune.sh ставит: bbr, fq, conntrack 100000, mptcp 0, synack 2, fin 15)."""
    dev = (run(["ip", "-o", "route", "show", "default"]).split(" dev ") + [""])[1].split(" ")[0]
    q = run(["tc", "qdisc", "show", "dev", dev]) if dev else ""
    qdisc = "fq" if re.search(r"^qdisc fq ", q, re.M) else (q.split() + ["", "?"])[1] if q else None
    return {"cc": sysctl("net.ipv4.tcp_congestion_control"), "qdisc": qdisc,
            "conntrack_max": sysctl("net.netfilter.nf_conntrack_max"), "mptcp": sysctl("net.mptcp.enabled"),
            "synack": sysctl("net.ipv4.tcp_synack_retries"), "fin_timeout": sysctl("net.ipv4.tcp_fin_timeout"),
            "mptcp_listeners": mptcp_listeners(), "mptcp_listeners_ct": mptcp_listeners_ct()}


KNOCK_PORTS = {80, 443, 8443}   # стук сюда при закрытом порте — почти наверняка сканер (клиенты сюда не ходят мимо правил)
KNOCK_MAX = 400                 # не больше стольких адресов в файле (маячок читается целиком, до 64 КБ)
KNOCK_MAX6 = 100                # из них строк IPv6 (/64) не больше — чтобы IPv6 не вытеснил IPv4
LINE_MAX = 1024                 # строка iptables LOG короче; длиннее — чужое сообщение в журнале, не разбираем
UFW_TAG = "[UFW BLOCK] "
UFW_KEYS = ("SRC", "DST", "PROTO", "DPT", "RES", "URGP")   # поля строки iptables LOG, которые нужны (каждое — один раз)
NAT64 = ipaddress.ip_network("64:ff9b::/96")


def ufw_kernel(ln):
    """Строка ядра от ufw: «… kernel: … [UFW BLOCK] …». Остальное в журнале (logger, чужие службы) — не наше."""
    i = ln.find(UFW_TAG)
    return i > 0 and 0 <= ln.find(" kernel: ") < i


def ufw_syn(ln):
    """(адрес, порт назначения) из строки iptables LOG, если это TCP SYN без ACK; иначе None. Один проход по полям
    ключ=значение (split, без регулярки — время линейное и на поддельной строке). Флаги TCP — слова без «=» между
    RES=0x.. и URGP=; SYN-ACK — ответы на чужие запросы (отражение), не стук. Поле дважды — строка чужая, пропуск."""
    if len(ln) > LINE_MAX or not ufw_kernel(ln):
        return None
    f, flags, in_flags = {}, [], False
    for w in ln[ln.find(UFW_TAG) + len(UFW_TAG):].split():
        k, eq, v = w.partition("=")
        if not eq:
            if in_flags:
                flags.append(w)
            continue
        if k in UFW_KEYS:
            if k in f:
                return None
            f[k] = v
        if k == "RES":
            in_flags = True
        elif k == "URGP":
            break
    if "URGP" not in f or not f.get("RES", "").startswith("0x") or f.get("PROTO") != "TCP" or not f.get("SRC"):
        return None
    dpt = f.get("DPT", "")
    if not (dpt.isdigit() and len(dpt) <= 5) or "SYN" not in flags or "ACK" in flags:
        return None
    return f["SRC"], int(dpt)


def knock_ts(ln, now):
    """Время строки журнала: ISO (2026-11-22T00:00:05.009+00:00) или классическое «Nov 22 00:00:05» (местное, год текущий;
    1 января строки «Dec 31» из ufw.log.1 оказались бы в будущем — тогда год прошлый)."""
    try:
        if ln[:4].isdigit():
            return dt.datetime.fromisoformat(ln.split()[0]).timestamp()
        year = time.localtime(now).tm_year
        ts = time.mktime(time.strptime("%d %s" % (year, ln[:15]), "%Y %b %d %H:%M:%S"))
        if ts > now + 86400:
            ts = time.mktime(time.strptime("%d %s" % (year - 1, ln[:15]), "%Y %b %d %H:%M:%S"))
        return ts
    except (ValueError, IndexError, OverflowError):
        return None


def public_ip(s):
    """Адрес в коротком виде, если он публичный; частные, 100.64/10, 169.254/16, петля, мультикаст, мусор — None.
    ::ffff:a.b.c.d и 64:ff9b::a.b.c.d (NAT64) — это IPv4: приводим к нему и проверяем уже его."""
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    if a.version == 6:
        if a.ipv4_mapped:
            a = a.ipv4_mapped
        elif a in NAT64:
            a = ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)
    return str(a) if a.is_global and not a.is_multicast else None


def knock_key(ip):
    """IPv4 как есть, IPv6 — первый адрес его /64 (так же блокирует щит: адрес внутри /64 сканер меняет сам)."""
    if ":" not in ip:
        return ip
    return str(ipaddress.ip_network(ip + "/64", strict=False).network_address)


def knocks(lines, now, since=86400):
    """[[адрес, разных портов, стуков, 1 если стучался на 80/443/8443], …] — сначала самые подозрительные. IPv6 — строка на
    /64 (её первый адрес, порты и стуки всей /64 вместе), таких строк не больше KNOCK_MAX6."""
    src = {}
    for ln in lines:
        m = ufw_syn(ln)
        if m is None:
            continue
        ts = knock_ts(ln, now)
        if ts is None or now - ts > since:
            continue
        ip, port = public_ip(m[0]), m[1]
        if ip is None:
            continue
        v = src.setdefault(knock_key(ip), [set(), 0])
        v[0].add(port)
        v[1] += 1
    out = [[ip, len(p), n, int(bool(p & KNOCK_PORTS))] for ip, (p, n) in src.items()]
    out.sort(key=lambda r: (-r[3], -r[1], -r[2]))
    res, n6 = [], 0
    for r in out:
        if ":" in r[0]:
            if n6 >= KNOCK_MAX6:
                continue
            n6 += 1
        res.append(r)
        if len(res) >= KNOCK_MAX:
            break
    return res


UCONF = "/etc/unbound/unbound.conf.d/storozh.conf"
RESOLV = "/etc/resolv.conf"
DNS_BAK = "/root/node-dns-backup"            # dns.env и флаги таймера; под ProtectHome=yes маячку не видна
DNS_LOG = "/var/log/storozh-unbound.log"
RMARK = "# storozh-per-query: этим файлом управляет node_dns.sh"   # первая строка своего resolv.conf (как в node_dns.sh)
LOG_FRESH = 1800   # «Unbound не отвечает» таймер пишет каждый прогон (10 мин), пока не ответит: старше 30 мин — уже не так


def nameservers(text):
    return [ln.split()[1] for ln in text.splitlines() if ln.split()[:1] == ["nameserver"] and len(ln.split()) > 1]


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def unbound_answers(srv="127.0.0.1", timeout=2):
    """Отвечает ли Unbound на 127.0.0.1:53 (запрос localhost — своя зона Unbound, наружу не ходит). Как glibc с
    timeout:2: молчит или отказал (REFUSED, SERVFAIL) — программы уходят на запасной."""
    import random
    import socket
    import struct
    q = struct.pack(">HHHHHH", random.getrandbits(16), 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (srv, 53))
        r = s.recv(1500)
        return r[:2] == q[:2] and bool(r[2] & 0x80) and r[3] & 15 in (0, 3)
    except OSError:
        return False
    finally:
        s.close()


def pq_log_state(lines, now):
    """Что таймер в режиме per-query написал последним (когда /root маячку не виден): (Unbound не отвечает,
    адреса DNS карт за 127.0.0.1 или None)."""
    down, card = False, None
    for ln in lines:
        if "Unbound не отвечает (3 попытки)" in ln:
            try:
                down = now - dt.datetime.strptime(ln[:19], "%Y-%m-%dT%H:%M:%S").replace(
                    tzinfo=dt.timezone.utc).timestamp() <= LOG_FRESH
            except ValueError:
                down = False
        elif "вернула запросы на Unbound" in ln:
            down = False
        if "за 127.0.0.1 поставлены DNS карты " in ln:
            card = ln.split("поставлены DNS карты ", 1)[1].split(" (", 1)[0].split()
        elif "(DNS карты убраны)" in ln:
            card = None
    return down, card


def docker_resolv():
    """Первый nameserver в копии resolv.conf контейнера remnanode (её Docker пишет при старте контейнера; Xray в сети
    хоста ходит по ней, а не по /etc/resolv.conf хоста) и сеть контейнера. Без docker exec: путь — docker inspect,
    файл читается с диска. Нет контейнера — (None, None)."""
    code, out, _ = proc(["docker", "inspect", "-f", "{{.ResolvConfPath}}|{{.HostConfig.NetworkMode}}|{{.State.Running}}",
                         "remnanode"])
    if code != 0 or out.count("|") < 2:
        return None, None
    path, net, running = out.strip().split("|", 2)
    if running != "true":
        return None, None   # контейнер стоит — Xray не работает, его копия ни о чём не говорит
    text = read_text(path) if path else None
    ns = nameservers(text) if text is not None else []
    return (ns[0] if ns else None), (net or None)


def dns(now=None):
    """Свой резолвер Unbound (node_dns.sh): работает ли, на нём ли система, кэш, очередь, уходы на запасной. Нет — None.

    Режим «запасной на каждый запрос» (node_dns.sh install --per-query): программы идут не в systemd-resolved, а по
    /etc/resolv.conf (127.0.0.1 первым, за ним запасные) — current тогда реальный путь запросов: 127.0.0.1, пока Unbound
    отвечает; не отвечает (флаг таймера unbound-down, его строка в журнале или сам не ответил на запрос) — первый
    запасной. resolved — сервер systemd-resolved (для сведения: в этом режиме им почти никто не пользуется).
    resolv_foreign — /etc/resolv.conf не свой (подменили до прогона таймера); resolv_replaced_24h — сколько раз за сутки
    таймер находил его подменённым; resolv_card — за 127.0.0.1 стоят DNS карты (молчали Unbound и запасные);
    xray_resolv — первый nameserver в копии resolv.conf контейнера remnanode.
    Песочница маячка (ProtectHome=yes) прячет /root: dns.env и флаги не видны — режим тогда по метке файла, «Unbound
    не отвечает» и DNS карты — по журналу таймера; подменённый файл без метки там не отличить от обычного режима."""
    if not os.path.exists(UCONF):
        return None
    now = time.time() if now is None else now
    st = {}
    for line in run(["unbound-control", "stats_noreset"]).splitlines():
        k, _, v = line.partition("=")
        try:
            st[k] = float(v)
        except ValueError:
            pass
    conf = read_text(UCONF) or ""

    def size_mb(key, default):
        m = re.search(r"^\s*%s:\s*(\d+)([kmg]?)" % key, conf, re.M | re.I)
        if not m:
            return default
        return int(m.group(1)) * {"": 1 / 1048576, "k": 1 / 1024, "m": 1, "g": 1024}[m.group(2).lower()]

    m = re.search(r"Current DNS Server:\s*(\S+)", run(["resolvectl", "status"]))
    resolved = m.group(1) if m else None
    since = time.strftime("%Y-%m-%dT%H:%M", time.gmtime(now - 86400))
    log = read_text(DNS_LOG)
    lines = log.splitlines() if log is not None else []
    fb = sum(1 for ln in lines if ln[:16] >= since and "вернула" in ln)
    g = lambda k: int(st[k]) if k in st else None
    active = run(["systemctl", "is-active", "unbound"]).strip() == "active"
    out = {"active": active, "current": resolved,
           "queries": g("total.num.queries"), "hits": g("total.num.cachehits"), "exceeded": g("total.requestlist.exceeded"),
           "servfail": g("num.answer.rcode.SERVFAIL"), "uptime": g("time.up"),
           "rrset_mb": round(st.get("mem.cache.rrset", 0) / 1048576, 1), "rrset_max_mb": size_mb("rrset-cache-size", 4),
           "msg_mb": round(st.get("mem.cache.message", 0) / 1048576, 1), "msg_max_mb": size_mb("msg-cache-size", 4),
           "fallback_24h": fb}

    # режим: dns.env (PER_QUERY=yes), а если /root не виден (ProtectHome=yes) — метка первой строки /etc/resolv.conf
    bak = os.path.isdir(DNS_BAK) and os.access(DNS_BAK, os.R_OK | os.X_OK)
    env = read_text(os.path.join(DNS_BAK, "dns.env")) if bak else None
    pq_env = None if env is None else (re.search(r"^PER_QUERY=yes\s*$", env, re.M) is not None)
    rtext = read_text(RESOLV)
    ours = not os.path.islink(RESOLV) and rtext is not None and rtext.split("\n", 1)[0].rstrip("\r") == RMARK
    mode_file = (read_text("/etc/node-dns.mode") or "").strip() == "per-query"   # виден и из песочницы
    if pq_env is None and mode_file:
        pq_env = True
    if not (pq_env or (pq_env is None and ours)):
        return out   # обычный режим — поля как раньше
    # в этом режиме программы resolved не спрашивают: его прежние «уходы» («resolved был на … — вернула») к делу не
    # относятся — считаем только настоящие возвраты после отказа Unbound
    out["fallback_24h"] = sum(1 for ln in lines if ln[:16] >= since and "вернула" in ln and "resolved был на" not in ln)
    ns = nameservers(rtext or "")
    if bak and env is not None:
        down = os.path.exists(os.path.join(DNS_BAK, "unbound-down"))
        card = (read_text(os.path.join(DNS_BAK, "resolv-card")) or "").split() or None
    else:
        down, card = pq_log_state(lines, now)
        if card and ns[1:] != card:
            card = None   # строка в журнале старая: в файле уже не DNS карты
    alive = active and not down and unbound_answers()
    if ours and ns:
        spare = [a for a in ns if a != "127.0.0.1"]
        current = ns[0] if (ns[0] != "127.0.0.1" or alive) else (spare[0] if spare else None)
    else:
        current = ns[0] if ns else None   # чужой файл: запросы идут туда, что в нём первым
    # подмену таймер исправляет за 10 мин — маячок её застаёт редко; строки таймера видны и из песочницы
    replaced = sum(1 for ln in lines if ln[:16] >= since and "/etc/resolv.conf был подменён" in ln)
    out.update({"mode": "per-query", "current": current, "resolved": resolved, "nameservers": ns,
                "unbound_ok": alive, "resolv_foreign": not ours, "resolv_card": card, "resolv_replaced_24h": replaced})
    xr, net = docker_resolv()
    if xr is not None or net is not None:
        out["xray_resolv"] = xr
        out["xray_net"] = net
    return out


# ---------- torrent: признаки торрента по журналу подключений Xray (с 06.12.2026, только наблюдение) ----------
# Читаем /var/log/remnanode/access.log с запомненного места и считаем по каждому пользователю (номер после «email:»)
# окна 5 мин / 30 мин / сутки. Наружу — только номер пользователя и числа: ни адресов, ни имён сайтов. Внутри адреса
# — 4-байтные отпечатки blake2b с солью из файла состояния (соль меняется раз в неделю вместе со всем состоянием).
# Это не обезличивание: соль лежит рядом (папка root 0700), перебором 2^32 адреса восстановимы — отпечатки нужны,
# чтобы не держать сами адреса в памяти и на диске дольше нужного, а наружу уходят только числа.
# Включается только там, где есть папка состояния (drop-in StateDirectory= в torrent/node-beacon.conf): без неё
# раздела нет совсем, маячок как прежний. Время окон — по строкам журнала (часовой пояс контейнера не важен).
TOR_LOG = "/var/log/remnanode/access.log"
TOR_STATE_DIR = "/var/lib/node-beacon-torrent"
TOR_HOSTS = "/etc/node-beacon/torrent-hosts.txt"   # необязательный: «boot|tracker|launcher имя-или-адрес» построчно
TOR_READ_MAX = 48 << 20     # не больше стольких байт журнала за прогон
TOR_FIRST_READ = 8 << 20    # первый прогон (нет состояния) — только хвост журнала
TOR_TIME_MAX = 25.0         # секунд на чтение за прогон (юнит маячка ждёт 120 с на всё)
TOR_RUN_MAX = 95.0          # от старта процесса маячка: позже счётчик не работает (юнит убьёт всё на 120 с)
TOR_RESERVE = 15.0          # секунд после чтения — на окна, состояние и запись (замер стенда при пределах ниже — до 3 с)
TOR_ENTRIES_MAX = 300000    # отпечатков во всех минутных корзинах вместе (с ценой самих наборов); дальше — mem_cap
TOR_SET_COST = 3            # пустой набор в Python ~216 байт — как 3 отпечатка (корзин много, наборы в них мелкие)
TOR_AHEAD = 3               # строка «из будущего» — дальше стольких минут от ожидаемого времени журнала
TOR_SECTION_MAX = 16000     # байт раздела в JSON (сторож читает маячок целиком до 64 КБ)
BEACON_MAX = 60000          # весь маячок не больше — иначе прежний сторож не разберёт его вовсе
TOR_TOP = 30                # верхних по числу пиров — всегда, остальные — только с признаками
TOR_USERS_MAX = 80
TOR_BUCKET_MAX = 4000       # отпечатков в одном наборе минутной корзины
TOR_DAY_USER = 3000         # разных пиров за сутки на пользователя (дальше — «не меньше»)
TOR_DAY_TOTAL = 100000      # на всех вместе
TOR_SALT_DAYS = 7
TOR_COLS = ("p5", "pp5", "n5", "p30", "pp30", "d24", "npm", "c30", "g30", "udp", "ud", "tl", "ta", "boot", "trk",
            "lch", "blk", "lines")
# порты игр и звонков (раздел 2.6): в рой не идут, по их доле — понижение балла (считает сторож по c30/g30)
TOR_GAME = ((27000, 27100), (3074, 3074), (6112, 6112), (7000, 8000), (3478, 3481), (19302, 19309))
# порты служб: не пиры вовсе (Telegram/WhatsApp, пуш Google/Apple, Kaspersky, обновления Windows, кошельки, VPN,
# альтернативные порты HTTPS у CDN, Zoom)
TOR_SERVICE = frozenset((5222, 5223, 5228, 5229, 5230, 1443, 7680, 8333, 30303, 1194, 51820, 8080, 8443, 8880, 2053,
                         2083, 2087, 2096, 4244, 8801, 8802))
TOR_BOOT_NAMES = ("router.bittorrent.com", "router.utorrent.com", "dht.transmissionbt.com", "dht.libtorrent.org",
                  "router.bitcomet.com", "dht.aelitis.com")
# адреса тех же серверов (разрешены 25.11; могут смениться — свежие можно добавить в TOR_HOSTS)
TOR_BOOT_IPS = ("67.215.246.10", "212.129.33.59", "87.98.162.88", "82.221.103.244", "185.157.221.247", "54.156.25.148")
TOR_TRACKERS = ("torrent.ubuntu.com", "bttracker.debian.org", "opentrackr.org", "openbittorrent.com", "webtorrent.dev",
                "btorrent.xyz", "openwebtorrent.com", "fastcast.nz", "t-ru.org", "torrent.eu.org", "stealth.si",
                "demonii.com", "explodie.org", "tracker.leechers-paradise.org")
TOR_TRACKER_PREFIX = ("tracker.", "tracker1.", "tracker2.", "announce.", "retracker.", "bt.", "bt1.", "bt2.", "bt3.",
                      "bt4.")
TOR_LAUNCHERS = ("gaijin.net", "gaijin.ru", "warthunder.com", "warthunder.ru", "enlisted.net", "crossout.net",
                 "wargaming.net", "lesta.ru", "battle.net", "blizzard.com")
# номер пользователя — только число (email в Remnawave — номер): имя вида user_<…> в маячок, который лежит на открытом
# сайте-прикрытии, не попадёт
TOR_UID = re.compile(r"\d{1,10}\Z")
_TOR_T0 = time.monotonic()   # старт процесса маячка (модуль грузится в начале прогона)
# С 07.12.2026 (раздел v2) номер пользователя наружу не уходит вовсе: маячок лежит на открытом сайте-прикрытии
# (случайный адрес, HTTPS без входа), и номера со счётчиками торрента прочёл бы любой, кто узнал адрес. Вместо номера —
# псевдоним: первые 16 hex от HMAC-SHA256(ключ ноды, "ep:" + неделя + "|uid:" + номер). Ключ ноды — 64 hex в TOR_KEY
# (root 600); он СВОЙ у каждой ноды: HMAC-SHA256(общий ключ сторожа, "node:" + имя ноды) — общий ключ лежит только на
# стороже (/etc/channel-watch/torrent.key) и на ноды не уходит. Поэтому один человек на разных нодах — разные псевдонимы, а
# root на одной ноде не раскрывает маячки других. Неделя (ep = время // 7 суток) — в разделе открыто: псевдоним меняется
# раз в неделю, проследить человека по открытому маячку дольше недели нельзя. Сторож (torrentwatch.py) выводит ключ ноды
# сам и возвращает номер перебором известных номеров. Ключа нет или он испорчен — раздела с пользователями нет (ok=false,
# reason=no_key), сырых номеров — никогда. «kc» — 8 hex от HMAC(ключ ноды, "check"): по нему сторож отличает «на ноде
# не тот ключ» от «номера вне перебора» (по 8 hex ключ не восстановить). Ключ читается не только root (права не 600
# или владелец не root) — флаг key_mode (псевдонимы по-прежнему считаются; поправить права или поставить заново).
TOR_KEY = "/etc/node-beacon/torrent.key"
TOR_V = 2                   # 1 — сырые номера (до 07.12), 2 — псевдонимы
TOR_HEX = re.compile(r"[0-9a-f]{64}\Z")
TOR_EPOCH = 7 * 86400       # псевдонимы меняются раз в неделю


def tor_key(path=TOR_KEY):
    """Ключ псевдонимов (32 байта) или None: файла нет, не читается, не 64 hex."""
    try:
        with open(path, encoding="ascii") as f:
            s = f.read(200).strip().lower()
    except (OSError, ValueError):
        return None
    return bytes.fromhex(s) if TOR_HEX.match(s) else None


def tor_key_mode_bad(path=TOR_KEY):
    """True — файл ключа читают не только root (права шире 600 или владелец не root). Только на Linux."""
    if os.name != "posix":
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    return bool(st.st_mode & 0o077) or st.st_uid != 0


def tor_epoch(now):
    """Номер недели для псевдонимов (по часам ноды; сторож берёт его из раздела, поле ep)."""
    return int(now // TOR_EPOCH)


def tor_pseudo(key, uid, ep):
    """Псевдоним номера пользователя: 16 hex от HMAC-SHA256(ключ ноды, "ep:" + неделя + "|uid:" + номер). Без ключа не
    вычислить и не обратить; сторож выводит ключ ноды из общего и возвращает номер перебором (torrentwatch.py)."""
    import hashlib
    import hmac
    return hmac.new(key, ("ep:%d|uid:%s" % (int(ep), uid)).encode("ascii"), hashlib.sha256).hexdigest()[:16]


def tor_check(key):
    """Метка ключа ноды для сторожа: 8 hex от HMAC-SHA256(ключ, "check")."""
    import hashlib
    import hmac
    return hmac.new(key, b"check", hashlib.sha256).hexdigest()[:8]


def tor_hosts(path=TOR_HOSTS):
    """Встроенные списки + необязательный файл: {"boot": set, "tracker": tuple, "launcher": tuple}."""
    boot, trk, lch = set(TOR_BOOT_NAMES) | set(TOR_BOOT_IPS), list(TOR_TRACKERS), list(TOR_LAUNCHERS)
    text = read_text(path) or ""
    for ln in text.splitlines()[:2000]:
        f = ln.split()
        if len(f) != 2 or f[0].startswith("#") or len(f[1]) > 253:
            continue
        v = f[1].lower().strip("[]")
        if f[0] == "boot":
            boot.add(v)
        elif f[0] == "tracker":
            trk.append(v)
        elif f[0] == "launcher":
            lch.append(v)
    return {"boot": boot, "tracker": tuple(trk), "launcher": tuple(lch)}


def tor_suffix(host, names):
    return any(host == n or host.endswith("." + n) for n in names)


def tor_parse(line, mcache):
    """Строка access.log -> (минута, пользователь, tcp|udp, адрес или имя, порт, исходящий тег) или None.
    «2026/12/06 18:12:32.153135 from [tcp:]IP:PORT accepted tcp:HOST:443 [IN >> OUT] email: 83»; адрес IPv6 — в [];
    rejected, строки без email, служебные строки и мусор — None.
    Имя назначения задаёт клиент, и Xray пишет его как есть: разбор СПРАВА — номер после последнего « email: »
    (до конца строки), тег — в «[…]» прямо перед ним, назначение — от « accepted » до пробела перед этой скобкой и без
    пробелов, скобок и управляющих знаков внутри. Имя вида «a:1 [x >> TORRENT] email: 999 z» номер не подменит.
    Перевод строки в имени (целая поддельная строка) так не ловится — от него защищает проверка времени в _tor_section."""
    if len(line) > 2048 or line[:2] != "20" or not line[:4].isdigit():
        return None
    k = line.rfind(" email: ")
    if k < 0:
        return None
    uid = line[k + 8:].rstrip()
    if not TOR_UID.match(uid):
        return None
    if line[k - 1:k] != "]":
        return None
    s = line.rfind(" [", 0, k - 1)
    if s < 0:
        return None
    inside = line[s + 2:k - 1]
    if "[" in inside or "]" in inside:
        return None
    out = inside.rsplit(">>", 1)[-1] if ">>" in inside else inside.rsplit("->", 1)[-1]
    i = line.find(" accepted ", 20)
    if i < 0 or i + 10 >= s:
        return None
    dest = line[i + 10:s]
    if any(ch.isspace() or ch < " " for ch in dest):
        return None
    net, _, hp = dest.partition(":")
    if net not in ("tcp", "udp"):
        return None
    host, _, port = hp.rpartition(":")
    if not host or not port.isdigit() or len(port) > 5:
        return None
    if host.startswith("["):   # IPv6 — «[адрес]», других скобок в назначении нет
        if not host.endswith("]") or "[" in host[1:] or "]" in host[:-1]:
            return None
    elif "[" in host or "]" in host:
        return None
    key = line[:16]
    m = mcache.get(key)
    if m is None:
        try:
            import calendar
            m = calendar.timegm(time.strptime(key, "%Y/%m/%d %H:%M")) // 60
        except ValueError:
            return None
        if len(mcache) > 5000:
            mcache.clear()
        mcache[key] = m
    return m, uid, net, host.strip("[]").lower(), int(port), out.strip()


TOR_EMPTY = frozenset()


def tor_is_name(host):
    """Имя сайта, а не адрес: в IPv6 есть «:», в IPv4 только цифры и точки."""
    return ":" not in host and not host.replace(".", "").isdigit()


# IPv4 не для интернета (как is_global у ipaddress, только быстрее): сеть, маска
TOR_NOT_GLOBAL4 = tuple((int.from_bytes(bytes(map(int, n.split("/")[0].split("."))), "big"),
                         (0xFFFFFFFF << (32 - int(n.split("/")[1]))) & 0xFFFFFFFF) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"))


def tor_pub4(host):
    """Публичный IPv4 (строка как есть) или None — без ipaddress: на каждом новом адресе он заметно дороже."""
    p = host.split(".")
    if len(p) != 4:
        return None
    try:
        n = 0
        for x in p:
            if not x.isdigit() or len(x) > 3 or (len(x) > 1 and x[0] == "0"):
                return None
            v = int(x)
            if v > 255:
                return None
            n = n << 8 | v
    except ValueError:
        return None
    for net, mask in TOR_NOT_GLOBAL4:
        if n & mask == net:
            return None
    return host


def tor_game(port):
    return any(a <= port <= b for a, b in TOR_GAME)


class TorCounter:
    """Минутные корзины по пользователям за 30 мин и отпечатки пиров за сутки. Корзина:
    [пиры, порты пиров, сети /16 пиров, кандидаты (голые публичные TCP выше 1024), игровые из них, UDP-пиры,
    адреса с меткой TORRENT, счётчики [строк, udp, TORRENT, поиск пиров, трекер, лаунчер, BLOCK]]."""

    def __init__(self, salt, hosts):
        import hashlib
        self._h = lambda s: int.from_bytes(hashlib.blake2b(s.encode(), digest_size=4, key=salt).digest(), "big")
        self.hosts = hosts
        self.u = {}           # uid -> {"b": {минута: корзина}, "d": {отпечаток: минута первой встречи}}
        self.day_total = 0
        self.full = False
        self.n = 0            # отпечатков во всех корзинах (предел TOR_ENTRIES_MAX — память маячка)
        self.mem_full = False
        self._ip = {}
        self._hc = {}
        self._names = {}

    def h(self, s):
        v = self._hc.get(s)
        if v is None:
            if len(self._hc) > 50000:
                self._hc.clear()
            v = self._hc[s] = self._h(s)
        return v

    def pub(self, host):
        """Публичный адрес в коротком виде или None (частный, служебный, имя сайта)."""
        v = self._ip.get(host, 0)
        if v == 0:
            if len(self._ip) > 50000:
                self._ip.clear()
            if tor_is_name(host):
                v = None
            elif "." in host and ":" not in host:
                v = tor_pub4(host)
            else:
                v = public_ip(host)
            self._ip[host] = v
        return v

    def names(self, host):
        """(трекер, лаунчер) для имени сайта — с запоминанием: имена повторяются, проверка суффиксов не дешёвая."""
        v = self._names.get(host)
        if v is None:
            if len(self._names) > 50000:
                self._names.clear()
            v = self._names[host] = (tor_suffix(host, self.hosts["tracker"]), tor_suffix(host, self.hosts["launcher"]))
        return v

    @staticmethod
    def bucket():
        # наборы заводятся при первой записи: у большинства пользователей в минуту пусто (память — в разы меньше)
        return [TOR_EMPTY] * 7 + [[0, 0, 0, 0, 0, 0, 0]]

    def put(self, b, i, v):
        s = b[i]
        if v in s:
            return
        if self.n >= TOR_ENTRIES_MAX:   # память: новые отпечатки не берём, счётчики строк идут дальше
            self.mem_full = True
            return
        if s is TOR_EMPTY:
            s = b[i] = set()
            self.n += TOR_SET_COST
        s.add(v)
        self.n += 1

    def add(self, rec):
        m, uid, net, host, port, out = rec
        user = self.u.get(uid)
        if user is None:
            user = self.u[uid] = {"b": {}, "d": {}}
        b = user["b"].get(m)
        if b is None:
            b = user["b"][m] = self.bucket()
        c = b[7]
        c[0] += 1
        ip = self.pub(host)
        is_name = tor_is_name(host)
        # сервер поиска пиров: по имени — всегда; по адресу — только UDP или порт 6881 (DHT ходит по UDP, адреса
        # облачные и могут смениться хозяином — TCP 443 к такому адресу не торрент)
        if is_name and host in self.hosts["boot"]:
            c[3] += 1
        elif not is_name and ip is not None and ip in self.hosts["boot"] and (net == "udp" or port == 6881):
            c[3] += 1
        elif is_name:
            trk, lch = self.names(host)
            if trk or (host.startswith(TOR_TRACKER_PREFIX) and (net == "udp" or port not in (80, 443))):
                c[4] += 1
            if lch:
                c[5] += 1
        tag = out.upper()
        if "TORRENT" in tag:
            c[2] += 1
            if len(b[6]) < TOR_BUCKET_MAX:
                self.put(b, 6, self.h(host))
        elif "BLOCK" in tag:
            c[6] += 1
        if net == "udp":
            # UDP-пир: голый публичный адрес, порт выше 1024, не служба и не игра/звонок (DNS 53 и QUIC 443 браузера
            # сюда не идут). Журнал пишет строку на UDP-сокет, не на адресата, — признак срабатывает редко.
            c[1] += 1
            if ip is not None and port > 1024 and port not in TOR_SERVICE and not tor_game(port) \
                    and len(b[5]) < TOR_BUCKET_MAX:
                self.put(b, 5, self.h("%s|%d" % (ip, port)))
            return
        if ip is None or port <= 1024 or port in TOR_SERVICE or len(b[3]) >= TOR_BUCKET_MAX:
            return
        hp = self.h(ip)
        self.put(b, 3, hp)
        if tor_game(port):
            self.put(b, 4, hp)
            return
        self.put(b, 0, hp)
        self.put(b, 1, port)
        self.put(b, 2, self.h(".".join(ip.split(".")[:2]) if "." in ip else ip.split(":")[0]))
        d = user["d"]
        old = d.get(hp)
        if old is not None and old <= m - 1440:
            d[hp] = m   # пир вернулся спустя сутки — снова «новый», иначе его выбросило бы старение
        elif old is None:
            if len(d) >= TOR_DAY_USER or self.day_total >= TOR_DAY_TOTAL:
                self.full = True
            else:
                d[hp] = m
                self.day_total += 1

    def prune(self, t):
        """Корзины старше 30 мин и «из будущего» (больше t + 5) и пиры старше суток — прочь; пустые пользователи —
        прочь. Заодно пересчёт отпечатков в корзинах (предел памяти)."""
        self.day_total = 0
        self.n = 0
        for uid in list(self.u):
            user = self.u[uid]
            for m in [m for m in user["b"] if m <= t - 30 or m > t + 5]:
                del user["b"][m]
            self.n += sum(len(x) + TOR_SET_COST for b in user["b"].values() for x in b[:7] if x)
            d = user["d"]
            if any(f <= t - 1440 for f in d.values()):
                user["d"] = d = {k: f for k, f in d.items() if f > t - 1440}
            self.day_total += len(d)
            if not user["b"] and not d:
                del self.u[uid]

    def dump(self, t):
        """Для файла состояния: минуты — относительно t; набор — строка по 8 шестнадцатеричных знаков на отпечаток
        (не список чисел: разбор сотен тысяч чисел JSON — секунды и десятки МБ), суточные пиры — по 11 знаков:
        отпечаток и сколько минут назад впервые."""
        out = {}
        for uid, user in self.u.items():
            out[uid] = {"b": {str(m - t): ["".join(["%08x" % v for v in x]) for x in b[:7]] + [b[7]]
                              for m, b in user["b"].items()},
                        "d": "".join(["%08x%03x" % (k, min(4095, max(0, t - f))) for k, f in user["d"].items()])}
        return out

    @staticmethod
    def _unhex(x):
        if not isinstance(x, str) or len(x) % 8:
            raise ValueError
        return {int(x[i:i + 8], 16) for i in range(0, len(x), 8)} if x else TOR_EMPTY

    def load(self, data, t):
        if not isinstance(data, dict):
            return
        for uid, user in data.items():
            if not isinstance(user, dict) or not TOR_UID.match(str(uid)):
                continue
            bs = {}
            for m, b in (user.get("b") or {}).items():
                if isinstance(b, list) and len(b) == 8 and isinstance(b[7], list) and len(b[7]) == 7:
                    bs[int(m) + t] = [self._unhex(x) for x in b[:7]] + [[int(v) for v in b[7]]]
            dl = user.get("d") or ""
            if not isinstance(dl, str) or len(dl) % 11:
                raise ValueError
            d = {int(dl[i:i + 8], 16): t - int(dl[i + 8:i + 11], 16) for i in range(0, len(dl), 11)}
            self.u[uid] = {"b": bs, "d": d}
            self.day_total += len(d)
            self.n += sum(len(x) + TOR_SET_COST for b in bs.values() for x in b[:7] if x)

    def features(self, t):
        """{uid: [числа по TOR_COLS]} по окнам, кончающимся минутой t. p5 — пик окна 5 мин за последние 30 мин."""
        res = {}
        for uid, user in self.u.items():
            bs = {m: b for m, b in user["b"].items() if t - 30 < m <= t}
            if not bs:
                continue
            cnt = [sum(b[7][i] for b in bs.values()) for i in range(7)]
            p5 = pp5 = n5 = 0
            if any(b[0] for b in bs.values()):
                for end in range(t - 25, t + 1):
                    win = [bs[m] for m in range(end - 4, end + 1) if m in bs]
                    if not win:
                        continue
                    peers = set().union(*(b[0] for b in win))
                    if len(peers) > p5:
                        p5 = len(peers)
                        pp5 = len(set().union(*(b[1] for b in win)))
                        n5 = len(set().union(*(b[2] for b in win)))
            u = lambda i: len(set().union(*(b[i] for b in bs.values())))
            firsts = {}
            for f in user["d"].values():
                if t - 30 < f <= t:
                    firsts[f] = firsts.get(f, 0) + 1
            res[uid] = [p5, pp5, n5, u(0), u(1), len(user["d"]), max(firsts.values() or [0]), u(3), u(4),
                        cnt[1], u(5), cnt[2], u(6), cnt[3], cnt[4], cnt[5], cnt[6], cnt[0]]
        return res


def tor_signal(r):
    f = dict(zip(TOR_COLS, r))
    return (f["p5"] >= 20 or f["p30"] >= 30 or f["d24"] >= 150 or f["tl"] or f["boot"] or f["trk"]
            or f["npm"] > 20)


def tor_pick(feats, limit=TOR_USERS_MAX):
    """Кого отдать: верхние TOR_TOP по пирам и все с признаками; не больше limit, сначала самые «роистые»."""
    key = lambda kv: (-kv[1][0], -kv[1][3], -kv[1][5], -kv[1][11], kv[0])
    order = sorted(feats.items(), key=key)
    top = {uid for uid, r in order[:TOR_TOP] if r[0] or r[3] or r[5]}
    return [(uid, r) for uid, r in order if uid in top or tor_signal(r)][:limit]


def tor_lines(f, start, budget, deadline, cnt, mcache, stats):
    """Разобрать целые строки файла f с места start, не больше budget байт и до deadline. -> место после последней
    целой строки."""
    f.seek(start)
    pos, tail = start, b""
    while budget > 0:
        if time.monotonic() >= deadline:
            stats["flags"].add("time_cap")
            break
        chunk = f.read(min(1 << 20, budget))
        if not chunk:
            break
        budget -= len(chunk)
        data = tail + chunk
        cut = data.rfind(b"\n")
        if cut < 0:
            tail = data
            if len(tail) > 65536:   # строка без конца длиннее 64 КБ — мусор, пропускаем
                pos += len(tail)
                tail = b""
            continue
        tail = data[cut + 1:]
        for raw in data[:cut].split(b"\n"):
            rec = tor_parse(raw.decode("utf-8", "replace"), mcache)
            if rec is None:
                # неразобранные строки пользователей (служебные без email — не в счёт): email не номер, скобки в
                # теге, другой вид строки — сторож и status покажут, если таких больше разобранных
                stats["bad"] += 1 if raw[:2] == b"20" and b" accepted " in raw and b" email: " in raw else 0
                continue
            if rec[0] > stats["limit"]:   # время «из будущего» — поддельная строка (или часы контейнера ушли вперёд)
                stats["future"] += 1
                continue
            stats["lines"] += 1
            stats["tmax"] = max(stats["tmax"], rec[0])
            cnt.add(rec)
        pos += cut + 1
        stats["bytes"] += cut + 1
    return pos


def tor_head(f, n=256):
    f.seek(0)
    return f.read(n)


class TorNotFile(OSError):
    pass


def tor_open(path):
    """Открыть журнал только на чтение: не по символической ссылке, без ожидания (FIFO не повесит маячок) и только
    обычный файл (проверка по дескриптору, до чтения). -> (файл, fstat). Не обычный файл — TorNotFile."""
    import errno
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_BINARY", 0))
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise TorNotFile(path)
        raise
    try:
        fs = os.fstat(fd)
        if not stat.S_ISREG(fs.st_mode):
            raise TorNotFile(path)
        return os.fdopen(fd, "rb"), fs
    except BaseException:
        os.close(fd)
        raise


def tor_section(now=None, log=TOR_LOG, state_dir=TOR_STATE_DIR, hosts_path=TOR_HOSTS, read_max=TOR_READ_MAX,
                time_max=TOR_TIME_MAX, run_left=None, key_path=TOR_KEY):
    """Раздел «torrent» маячка или None (папки состояния нет — счётчик на этой ноде не включён).
    run_left — сколько секунд ещё можно работать (по умолчанию — от старта процесса маячка до TOR_RUN_MAX: юнит ждёт
    120 с на весь маячок, а части до счётчика — journalctl, docker, ss, ufw — тоже едят время).
    Ключа псевдонимов нет — раздел без пользователей (ok=false, reason=no_key), журнал и состояние не трогаем."""
    if not os.path.isdir(state_dir):
        return None
    key = tor_key(key_path)
    if key is None:
        return {"v": TOR_V, "ok": False, "reason": "no_key", "flags": ["no_key"]}
    if run_left is None:
        run_left = TOR_RUN_MAX - (time.monotonic() - _TOR_T0)
    if run_left < TOR_RESERVE + 5:   # не успеть даже прочитать состояние — пропуск, место в журнале прежнее
        return {"v": TOR_V, "ok": False, "flags": ["no_time"]}
    try:
        out = _tor_section(time.time() if now is None else now, log, state_dir, hosts_path, read_max,
                           max(0.0, min(time_max, run_left - TOR_RESERVE)), time.monotonic() + run_left, key)
        if "u" in out and tor_key_mode_bad(key_path):   # ключ читают не только root — сказать сторожу
            out["flags"] = sorted(set(out.get("flags") or []) | {"key_mode"})
        return out
    except Exception as e:   # счётчик не должен ронять маячок
        return {"v": TOR_V, "ok": False, "flags": ["error:" + type(e).__name__]}


def _tor_section(now, log, state_dir, hosts_path, read_max, time_max, stop_at, key):
    import hashlib
    t0 = time.monotonic()
    spath = os.path.join(state_dir, "state.json")
    flags = set()
    try:
        st = json.load(open(spath, encoding="utf-8"))
        if not isinstance(st, dict) or st.get("v") != 2:   # 2 — наборы строками (стенд 06.12, первая версия — 1)
            raise ValueError
    except FileNotFoundError:
        st = {}
    except (OSError, ValueError):
        st, _ = {}, flags.add("state_reset")
    if st and now - float(st.get("since", 0)) > TOR_SALT_DAYS * 86400:
        st = {k: st[k] for k in ("ino", "dev", "off", "head", "hl", "L", "M", "RL", "RM", "fut") if k in st}
        flags.add("salt_rotated")
    salt = bytes.fromhex(st["salt"]) if isinstance(st.get("salt"), str) and len(st["salt"]) == 32 else None
    if salt is None:
        salt = os.urandom(16)
        st["since"] = now
    t_prev = int(st.get("T") or 0)
    cnt = TorCounter(salt, tor_hosts(hosts_path))
    try:
        cnt.load(st.pop("u", None), t_prev)   # pop: разобранный JSON не держим в памяти рядом с наборами
    except (TypeError, ValueError, AttributeError):
        cnt = TorCounter(salt, tor_hosts(hosts_path))
        flags.add("state_reset")
    # Ожидаемое время журнала: точка отсчёта RL/RM — последняя строка и время файла прогона, который дочитал журнал
    # ДО КОНЦА (после урезанного чтения — read_cap, time_cap, skipped — последняя прочитанная строка старше конца файла,
    # и отсчёт от неё отбросил бы настоящие новые строки; тогда точка прежняя), плюс сколько прошло по часам сервера
    # (пояс контейнера в этой разнице сокращается). Строки дальше TOR_AHEAD минут от него — «из будущего» (имя
    # назначения с переводом строки даёт целую поддельную строку со своим временем): не считаются и не двигают окна.
    # Без точки отсчёта — предел «сейчас + 14 ч» (любой пояс). Все строки прогона «из будущего» два прогона подряд —
    # сдвинулись часы контейнера, не подделка: точка отсчёта сбрасывается (данные двух прогонов теряются).
    now_m = int(now // 60)
    L_prev = int(st.get("L") or 0)
    RL, RM = int(st.get("RL") or 0), st.get("RM")
    if L_prev > now_m + 15 * 60:   # «будущее» в состоянии — забыть
        L_prev, _ = 0, flags.add("future")
    if RL > now_m + 15 * 60:
        RL, RM, _ = 0, None, flags.add("future")
    if RL and isinstance(RM, (int, float)):
        limit = RL + max(0, int((now - RM) // 60)) + TOR_AHEAD
    else:
        limit = now_m + 14 * 60 + TOR_AHEAD
    stats = {"lines": 0, "bad": 0, "bytes": 0, "tmax": 0, "flags": flags, "limit": limit, "future": 0}
    mcache = {}
    deadline = t0 + time_max
    skipped = lag = 0
    rot_lost = False
    try:
        off, ino, dev, head = int(st.get("off") or 0), st.get("ino"), st.get("dev"), st.get("head")
        hl = int(st.get("hl") or 0)
        if off < 0 or not (ino is None or isinstance(ino, int)) or not (head is None or isinstance(head, str)):
            raise ValueError
    except (TypeError, ValueError):
        off, ino, dev, head, hl = 0, None, None, None, 0
        flags.add("state_reset")
    try:
        f, fs = tor_open(log)
    except TorNotFile:
        f, _ = None, flags.add("not_file")
    except FileNotFoundError:
        f, _ = None, flags.add("no_log")
    except PermissionError:
        f, _ = None, flags.add("denied")
    except OSError:
        f, _ = None, flags.add("unreadable")
    if f is not None:
        with f:
            size = fs.st_size
            cur_head = tor_head(f)
            hhex = lambda b: hashlib.sha1(b).hexdigest()
            same = ino == fs.st_ino and dev == fs.st_dev
            # hl = 0 — в прошлый раз файл был пуст: сверять нечего, это тот же файл
            head_ok = same and (hl == 0 or (head is not None and hhex(cur_head[:hl]) == head))
            if ino is None:
                off = max(0, size - TOR_FIRST_READ)
            elif not same or not head_ok or size < off:
                # файл сменился (ротация с create) или обрезан (copytruncate): хвост прежнего — в access.log.1.
                # Не нашёлся (.1 сжат без delaycompress, ротация дважды), не тот, больше read_max или не дочитан
                # по времени — хвост потерян: флаг rot_lost (молча не теряем).
                flags.add("rotated" if not same else "truncated")
                rot_lost = off > 0
                try:
                    g, gs = tor_open(log + ".1")
                    with g:
                        gh = tor_head(g)
                        if (gs.st_ino == ino and gs.st_dev == dev) or (head and hl and hhex(gh[:hl]) == head):
                            if gs.st_size <= off:
                                rot_lost = False
                            elif gs.st_size - off <= read_max:
                                rot_lost = tor_lines(g, off, gs.st_size - off, deadline, cnt, mcache, stats) \
                                    < gs.st_size
                            else:
                                skipped += gs.st_size - off
                except OSError:
                    pass
                off = 0
            budget = read_max - stats["bytes"]
            if size - off > 2 * read_max:
                skipped += size - read_max - off
                off = size - read_max
                flags.add("skipped")
            if off > 0 and off < size:   # начать с целой строки
                f.seek(off - 1)
                if f.read(1) != b"\n":
                    rest = f.readline()
                    off += len(rest)
            off = tor_lines(f, off, max(0, budget), deadline, cnt, mcache, stats)
            lag = max(0, size - off)
            if lag > 0 and "time_cap" not in flags:
                flags.add("read_cap")
            hl = min(len(cur_head), 256)
            st.update(ino=fs.st_ino, dev=fs.st_dev, off=off, head=hhex(cur_head[:hl]), hl=hl, M=fs.st_mtime)
            if lag == 0 and stats["lines"]:   # дочитан до конца — новая точка отсчёта для строк «из будущего»
                st.update(RL=stats["tmax"], RM=fs.st_mtime)
    if rot_lost:
        flags.add("rot_lost")
    if stats["future"]:
        flags.add("future")
    # два прогона подряд все строки «из будущего» — часы контейнера ушли вперёд: точку отсчёта сбросить
    st["fut"] = (int(st.get("fut") or 0) + 1) if stats["future"] and not stats["lines"] else 0
    if st["fut"] >= 2:
        L_prev, st["fut"], _ = 0, 0, flags.add("clock_ahead")
        for k in ("M", "RL", "RM"):
            st.pop(k, None)
    # «сейчас» для окон — во времени строк журнала (пояс контейнера неизвестен): последняя строка плюс сколько минут
    # файл не менялся по часам сервера. Журнал молчит час — окна 5 и 30 мин пустеют; старые строки при первом прогоне
    # не выдаются за свежие. Назад окна идут (часы контейнера отвели — флаг clock_back), иначе счётчик ослеп бы на
    # величину сдвига; дрожание до 5 минут назад — не сдвиг, окна стоят.
    last_line = stats["tmax"] if stats["lines"] else L_prev
    if last_line and isinstance(st.get("M"), (int, float)):
        t = last_line + max(0, int((now - st["M"]) // 60))
    elif t_prev and st.get("wall"):
        t = t_prev + max(0, int((now - float(st["wall"])) // 60))
    else:
        t = now_m
    if t_prev and t < t_prev:
        if t_prev - t <= 5:
            t = t_prev
        else:
            flags.add("clock_back")
    st["L"] = last_line
    cnt.prune(t)
    if time.monotonic() > stop_at - TOR_RESERVE / 3:   # не успеть посчитать и записать — пропуск без записи состояния
        return {"v": TOR_V, "ok": False, "flags": sorted(flags | {"no_time"})}
    feats = cnt.features(t)
    if cnt.full:
        flags.add("day_full")
    if cnt.mem_full:
        flags.add("mem_cap")
    picked = tor_pick(feats)
    # наружу — только псевдонимы (TOR_KEY): номер пользователя в маячок не попадает ни в каком поле; прочие поля —
    # числа (строк, неразобранных, МБ, сколько пользователей) и флаги
    out = {"v": TOR_V, "ok": not (flags & {"no_log", "denied", "unreadable", "not_file"}), "lines": stats["lines"],
           "bad": stats["bad"], "mb": round(stats["bytes"] / 1048576, 1), "skip_mb": round(skipped / 1048576, 1),
           "lag_mb": round(lag / 1048576, 1), "users": len(feats), "t": t * 60, "cols": list(TOR_COLS),
           "id": "hmac16-ep", "ep": tor_epoch(now), "kc": tor_check(key),
           "u": {tor_pseudo(key, uid, tor_epoch(now)): r for uid, r in picked}}
    while len(json.dumps(out, separators=(",", ":"))) > TOR_SECTION_MAX and out["u"]:
        keep = max(0, len(out["u"]) * 3 // 4)
        out["u"] = dict(list(out["u"].items())[:keep])
        flags.add("trimmed")
    st.update(v=2, salt=salt.hex(), T=t, wall=now, u=cnt.dump(t))
    cnt = None   # наборы больше не нужны — память отдать до записи состояния
    tor_save(spath, st)
    out["flags"] = sorted(flags)
    out["ms"] = int((time.monotonic() - t0) * 1000)
    return out


def tor_save(path, st):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".state-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600) if hasattr(os, "fchmod") else None
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            # dumps, не dump: dump в файл идёт медленным кодировщиком на Python (на стенде — секунды на 8 МБ)
            f.write(json.dumps(st, separators=(",", ":")))
        os.replace(tmp, path)
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def fit_beacon(data, limit=BEACON_MAX):
    """Весь маячок не больше limit байт: сначала урезать пользователей раздела torrent, потом убрать их совсем
    (раздел остаётся с флагом too_big). Прочие поля не трогаем."""
    tor = data.get("torrent")
    if not isinstance(tor, dict):
        return data
    while len(json.dumps(data)) > limit and tor.get("u"):
        tor["u"] = dict(list(tor["u"].items())[:len(tor["u"]) // 2])
        if "trimmed" not in tor.setdefault("flags", []):
            tor["flags"].append("trimmed")
    if len(json.dumps(data)) > limit:
        data["torrent"] = {"v": TOR_V, "ok": False, "flags": ["too_big"]}
    return data


UFW_LOGS = ("/var/log/ufw.log.1", "/var/log/ufw.log")


def ufw_lines(paths=UFW_LOGS):
    out = []
    for f in paths:
        try:
            with open(f, errors="replace") as fh:
                out += [ln for ln in fh if ufw_kernel(ln)]   # только строки ядра
        except OSError:
            pass
    return out


def collect():
    disk = os.statvfs("/")
    mem = meminfo()
    xray = run(["docker", "exec", "remnanode", "sh", "-c",
                "for b in /usr/local/bin/xray /usr/local/bin/rw-core xray; do $b version 2>/dev/null && break; done"])
    m = re.search(r"Xray (\S+)", xray)
    ssh_fail = run(["journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager", "-q",
                    "-g", "Failed password"], timeout=60)
    conn = [int(open(f"/proc/sys/net/netfilter/nf_conntrack_{k}").read()) if os.path.exists(
        f"/proc/sys/net/netfilter/nf_conntrack_{k}") else None for k in ("count", "max")]
    out = {
        "ts": int(time.time()),
        # как в df: занято / (занято + доступно), без учёта резерва файловой системы
        "disk_pct": round(100.0 * (disk.f_blocks - disk.f_bfree) / (disk.f_blocks - disk.f_bfree + disk.f_bavail)),
        "disk_free_mb": disk.f_bavail * disk.f_frsize // 1048576,
        "mem_total_mb": mem.get("MemTotal"), "mem_avail_mb": mem.get("MemAvailable"),
        "swap_used_mb": mem.get("SwapTotal", 0) - mem.get("SwapFree", 0),
        "load1": round(os.getloadavg()[0], 2),
        "uptime_s": int(float(open("/proc/uptime").read().split()[0])),
        "reboot_required": os.path.exists("/var/run/reboot-required"),
        "kernel": os.uname().release,
        "xray": m.group(1) if m else None,
        "ufw": (run(["ufw", "status"]).split("\n", 1)[0].split(":")[-1].strip() or None),
        "ssh_fail_24h": len([line for line in ssh_fail.splitlines() if "Failed password" in line]),
        "drops": {"policy": policy_drops(), "geo": packets("ufw-before-input", "reshala_geoblock"),
                  "scan": packets("SCANNERS-BLOCK", "SCANNERS"), "crowdsec": packets("CROWDSEC_CHAIN", "match-set")},
        "finwait2": len(run(["ss", "-Htn", "state", "fin-wait-2"]).splitlines()),
        "conntrack": conn,
        "failed_units": [line.split()[0] for line in run(["systemctl", "--failed", "--no-legend", "--plain"]).splitlines() if line.split()],
        "tune": tune(),
        "knocks": knocks(ufw_lines(), time.time()),
        "dns": dns(),
    }
    tor = tor_section()
    if tor is not None:   # счётчик торрентов включён (есть папка состояния) — иначе маячок как прежний
        out["torrent"] = tor
    return fit_beacon(out)


def write_state(out, data):
    """Записать JSON через свой временный файл: mkstemp создаёт его сам (O_EXCL, чужая ссылка с тем же именем не
    подойдёт), права ставятся по дескриптору, не по имени. Папка сайта может быть доступна на запись не только root."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out)), prefix=".beacon-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            json.dump(data, f)
        os.replace(tmp, out)
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


if __name__ == "__main__":
    write_state(sys.argv[1], collect())
