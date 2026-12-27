#!/usr/bin/env python3
"""shield-ctl: щит от флуда на сервере (своя таблица nft `inet storozh_shield`). Блокировки — только
с подтверждением в Telegram, без автоматики. Сам щит ничего не блокирует: считает, кто открывает слишком много соединений
(«подозрительные», 10 минут), а блокировать адреса и включать резку сверх порога можно только командой — её даёт сторож
на rf1 по кнопке владельца в Telegram (ключ rf1 с command="shield-ctl --ssh").

Таблица не трогает ufw, crowdsec, fail2ban и чужие таблицы nft; снимается одной командой: shield-ctl unload (nft delete table …).
  raw_pre  (prerouting -300) — заблокированные адреса (по кнопке): drop до conntrack, режется всё;
  pre      (prerouting -150, после conntrack) — только новые соединения (ct state new) с внешнего интерфейса:
            свои (allow) — мимо всего; наши клиенты — в pre_clients; адреса из списка сканеров — scan;
            сверх rate/с или больше conns одновременно — в «подозрительные» (со счётчиком) и в цепочку enforce:
            в режиме watch она пустая, в режиме on — drop. Ответы на наши исходящие соединения сюда не попадают.
Порог по адресу IPv4 и по сети /64 IPv6. Свои адреса (allow: владелец, наши серверы) и частные сети не считаются никогда.
Prerouting — потому что у панели, sub и бота порты проброшены Docker (их трафик идёт мимо input).
Наши клиенты (1.1.0): сборщик ddos-collect
по журналу Xray (строки accepted … email: — только прошедшие проверку подписки) держит за сутки набор clients4/6 и файл
/run/storozh-shield/clients.json (адрес → пользователь, когда видели, сколько подключений; файл не покидает сервер).
Для клиентов порог в client_factor раз выше (цепочка pre_clients); блокировать клиента — только с явным --clients.
Разбор трафика и калитка (1.3.0):
счётчики пакетов по протоколам (in_tcp/in_udp/in_icmp) и порты новых соединений за 2 минуты (newports) — чтобы в
сообщении об атаке было видно, чем бьют; калитка — на порты gate_tcp/gate_udp пускать только своих (allow) и gate_extra
(например, панель: 443 только своим адресам; 80 открыт для сертификата Let's Encrypt). Пустые списки — выключено.
Сканеры (1.2.0, в первую очередь сканеры РКН): набор scanners4/6
(списки shadow-netlab antiscanner, government_networks, skipa + свои добавки; собирает rf1 раз в сутки, присылает
командой scanners-load, файл /etc/storozh-shield/scanners.txt). raw_pre: попадание — счётчик и учёт источника
(scan_seen, сутки); в режиме scan drop — отбрасывание. Режим по умолчанию count (только считать), drop — включается командой, когда убедились, что ваших клиентов в списке нет.
1.4.0: сканеры — в цепочке pre после conntrack: режутся только новые входящие соединения, ответы на наши
исходящие (Telegram, GitHub, сайты для клиентов) и наши клиенты (clients4/6, счётчик scan_clients) — никогда; в scan drop
режутся и пакеты ct invalid от сканеров (FIN/NULL/XMAS, непрошеный SYN-ACK), кроме своих и клиентов; каждая команда
держит блокировку (flock), список scanners-load читается до неё, status держит её только на снятие истёкшего on;
IPv6: отказ блокировать /64, если она пересекается со своими; режим on с вышедшим сроком снимает любая команда, status
показывает, режет ли ядро, жив ли таймер tick и версию таблицы в ядре (table_v); allow «a, b» и «a,» разбираются.
allow-sync: сторож раз в сутки присылает на stdin список своих адресов — то же, что установщик и так кладёт в allow:
ваши адреса (owner.txt), серверы ddos.json и свой адрес сторожа. Ноды и точки проверки сюда не входят: адрес выхода
ноды — это трафик клиентов VPN, а свой в allow проходит мимо калитки и блокировок. Щит хранит список отдельно от allow
установщика (config.json не трогается) — в /etc/storozh-shield/allow-sync.txt — и учитывает везде, где allow: наборы
allow4/6 в ядре (обновляются сразу, без пересоздания таблицы), отказ блокировать, вырезание из списка сканеров.
Сеть шире /24 (IPv4) или /64 (IPv6), зона IPv6, мусор — отказ по строке; пустой итог — список не меняется. Блокировки
адресов, ставших своими, снимаются той же транзакцией nft и из state. Старый сторож команду не шлёт — щит как раньше.

Команды: load | unload | tick | status | block СЕК [--clients] АДРЕС… | unblock all|АДРЕС… | mode watch |
         mode on ЧАСОВ | clients АДРЕС… (кто из них наш клиент) | scanners-load (список сетей на stdin) |
         scan-mode count|drop | scan-clients (наши клиенты, попавшие в список сканеров) |
         allow-sync (список своих адресов от сторожа на stdin)
         --ssh — то же из SSH_ORIGINAL_COMMAND, кроме load/unload/tick (для ключа rf1).
Настройки /etc/storozh-shield/config.json, состояние /var/lib/storozh-shield/state.json (блокировки и режим
переживают перезагрузку). Без внешних зависимостей.
"""
import errno
import ipaddress
import json
import os
import subprocess
import sys
import time

try:
    import fcntl
except ImportError:   # Windows (тесты) — без блокировки
    fcntl = None

VERSION = "1.4.0"
TABLE = "inet storozh_shield"
CONF_FILE = "/etc/storozh-shield/config.json"
STATE_FILE = "/var/lib/storozh-shield/state.json"
LOG_FILE = "/var/log/storozh-shield.log"
CLIENTS_FILE = "/run/storozh-shield/clients.json"
SCANNERS_FILE = "/etc/storozh-shield/scanners.txt"
LOCK_FILE = "/var/lib/storozh-shield/shield-ctl.lock"   # отдельный файл: state.json заменяется через os.replace
LOCK_WAIT = 30
STDIN_MAX = 20 * 2 ** 20   # scanners-load: больше не читаем
ALLOW_SYNC_FILE = "/etc/storozh-shield/allow-sync.txt"   # свои от сторожа (allow-sync), отдельно от config.json
ALLOW_STDIN_MAX = 256 * 1024   # allow-sync: список длиннее — отказ целиком (своих адресов десятки)
ALLOW_SYNC_MAX = 4096          # записей в allow-sync не больше
ALLOW_MIN_PREFIX = {4: 24, 6: 64}   # шире — не свои, а ошибка: свой в allow проходит мимо калитки и блокировок
TABLE_V = "table_v_"       # счётчик table_v_1_4_0: версия, которой собрана таблица в ядре
TICK_TIMER = "storozh-shield-tick.timer"
SCAN_MIN_PREFIX = {4: 16, 6: 28}   # шире — не принимаем (ошибка в списке не должна отрезать полмира)
SCAN_MAX = 100000
DEFAULTS = {"iface": "", "rate": 200, "burst": 400, "conns": 5000, "allow": [], "allow_private": True, "max_block": 50,
            "max_block_sec": 86400, "max_on_hours": 6, "client_factor": 5,
            "gate_tcp": [], "gate_udp": [], "gate_extra": []}
# частные сети по стандарту (RFC 1918 и др.: 10/8, 172.16/12 — в т. ч. сети Docker 172.17–172.31, 192.168/16) — не считать
# и не блокировать; allow_private: false — только на полигоне, где «чужие» тоже частные
ALWAYS_ALLOW = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                "::1/128", "fe80::/10", "fc00::/7"]
SUSPECT_TOP = 20


def now():
    return int(time.time())


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def cfg():
    c = dict(DEFAULTS)
    c.update(load_json(CONF_FILE, {}))
    c["allow_sync"] = load_allow_sync()
    return c


def load_allow_sync(path=None):
    """Свои от сторожа из файла allow-sync (проверяются заново: файл могли поправить руками). Нет файла — []."""
    try:
        text = open(path or ALLOW_SYNC_FILE, encoding="utf-8").read()
        return parse_allow_sync(text)[0]
    except (OSError, ValueError):
        return []


def save_state(st, path=None):
    path = path or STATE_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, path)


def log(line):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + line + "\n")
    except OSError:
        pass


def default_iface():
    try:
        for ln in open("/proc/net/route").read().splitlines()[1:]:
            c = ln.split()
            if len(c) > 2 and c[1] == "00000000":
                return c[0]
    except OSError:
        pass
    return ""


# ---------- адреса ----------
def allow_items(c):
    """Свои из config.json по одному: «a, b» и «a,» (запятые, пробелы) разбиваются, а не пропадают молча."""
    out = []
    for x in c.get("allow") or []:
        out += str(x).replace(",", " ").split()
    return out


def allow_bad(c):
    """Записи allow, которые не сеть и не адрес: щит их не знает — показать в status и в журнале."""
    bad = []
    for x in allow_items(c):
        try:
            ipaddress.ip_network(x, strict=False)
        except ValueError:
            bad.append(x[:60])
    return bad


def allow_list(c):
    """Все свои: allow из config.json, allow-sync от сторожа и частные сети."""
    return allow_items(c) + list(c.get("allow_sync") or []) + (ALWAYS_ALLOW if c.get("allow_private", True) else ["127.0.0.0/8", "::1/128"])


def parse_allow_sync(text):
    """Список allow-sync (адрес или сеть в строке, # — комментарий; запятые и пробелы тоже разделяют) ->
    (сети строками, склеенные; отброшено [(запись, почему)]). ValueError — записей больше ALLOW_SYNC_MAX."""
    nets, bad = [], []
    for ln in text.splitlines():
        for x in ln.split("#")[0].replace(",", " ").split():
            if "%" in x:   # зона IPv6 (fe80::1%eth0) — адресом в nft не станет
                bad.append((x[:60], "зона IPv6"))
                continue
            try:
                n = ipaddress.ip_network(x, strict=False)
            except ValueError:
                bad.append((x[:60], "не адрес"))
                continue
            if n.prefixlen < ALLOW_MIN_PREFIX[n.version]:
                bad.append((x, "слишком широкая (шире /%d)" % ALLOW_MIN_PREFIX[n.version]))
            elif n.network_address.is_unspecified or n.is_multicast:
                bad.append((x, "служебный адрес"))
            else:
                nets.append(n)
    if len(nets) > ALLOW_SYNC_MAX:
        raise ValueError("записей больше %d" % ALLOW_SYNC_MAX)
    out = [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses([x for x in nets if x.version == v])]
    return out, bad


def networks(items):
    out4, out6 = [], []
    for x in items:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            continue
        (out4 if n.version == 4 else out6).append(n)
    return list(ipaddress.collapse_addresses(out4)), list(ipaddress.collapse_addresses(out6))


def block_key(addr):
    """Адрес для блокировки: IPv4 как есть, IPv6 — сеть /64 (адрес внутри /64 клиент меняет сам). ValueError — не адрес."""
    a = ipaddress.ip_address(str(addr).strip())
    if a.version == 6:
        if a.ipv4_mapped:
            a = a.ipv4_mapped
        else:
            return str(ipaddress.ip_network("%s/64" % a, strict=False).network_address)
    return str(a)


def load_clients(path=None):
    d = load_json(path or CLIENTS_FILE, {})
    return d.get("clients", {}) if isinstance(d, dict) else {}


def check_block(addrs, c, clients=None, with_clients=False):
    """-> (годные ключи, [(адрес, почему нельзя)]). Наших клиентов — только при with_clients."""
    allow4, allow6 = networks(allow_list(c))
    clients = clients if clients is not None else {}
    ok, bad = [], []
    for x in addrs:
        try:
            k = block_key(x)
            a = ipaddress.ip_address(k)
        except ValueError:
            bad.append((x, "не адрес"))
            continue
        if (a.is_private and c.get("allow_private", True)) or a.is_loopback or a.is_multicast or a.is_reserved or a.is_unspecified or a.is_link_local:
            bad.append((x, "частный или служебный"))
        elif a.version == 4 and any(a in n for n in allow4):
            bad.append((x, "в списке своих"))
        elif a.version == 6 and any(n.overlaps(ipaddress.ip_network("%s/64" % k)) for n in allow6):
            # блокируется вся /64: отказ, если в ней есть хоть один свой адрес (временные адреса SLAAC владельца)
            bad.append((x, "в списке своих"))
        elif k in clients and not with_clients:
            bad.append((x, "наш клиент"))
        elif k not in ok:
            ok.append(k)
    if len(ok) > int(c["max_block"]):
        bad += [(k, "больше %d за раз" % c["max_block"]) for k in ok[c["max_block"]:]]
        ok = ok[:c["max_block"]]
    return ok, bad


# ---------- таблица ----------
def render(c, iface, mode="watch", scan_mode="count"):
    """Текст для nft -f: таблица целиком (пересоздаётся). Блокировки добавляются отдельно (restore).
    Сканеры — в pre, после `ct state != new return`: до conntrack резались бы и ответы на наши исходящие
    соединения. Свои (allow) и клиенты уходят раньше проверки сканеров: клиент из списка сканеров не режется и в
    count не считается попаданием, а только в scan_clients. jump scan (не goto): в count после счёта адрес
    сканера проходит и проверку порогов, как раньше.
    Пакеты ct invalid от сканеров (FIN/NULL/XMAS, непрошеный SYN-ACK — conntrack их не принимает) уходят в scan
    отдельным правилом до `ct state != new return`: в drop режутся, в count считаются. Ответы на наши соединения —
    established/related, их это правило не видит; наши клиенты из списка не трогаются и здесь.
    Счётчик table_v_<версия> — отметка, какой версией собрана таблица (status.table_v)."""
    allow4, allow6 = networks(allow_list(c))
    rate, burst, conns, k = int(c["rate"]), int(c["burst"]), int(c["conns"]), max(int(c.get("client_factor", 5)), 1)
    m6 = "ip6 saddr & ffff:ffff:ffff:ffff::"

    def elems(ns):
        return (" elements = { %s };" % ", ".join(str(n) for n in ns)) if ns else ""
    enforce = "\t\tcounter name dropped_shield drop\n" if mode == "on" else ""
    ports = lambda xs: (" elements = { %s };" % ", ".join(str(int(x)) for x in xs)) if xs else ""   # noqa: E731
    g4, g6 = networks(list(c.get("gate_extra") or []))
    scan_drop = "\t\tcounter name scan_dropped drop\n" if scan_mode == "drop" else ""
    return f"""table {TABLE}
delete table {TABLE}
table {TABLE} {{
	set allow4 {{ type ipv4_addr; flags interval; auto-merge;{elems(allow4)} }}
	set allow6 {{ type ipv6_addr; flags interval; auto-merge;{elems(allow6)} }}
	set blocked4 {{ type ipv4_addr; flags timeout; size 65536; }}
	set blocked6 {{ type ipv6_addr; flags timeout; size 65536; }}
	set flood4 {{ type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65536; }}
	set flood6 {{ type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65536; }}
	set conns4 {{ type ipv4_addr; flags dynamic; size 65536; }}
	set conns6 {{ type ipv6_addr; flags dynamic; size 65536; }}
	set suspects4 {{ type ipv4_addr; flags dynamic,timeout; timeout 10m; size 8192; }}
	set suspects6 {{ type ipv6_addr; flags dynamic,timeout; timeout 10m; size 8192; }}
	set clients4 {{ type ipv4_addr; size 262144; }}
	set clients6 {{ type ipv6_addr; size 65536; }}
	set flood_c4 {{ type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65536; }}
	set flood_c6 {{ type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65536; }}
	set conns_c4 {{ type ipv4_addr; flags dynamic; size 65536; }}
	set conns_c6 {{ type ipv6_addr; flags dynamic; size 65536; }}
	counter over_rate {{ }}
	counter over_conns {{ }}
	counter dropped_blocked {{ }}
	counter dropped_shield {{ }}
	set scanners4 {{ type ipv4_addr; flags interval; size 131072; }}
	set scanners6 {{ type ipv6_addr; flags interval; size 16384; }}
	set scan_seen4 {{ type ipv4_addr; flags dynamic,timeout; timeout 24h; size 65536; }}
	set scan_seen6 {{ type ipv6_addr; flags dynamic,timeout; timeout 24h; size 65536; }}
	counter scan_hits {{ }}
	counter scan_dropped {{ }}
	counter scan_clients {{ }}
	counter {table_v_name()} {{ }}
	counter in_tcp {{ }}
	counter in_udp {{ }}
	counter in_icmp {{ }}
	counter gate_dropped {{ }}
	set newports {{ type inet_proto . inet_service; flags dynamic,timeout; timeout 2m; size 4096; }}
	set gate_tcp {{ type inet_service;{ports(c.get("gate_tcp") or [])} }}
	set gate_udp {{ type inet_service;{ports(c.get("gate_udp") or [])} }}
	set gate4 {{ type ipv4_addr; flags interval; auto-merge;{elems(g4)} }}
	set gate6 {{ type ipv6_addr; flags interval; auto-merge;{elems(g6)} }}
	chain raw_pre {{
		type filter hook prerouting priority -300; policy accept;
		iifname != "{iface}" return
		meta l4proto tcp counter name in_tcp
		meta l4proto udp counter name in_udp
		meta l4proto {{ icmp, ipv6-icmp }} counter name in_icmp
		ip saddr @allow4 return
		ip6 saddr @allow6 return
		tcp dport @gate_tcp ip saddr != @gate4 counter name gate_dropped drop
		udp dport @gate_udp ip saddr != @gate4 counter name gate_dropped drop
		tcp dport @gate_tcp ip6 saddr != @gate6 counter name gate_dropped drop
		udp dport @gate_udp ip6 saddr != @gate6 counter name gate_dropped drop
		ip saddr @blocked4 counter name dropped_blocked drop
		{m6} @blocked6 counter name dropped_blocked drop
	}}
	chain scan {{
		counter name scan_hits
{scan_drop}	}}
	chain pre {{
		type filter hook prerouting priority -150; policy accept;
		iifname != "{iface}" return
		ct state invalid ip saddr @scanners4 ip saddr != @allow4 ip saddr != @clients4 update @scan_seen4 {{ ip saddr counter }} jump scan
		ct state invalid ip6 saddr @scanners6 ip6 saddr != @allow6 {m6} != @clients6 update @scan_seen6 {{ ip6 saddr counter }} jump scan
		ct state != new return
		meta l4proto {{ tcp, udp }} update @newports {{ meta l4proto . th dport counter }}
		ip saddr @allow4 return
		ip6 saddr @allow6 return
		ip saddr @clients4 ip saddr @scanners4 counter name scan_clients
		{m6} @clients6 ip6 saddr @scanners6 counter name scan_clients
		ip saddr @clients4 goto pre_clients
		{m6} @clients6 goto pre_clients
		ip saddr @scanners4 update @scan_seen4 {{ ip saddr counter }} jump scan
		ip6 saddr @scanners6 update @scan_seen6 {{ ip6 saddr counter }} jump scan
		add @flood4 {{ ip saddr limit rate over {rate}/second burst {burst} packets }} update @suspects4 {{ ip saddr counter }} counter name over_rate jump enforce
		add @flood6 {{ {m6} limit rate over {rate}/second burst {burst} packets }} update @suspects6 {{ {m6} counter }} counter name over_rate jump enforce
		add @conns4 {{ ip saddr ct count over {conns} }} update @suspects4 {{ ip saddr counter }} counter name over_conns jump enforce
		add @conns6 {{ {m6} ct count over {conns} }} update @suspects6 {{ {m6} counter }} counter name over_conns jump enforce
	}}
	chain pre_clients {{
		add @flood_c4 {{ ip saddr limit rate over {rate * k}/second burst {burst * k} packets }} update @suspects4 {{ ip saddr counter }} counter name over_rate jump enforce
		add @flood_c6 {{ {m6} limit rate over {rate * k}/second burst {burst * k} packets }} update @suspects6 {{ {m6} counter }} counter name over_rate jump enforce
		add @conns_c4 {{ ip saddr ct count over {conns * k} }} update @suspects4 {{ ip saddr counter }} counter name over_conns jump enforce
		add @conns_c6 {{ {m6} ct count over {conns * k} }} update @suspects6 {{ {m6} counter }} counter name over_conns jump enforce
	}}
	chain enforce {{
{enforce}	}}
}}
"""


def table_v_name(v=None):
    return TABLE_V + (v or VERSION).replace(".", "_")


def nft(args, inp=None):
    try:
        # LC_ALL=C: table_state() узнаёт «таблицы нет» по английскому тексту ошибки
        r = subprocess.run(["nft"] + args, input=inp, capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, LC_ALL="C"))
    except subprocess.TimeoutExpired:
        # сбой nft, как и прочие: не роняет команду мимо обработчиков RuntimeError
        raise RuntimeError("nft %s: нет ответа 30 с" % " ".join(args[:3]))
    if r.returncode != 0:
        raise RuntimeError("nft %s: %s" % (" ".join(args[:3]), (r.stderr or "").strip()[:300]))
    return r.stdout


def current_mode(st, t=None):
    t = t or now()
    return "on" if st.get("mode") == "on" and int(st.get("until") or 0) > t else "watch"


def enforce_drops():
    """Режет ли сейчас ядро сверх порога (в цепочке enforce есть drop). None — таблицы или цепочки нет."""
    try:
        out = nft(["list", "chain", TABLE, "enforce"])
    except RuntimeError:
        return None
    return any(ln.strip().endswith("drop") for ln in (out or "").splitlines())


def table_state():
    """Есть ли таблица в ядре: True; False — nft ответил «No such file or directory»; None — nft сбоит иначе
    (таймаут, нет nft, …): про таблицу ничего не известно. -t — без элементов наборов (их сотни тысяч)."""
    try:
        nft(["-t", "list", "table", TABLE])
        return True
    except RuntimeError as e:
        return False if "No such file or directory" in str(e) else None


def tick_timer_state():
    """systemctl is-active таймера tick: active / inactive / failed / … ; unknown — спросить не удалось."""
    try:
        r = subprocess.run(["systemctl", "is-active", TICK_TIMER], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return (r.stdout or "").strip()[:20] or "unknown"


def expire_on(c, st):
    """Режим on с вышедшим сроком — снять сейчас, не дожидаясь tick: таймер мог встать. -> True, если снят."""
    if st.get("mode") != "on" or current_mode(st) == "on":
        return False
    try:
        set_mode(c, st, "watch")
    except RuntimeError:
        if table_state() is not False:
            raise   # таблица есть или nft сбоит иначе — ядро, может быть, ещё режет: state не трогаем, ошибка в ответе
        st["mode"], st["until"] = "watch", 0        # таблицы точно нет — резать нечему, в state записать правду
        save_state(st)
    log("mode on истёк — снова наблюдение")
    return True


def live_blocks(st, t=None):
    t = t or now()
    return {k: v for k, v in (st.get("blocks") or {}).items() if int(v) > t}


def add_elements(blocks, t=None):
    t = t or now()
    for fam in (4, 6):
        el = ["%s timeout %ds" % (k, max(int(v) - t, 1)) for k, v in blocks.items()
              if ipaddress.ip_address(k).version == fam]
        if el:
            nft(["add", "element", TABLE, "blocked%d" % fam, "{ %s }" % ", ".join(el)])


def clients_nft(clients):
    """Текст для nft -f: набор клиентов заново, одной транзакцией (пишет и сборщик)."""
    v4 = [k for k in clients if ":" not in k]
    v6 = [k for k in clients if ":" in k]
    out = ["flush set %s clients4" % TABLE, "flush set %s clients6" % TABLE]
    for name, items in (("clients4", v4), ("clients6", v6)):
        for i in range(0, len(items), 2000):
            out.append("add element %s %s { %s }" % (TABLE, name, ", ".join(items[i:i + 2000])))
    return "\n".join(out) + "\n"


def allow_nft(c):
    """Текст для nft -f: наборы allow4/6 заново (config.json + allow-sync + частные), одной транзакцией — без
    пересоздания таблицы: блокировки, счётчики и «подозрительные» остаются."""
    allow4, allow6 = networks(allow_list(c))
    out = ["flush set %s allow4" % TABLE, "flush set %s allow6" % TABLE]
    for name, items in (("allow4", allow4), ("allow6", allow6)):
        items = [str(n) for n in items]
        for i in range(0, len(items), 2000):
            out.append("add element %s %s { %s }" % (TABLE, name, ", ".join(items[i:i + 2000])))
    return "\n".join(out) + "\n"


def kernel_blocks():
    """Ключи из наборов blocked4/6 в ядре (там бывает и то, чего нет в state). Не прочиталось — []."""
    out = []
    for fam in (4, 6):
        name = "blocked%d" % fam
        try:
            out += [a for a, _ in parse_set(json.loads(nft(["-j", "list", "set", TABLE, name])), name)]
        except (RuntimeError, ValueError):
            pass
    return out


def own_blocked(keys, c):
    """Ключи блокировок, попавшие в свои: IPv4 — адрес внутри своей сети, IPv6 — блокируемая /64 пересекается со своей
    (те же правила, что у отказа блокировать в check_block). Порядок сохраняется, повторы убираются."""
    allow4, allow6 = networks(allow_list(c))
    out = []
    for k in dict.fromkeys(str(x) for x in keys):
        try:
            a = ipaddress.ip_address(k)
        except ValueError:
            continue
        if a.version == 4:
            hit = any(a in n for n in allow4)
        else:
            hit = any(n.overlaps(ipaddress.ip_network("%s/64" % a, strict=False)) for n in allow6)
        if hit:
            out.append(k)
    return out


def unblock_nft(keys):
    """Текст для nft -f: снять блокировки keys. Перед delete — add того же элемента: add существующего не ошибка, а
    delete отсутствующего (срок вышел секундой раньше) уронил бы всю транзакцию вместе с обновлением allow4/6."""
    out = []
    for k in keys:
        name = "blocked%d" % ipaddress.ip_address(k).version
        out.append("add element %s %s { %s timeout 1s }" % (TABLE, name, k))
        out.append("delete element %s %s { %s }" % (TABLE, name, k))
    return "".join(x + "\n" for x in out)


def cmd_allow_sync(c, text, st=None):
    """allow-sync: свои от сторожа. Сначала ядро (если таблица есть), потом файл: при сбое nft файл остаётся прежним,
    и в нём то, что на самом деле действует. Таблицы нет — только файл (load подхватит).
    Блокировки адресов, ставших своими (из state и из ядра), снимаются тем же nft -f, что обновляет allow4/6, и
    убираются из state: иначе status и кнопки показывали бы своего заблокированным до конца срока."""
    if len(text) > ALLOW_STDIN_MAX:
        raise ValueError("список больше %d байт — не принимаю" % ALLOW_STDIN_MAX)
    nets, bad = parse_allow_sync(text)
    if not nets:
        raise ValueError("пустой список — не меняю")
    st = st if st is not None else {}
    blocks = live_blocks(st)
    c2 = dict(c, allow_sync=nets)
    applied = table_state() is not False
    freed = own_blocked(list(blocks) + (kernel_blocks() if applied else []), c2)
    if applied:
        nft(["-f", "-"], allow_nft(c2) + unblock_nft(freed))
    c["allow_sync"] = nets
    os.makedirs(os.path.dirname(ALLOW_SYNC_FILE), exist_ok=True)
    tmp = ALLOW_SYNC_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join("%s\n" % n for n in nets))
    os.replace(tmp, ALLOW_SYNC_FILE)
    if freed:
        for k in freed:
            blocks.pop(k, None)
        st["blocks"] = blocks
        save_state(st)
    log("allow-sync: своих %d, в ядре %s, отброшено %d%s" % (
        len(nets), "да" if applied else "нет таблицы", len(bad),
        ("; сняты блокировки своих: " + " ".join(freed)) if freed else ""))
    return {"ok": True, "n": len(nets), "applied": applied, "refused": bad[:20], "refused_total": len(bad),
            "unblocked": freed}


# ---------- сканеры ----------
def parse_scanners(text, c):
    """Текст (сеть в строке, # — комментарий) -> (сети v4, сети v6, отброшено [(строка, почему)]). Свои вырезаются."""
    nets, bad = {4: [], 6: []}, []
    for ln in text.splitlines():
        x = ln.split("#")[0].strip()
        if not x:
            continue
        try:
            n = ipaddress.ip_network(x, strict=False)
        except ValueError:
            bad.append((x[:60], "не сеть"))
            continue
        if n.prefixlen < SCAN_MIN_PREFIX[n.version]:
            bad.append((x, "слишком широкая (шире /%d)" % SCAN_MIN_PREFIX[n.version]))
            continue
        nets[n.version].append(n)
    allow4, allow6 = networks(allow_list(c))
    out = {}
    for v, allow in ((4, allow4), (6, allow6)):
        res = []
        for n in ipaddress.collapse_addresses(nets[v]):
            parts = [n]
            for a in allow:
                nxt = []
                for p_ in parts:
                    if p_.overlaps(a):
                        if a.supernet_of(p_):
                            bad.append((str(p_), "в списке своих"))
                        else:
                            nxt += list(p_.address_exclude(a))
                            bad.append((str(p_), "вырезаны свои " + str(a)))
                    else:
                        nxt.append(p_)
                parts = nxt
            res += parts
        out[v] = list(ipaddress.collapse_addresses(res))
    if len(out[4]) + len(out[6]) > SCAN_MAX:
        raise ValueError("сетей больше %d" % SCAN_MAX)
    return out[4], out[6], bad


def scanners_nft(v4, v6):
    lines = ["flush set %s scanners4" % TABLE, "flush set %s scanners6" % TABLE]
    for name, items in (("scanners4", v4), ("scanners6", v6)):
        items = [str(n) for n in items]
        for i in range(0, len(items), 2000):
            lines.append("add element %s %s { %s }" % (TABLE, name, ", ".join(items[i:i + 2000])))
    return "\n".join(lines) + "\n"


def cmd_scanners_load(c, text):
    v4, v6, bad = parse_scanners(text, c)
    if not v4 and not v6:
        raise ValueError("пустой список — не загружаю")
    nft(["-f", "-"], scanners_nft(v4, v6))
    os.makedirs(os.path.dirname(SCANNERS_FILE), exist_ok=True)
    tmp = SCANNERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join("%s\n" % n for n in v4 + v6))
    os.replace(tmp, SCANNERS_FILE)
    log("scanners-load: v4 %d, v6 %d, отброшено %d" % (len(v4), len(v6), len(bad)))
    return {"ok": True, "v4": len(v4), "v6": len(v6), "refused": bad[:20], "refused_total": len(bad)}


def scan_mode(st):
    return "drop" if st.get("scan_mode") == "drop" else "count"


def cmd_scan_mode(c, st, mode):
    if mode not in ("count", "drop"):
        raise ValueError("режим сканеров — count или drop")
    st["scan_mode"] = mode
    nft(["flush", "chain", TABLE, "scan"])
    nft(["add", "rule", TABLE, "scan", "counter", "name", "scan_hits"])
    if mode == "drop":
        nft(["add", "rule", TABLE, "scan", "counter", "name", "scan_dropped", "drop"])
    save_state(st)
    log("scan-mode %s" % mode)
    return {"ok": True, "scan_mode": mode}


def load_scanner_nets():
    by_len = {}
    try:
        for ln in open(SCANNERS_FILE, encoding="utf-8"):
            try:
                n = ipaddress.ip_network(ln.strip())
            except ValueError:
                continue
            by_len.setdefault((n.version, n.prefixlen), set()).add(int(n.network_address))
    except OSError:
        pass
    return by_len


def in_scanners(addr, by_len):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    bits = 32 if a.version == 4 else 128
    for (v, plen), nets in by_len.items():
        if v == a.version and (int(a) >> (bits - plen) << (bits - plen)) in nets:
            return True
    return False


ACCESS_LOG = "/var/log/remnanode/access.log"


def full_map(data):
    if not isinstance(data, dict) or not isinstance(data.get("clients"), dict):
        return False
    start, checked = data.get("continuous_since"), data.get("checked")
    if type(start) is not int or type(checked) is not int or not (0 < start <= checked-86400 and -1 <= time.time()-checked <= 145):
        return False
    try:
        log = os.stat(ACCESS_LOG)
        return log.st_size == data.get("pos") and log.st_ino == data.get("ino")
    except OSError:
        return False


def client_view(data):
    """Extend a monitoring snapshot in memory. Never update the map used for blocking."""
    if full_map(data):
        return data["clients"], True
    clients = data.get("clients") if isinstance(data, dict) else None
    if not isinstance(clients, dict):
        return {}, False
    start, checked = data.get("continuous_since"), data.get("checked")
    pos = data.get("pos")
    if (type(start) is not int or type(checked) is not int or type(pos) is not int
            or type(data.get("ino")) is not int or pos < 0
            or not (0 < start <= checked - 86400 and -1 <= time.time() - checked <= 145)):
        return clients, False
    import calendar
    import stat
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(ACCESS_LOG, flags), "rb") as log:
            st = os.fstat(log.fileno())
            length = st.st_size - pos
            if (not stat.S_ISREG(st.st_mode) or st.st_ino != data["ino"]
                    or not 0 < length <= 262144 or st.st_nlink != 1
                    or (os.name == "posix" and (st.st_uid != os.geteuid() or st.st_mode & 0o022))):
                return clients, False
            if pos:
                log.seek(pos - 1)
                if log.read(1) != b"\n":
                    return clients, False
            tail = log.read(length)
            if len(tail) != length or not tail.endswith(b"\n") or tail.count(b"\n") > 1024:
                return clients, False
            result = clients.copy()
            for line in tail.decode("utf8").splitlines():
                head, src = line.split(" from ", 1)
                endpoint, action = src.split(" ", 1)
                if action.startswith("rejected "):
                    continue
                if not action.startswith("accepted ") or " email: " not in action:
                    return clients, False
                addr, port = endpoint.removeprefix("tcp:").removeprefix("udp:").rsplit(":", 1)
                if not port.isdecimal() or not 0 < int(port) < 65536:
                    return clients, False
                key = block_key(addr.strip("[]"))
                ts = calendar.timegm(time.strptime(head[:19], "%Y/%m/%d %H:%M:%S"))
                if not checked - 86400 <= ts <= time.time() + 15:
                    return clients, False
                old = result.get(key, [0, "", 0])
                # Do not export new identities from the journal.
                result[key] = [max(ts, old[0]), old[1] if len(old) > 1 else "", (old[2] if len(old) > 2 else 0) + 1]
            end = os.stat(ACCESS_LOG, follow_symlinks=False)
            if os.path.samestat(st, end) and st.st_size == end.st_size and st.st_mtime_ns == end.st_mtime_ns:
                return result, True
    except (OSError, ValueError, TypeError, IndexError, KeyError, OverflowError):
        pass
    return clients, False


def cmd_scan_clients():
    """Наши клиенты (по журналу Xray за сутки), чьи адреса попали в список сканеров."""
    by_len, out = load_scanner_nets(), {}
    data = load_json(CLIENTS_FILE, None)
    if not isinstance(data, dict) or not isinstance(data.get("clients"), dict):
        return {"ok": True, "clients": {}, "coverage": "unavailable"}
    if not by_len:
        return {"ok": True, "clients": {}, "coverage": "no_lists"}
    # File timestamps can lead the process clock by a fraction of a second.
    if not -1 <= time.time() - os.stat(CLIENTS_FILE).st_mtime <= 600:
        return {"ok": True, "clients": {}, "coverage": "stale"}
    clients, full = client_view(data)
    for k, v in clients.items():
        if in_scanners(k, by_len):
            out[k] = {"user": v[1] if len(v) > 1 else "", "last": v[0], "n": v[2] if len(v) > 2 else 0}
    return {"ok": True, "clients": out, "coverage": "ok" if full else "partial",
            "checked": len(clients)}


def cmd_load(c, st):
    iface = c.get("iface") or default_iface()
    if not iface:
        raise RuntimeError("нет внешнего интерфейса")
    st["blocks"] = live_blocks(st)
    mode = current_mode(st)
    if mode == "watch":
        if st.get("mode") == "on":
            log("load: mode on истёк — снова наблюдение")
        st["mode"], st["until"] = "watch", 0
    if allow_bad(c):
        log("allow: не адреса, щит их не знает: %s" % " ".join(allow_bad(c)[:10]))
    nft(["-f", "-"], render(c, iface, mode, scan_mode(st)))
    add_elements(st["blocks"])
    try:
        sc = open(SCANNERS_FILE, encoding="utf-8").read()
        v4, v6, _ = parse_scanners(sc, c)
        nft(["-f", "-"], scanners_nft(v4, v6))
    except OSError:
        pass
    except (ValueError, RuntimeError) as e:
        log("сканеры не загружены: %s" % e)
    cl = load_clients()
    if cl:
        try:
            nft(["-f", "-"], clients_nft(cl))
        except RuntimeError as e:
            log("клиенты не загружены: %s" % e)
    save_state(st)
    return {"ok": True, "iface": iface, "mode": mode, "blocked": len(st["blocks"]), "clients": len(cl)}


def set_mode(c, st, mode, hours=0):
    if mode == "on":
        hours = float(hours)
        if not 0 < hours <= float(c["max_on_hours"]):
            raise ValueError("часов — от 0 до %s" % c["max_on_hours"])
        until = now() + int(hours * 3600)
        nft(["flush", "chain", TABLE, "enforce"])
        nft(["add", "rule", TABLE, "enforce", "counter", "name", "dropped_shield", "drop"])
        st["mode"], st["until"] = "on", until
    else:
        nft(["flush", "chain", TABLE, "enforce"])
        # state меняем только после nft: при ошибке в state остаётся то, что на самом деле в ядре
        st["mode"], st["until"] = "watch", 0
    save_state(st)
    log("mode %s %s" % (st["mode"], st["until"]))
    return {"ok": True, "mode": st["mode"], "until": st["until"]}


def cmd_block(c, st, sec, addrs):
    with_clients = "--clients" in addrs
    addrs = [a for a in addrs if a != "--clients"]
    sec = int(sec)
    if not 60 <= sec <= int(c["max_block_sec"]):
        raise ValueError("срок — от 60 до %s секунд" % c["max_block_sec"])
    ok, bad = check_block(addrs, c, load_clients(), with_clients)
    until = now() + sec
    if ok:
        add_elements({k: until for k in ok})
        st.setdefault("blocks", {}).update({k: until for k in ok})
        st["blocks"] = live_blocks(st)
        save_state(st)
        log("block %ds%s %s" % (sec, " (с клиентами)" if with_clients else "", " ".join(ok)))
    return {"ok": True, "blocked": ok, "until": until, "refused": bad}


def cmd_unblock(c, st, addrs):
    blocks = live_blocks(st)
    if addrs == ["all"]:
        keys = list(blocks)
        nft(["flush", "set", TABLE, "blocked4"])
        nft(["flush", "set", TABLE, "blocked6"])
    else:
        keys = []
        for x in addrs:
            try:
                k = block_key(x)
            except ValueError:
                continue
            if k in keys:   # повтор адреса: второй delete в nft упал бы ошибкой
                continue
            # снимаем в ядре и то, чего нет в state (блок, записанный в обход state до блокировки команд);
            # нет элемента в ядре (срок вышел секундой раньше) — не ошибка, из state всё равно убрать
            try:
                nft(["delete", "element", TABLE, "blocked%d" % ipaddress.ip_address(k).version, "{ %s }" % k])
                gone = True
            except RuntimeError:
                gone = False
            if gone or k in blocks:
                keys.append(k)
    for k in keys:
        blocks.pop(k, None)
    st["blocks"] = blocks
    save_state(st)
    log("unblock %s" % " ".join(keys))
    return {"ok": True, "unblocked": keys}


def cmd_clients(addrs):
    """Кто из адресов — наш клиент: {адрес: {user, last, n, node}}."""
    data = load_json(CLIENTS_FILE, None) or {}
    cl, full = client_view(data)
    out = {}
    for x in addrs:
        try:
            k = block_key(x)
        except ValueError:
            continue
        if k in cl:
            v = cl[k]
            out[x] = {"user": v[1] if len(v) > 1 else "", "last": v[0], "n": v[2] if len(v) > 2 else 0}
    return {"ok": True, "clients": out, "known": len(cl), "coverage": "ok" if full else "partial"}


def parse_set(js, name):
    """nft -j list set … -> [(адрес, пакетов)] (у «подозрительных» — счётчик сверх порога)."""
    out = []
    for item in js.get("nftables", []):
        s = item.get("set")
        if not s or s.get("name") != name:
            continue
        for e in s.get("elem", []) or []:
            v = e.get("elem", e) if isinstance(e, dict) else e
            addr = v.get("val") if isinstance(v, dict) else v
            if isinstance(addr, dict) and "concat" in addr:   # порт новых соединений: протокол . порт
                pr, port = (addr["concat"] + [None, None])[:2]
                addr = "%s/%s" % ({6: "tcp", 17: "udp"}.get(pr, pr), port)
            pk = 0
            if isinstance(v, dict):
                pk = int(((v.get("counter") or {}).get("packets")) or 0)
            if isinstance(addr, str):
                out.append((addr, pk))
    return out


def parse_counters(js):
    out = {}
    for item in js.get("nftables", []):
        cn = item.get("counter")
        if cn and cn.get("name"):
            out[cn["name"]] = int(cn.get("packets") or 0)
    return out


def cmd_status(c, st, expired=False, expire_err=""):
    """Срез щита. Режим — как в ядре (есть ли drop в enforce), а не только по state; warn — что не так."""
    sus = []
    for fam in (4, 6):
        try:
            sus += parse_set(json.loads(nft(["-j", "list", "set", TABLE, "suspects%d" % fam])), "suspects%d" % fam)
        except (RuntimeError, ValueError):
            return {"ok": False, "loaded": False, "v": VERSION}
    try:
        counters = parse_counters(json.loads(nft(["-j", "list", "counters", "table", TABLE])))
    except (RuntimeError, ValueError):
        counters = None
    table_v = None   # None — счётчики прочесть не удалось; "" — таблица без отметки версии (собрана кодом до неё)
    if counters is not None:
        marks = sorted(k for k in counters if k.startswith(TABLE_V))
        table_v = marks[0][len(TABLE_V):].replace("_", ".") if marks else ""
        for k in marks:
            counters.pop(k)
    counters = counters or {}
    sus.sort(key=lambda x: -x[1])
    seen = []
    for fam in (4, 6):
        try:
            seen += parse_set(json.loads(nft(["-j", "list", "set", TABLE, "scan_seen%d" % fam])), "scan_seen%d" % fam)
        except (RuntimeError, ValueError):
            pass
    seen.sort(key=lambda x: -x[1])
    try:
        nports = sorted(parse_set(json.loads(nft(["-j", "list", "set", TABLE, "newports"])), "newports"), key=lambda x: -x[1])
    except (RuntimeError, ValueError):
        nports = []
    try:
        scan_nets = sum(1 for _ in open(SCANNERS_FILE, encoding="utf-8"))
        scan_updated = int(os.path.getmtime(SCANNERS_FILE))
    except OSError:
        scan_nets, scan_updated = 0, 0
    try:
        sync_updated = int(os.path.getmtime(ALLOW_SYNC_FILE))
    except OSError:
        sync_updated = 0
    mode, warn, timer, enforce = current_mode(st), [], tick_timer_state(), enforce_drops()
    timer_ok = timer in ("active", "unknown")
    if expired:
        warn.append("on истёк, таймер не работает — снят сейчас" if not timer_ok else "on истёк — снят сейчас")
    elif not timer_ok:
        warn.append("таймер tick не работает (%s)" % timer)
    if expire_err:
        warn.append("on истёк, снять не удалось: %s" % expire_err[:150])
    if enforce is not None and enforce != (mode == "on"):
        warn.append("в ядре щит %s, а по state %s" % ("режет" if enforce else "не режет", mode))
        mode = "on" if enforce else "watch"
    if allow_bad(c):
        warn.append("в allow не адреса: %s" % " ".join(allow_bad(c)[:5]))
    if table_v is not None and table_v != VERSION:
        warn.append("таблица в ядре %s, код %s — не пересоздана (shield-ctl load)" % (
            table_v or "без отметки версии", VERSION))
    return {"ok": True, "loaded": True, "v": VERSION, "table_v": table_v, "mode": mode,
            "until": int(st.get("until") or 0), "tick": timer, "warn": warn,
            "scan": {"mode": scan_mode(st), "nets": scan_nets, "updated": scan_updated, "sources": len(seen),
                     "packets": sum(p for _, p in seen), "top": [list(x) for x in seen[:10]],
                     "clients": counters.get("scan_clients", 0)},
            "blocked": sorted(live_blocks(st).items()), "suspects": [list(x) for x in sus[:SUSPECT_TOP]],
            "suspects_total": len(sus), "counters": counters, "clients": len(load_clients()),
            "limits": {"rate": int(c["rate"]), "conns": int(c["conns"])},
            "allow_sync": {"n": len(c.get("allow_sync") or []), "updated": sync_updated},
            "proto": {k: counters.get("in_" + k, 0) for k in ("tcp", "udp", "icmp")},
            "ports": [list(x) for x in nports[:10]],
            "gate": {"tcp": list(c.get("gate_tcp") or []), "udp": list(c.get("gate_udp") or []),
                     "dropped": counters.get("gate_dropped", 0)}}


def cmd_tick(c, st):
    changed = expire_on(c, st)
    blocks = live_blocks(st)
    if blocks != (st.get("blocks") or {}):
        st["blocks"] = blocks
        save_state(st)
        changed = True
    return {"ok": True, "changed": changed}


SSH_ALLOWED = ("status", "block", "unblock", "mode", "clients", "scanners-load", "scan-mode", "scan-clients",
               "allow-sync")
STDIN_CMDS = {"scanners-load": STDIN_MAX, "allow-sync": ALLOW_STDIN_MAX + 1}   # +1: длиннее предела — отказ, а не обрезка


def expire_step(c, st):
    """expire_on для обычной команды: сбой снятия не роняет её, а уходит в ответ. -> (снят ли, текст ошибки)."""
    try:
        return expire_on(c, st), ""
    except RuntimeError as e:
        log("mode on истёк, снять не удалось: %s" % str(e)[:200])
        return False, str(e)


def dispatch(argv, c, st, data=None):
    """data — список сетей для scanners-load или allow-sync, прочитанный до блокировки (main)."""
    if not argv:
        raise ValueError("нет команды")
    cmd, a = argv[0], argv[1:]
    expired, expire_err = False, ""
    if cmd not in ("load", "unload", "tick"):   # load и tick снимают истёкшее сами
        expired, expire_err = expire_step(c, st)
    if cmd == "load":
        return cmd_load(c, st)
    if cmd == "unload":
        nft(["delete", "table", TABLE])
        return {"ok": True}
    if cmd == "tick":
        return cmd_tick(c, st)
    if cmd == "status":
        return cmd_status(c, st, expired, expire_err)
    if cmd == "block" and len(a) >= 2:
        return cmd_block(c, st, a[0], a[1:])
    if cmd == "clients" and a:
        return cmd_clients(a)
    if cmd == "scanners-load" and not a:
        if data is None:
            raise ValueError("список сетей не передан")
        return cmd_scanners_load(c, data)
    if cmd == "allow-sync" and not a:
        if data is None:
            raise ValueError("список своих не передан")
        # Re-read under the shared lock. A staged role split must not be overwritten
        # by a sync request that started before the local transaction.
        current = cfg()
        if current.get("split_trust"):
            proposed, bad = parse_allow_sync(data)
            existing = allow_items(current) + current["allow_sync"]
            if bad or not proposed or networks(proposed) != networks(existing):
                raise ValueError("split trust: address change requires local review")
            return {"ok": True, "applied": table_state() is not False, "n": len(existing),
                    "refused_total": 0, "unblocked": [], "unchanged": True}
        return cmd_allow_sync(c, data, st)
    if cmd == "scan-mode" and len(a) == 1:
        return cmd_scan_mode(c, st, a[0])
    if cmd == "scan-clients" and not a:
        return cmd_scan_clients()
    if cmd == "unblock" and a:
        return cmd_unblock(c, st, a)
    if cmd == "mode" and a and a[0] == "watch":
        return set_mode(c, st, "watch")
    if cmd == "mode" and len(a) == 2 and a[0] == "on":
        return set_mode(c, st, "on", a[1])
    raise ValueError("не понимаю: %s" % " ".join(argv)[:100])


def ssh_argv(original):
    """SSH_ORIGINAL_COMMAND -> argv; только разрешённые команды, только простые слова (без кавычек и подстановок)."""
    parts = (original or "").split()
    if not parts or parts[0] not in SSH_ALLOWED or "--clients" in parts:
        raise ValueError("команда не разрешена")
    if len(parts) > 60 or any(not all(ch.isalnum() or ch in ".:-_" for ch in p) for p in parts):
        raise ValueError("недопустимые символы")
    return parts


class Busy(RuntimeError):
    pass


def lock(path=None, wait=None, flock=None, *, read_only=False):
    """Исключительная блокировка на всё время команды: tick, block, mode и прочие не перетирают state.json
    друг друга. Ждём до wait секунд, потом Busy. -> дескриптор (закрыть — снять блокировку) или None (нет fcntl)."""
    flock = flock or (fcntl.flock if fcntl else None)
    if flock is None:
        return None
    path, wait = path or LOCK_FILE, LOCK_WAIT if wait is None else wait
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if read_only:
        import stat
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            # Bootstrap only on a writable filesystem, never use a second lock.
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                    or meta.st_mode & 0o022 or meta.st_nlink != 1):
                raise ValueError("unsafe lock")
        except BaseException:
            os.close(fd)
            raise
    else:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    ex, nb = getattr(fcntl, "LOCK_EX", 2), getattr(fcntl, "LOCK_NB", 4)
    deadline = time.monotonic() + wait
    while True:
        try:
            flock(fd, ex | nb)
            if read_only and not os.path.samestat(meta, os.stat(path, follow_symlinks=False)):
                raise OSError(errno.ESTALE, "lock changed")
            return fd
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                os.close(fd)
                raise
        if time.monotonic() >= deadline:
            os.close(fd)
            raise Busy("щит занят другой командой дольше %d с — повторите позже" % wait)
        time.sleep(0.2)


def unlock(fd):
    if fd is not None:
        os.close(fd)


def main(argv):
    c, fd = cfg(), None
    try:
        remote = argv[:1] == ["--ssh"]
        if remote:
            argv = ssh_argv(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
            log("ssh: " + " ".join(argv)[:300])
        # список сканеров и allow-sync — до блокировки: зависшая передача по SSH (обрыв без FIN, EOF не придёт) держит
        # только эту команду, а tick, status и кнопки работают
        data = sys.stdin.read(STDIN_CMDS[argv[0]]) if len(argv) == 1 and argv[0] in STDIN_CMDS else None
        fd = lock(read_only=argv[:1] in (["clients"], ["scan-clients"]))
        if remote and argv[:1] == ["block"] and not full_map(load_json(CLIENTS_FILE, None)):
            raise ValueError("нет полной свежей карты клиентов")
        st = load_json(STATE_FILE, {})   # state — только под блокировкой: иначе перетрём то, что записал соседний вызов
        st = st if isinstance(st, dict) else {}
        if argv[:1] == ["status"]:
            # status зовёт сборщик раз в минуту (под CPUQuota): под блокировкой только снятие истёкшего on с записью
            # state, а nft list и сбор сведений — без неё, чтобы tick и кнопки его не ждали
            expired, expire_err = expire_step(c, st)
            unlock(fd)
            fd = None
            res = cmd_status(c, st, expired, expire_err)
        else:
            res = dispatch(argv, c, st, data)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        res = {"ok": False, "error": str(e)[:300]}
    finally:
        unlock(fd)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
