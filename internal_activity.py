"""Bounded local analysis of authenticated Xray requests. No active probes."""
from collections import Counter, defaultdict
import ipaddress
import time
import re
import stat

import inventory as inv
import node_beacon as beacon

LIMIT = 16 << 20
MAX_ROWS = 80000
MAX_USERS = 5000
MAX_EVENTS = 12000
WINDOW = 300
HEADER = re.compile(r"^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]{1,9})? from (?:tcp:|udp:)?(\[[0-9A-Fa-f:.]+\]|[0-9.]+):([0-9]{1,5}) accepted ")
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                         "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10")))


def address(raw):
    a = ipaddress.ip_address(raw)
    return getattr(a, "ipv4_mapped", None) or a


def parse(line, cache):
    head = HEADER.match(line)
    if not head or not 1 <= int(head[3]) <= 65535 or not line.isprintable():
        return None
    try:
        src = address(head[2].strip("[]"))
        parsed = beacon.tor_parse(line, cache)
        if not parsed:
            return None
        minute, uid, proto, host, port, tag = parsed
        second = int(head[1][-2:])
        if second > 59 or not 1 <= port <= 65535 or not uid.isascii():
            return None
        try:
            dest = address(host)
        except ValueError:
            dest = None  # Never resolve or retain names.
        return minute*60 + second, uid, str(src), proto, dest, port, tag.upper()
    except (ValueError, OverflowError):
        return None


class Window:
    def __init__(self):
        self.by_host = defaultdict(set)
        self.by_service = defaultdict(set)
        self.sources = set()
        self.by_second = Counter()
        self.timeline = defaultdict(Counter)
        self.count = self.internal = self.denied = self.protected = self.blocked = 0
        self.names = self.game = self.p2p = 0

    def observe(self, ts, src, proto, dest, port, tag, services):
        self.count += 1
        self.sources.add(src)
        self.by_second[ts] += 1
        self.game += beacon.tor_game(port)
        self.p2p += tag == "TORRENT"
        blocked = tag in ("BLOCK", "BLACKHOLE", "REJECT", "DENY")
        self.blocked += blocked
        entry = self.timeline[ts // 60]
        entry["requests"] += 1
        entry["policy_denied"] += int(blocked)
        entry["p2p"] += int(tag == "TORRENT")
        if dest is None:
            self.names += 1
            return
        protected = any(dest in net and port in ports for net, ports in services)
        if protected or any(dest in net for net in PRIVATE):
            self.internal += 1
            self.protected += protected
            entry["internal"] += 1
            entry["service"] += int(protected)
            self.denied += blocked
        self.by_host[proto, dest].add(port)
        if tag != "TORRENT":
            self.by_service[proto, port].add(dest)

    def evaluate(self, finding):
        out = []
        vertical = max(map(len, self.by_host.values()), default=0)
        horizontal = max((len(addrs) for (_, port), addrs in self.by_service.items()
                          if port not in (53, 80, 443) and not beacon.tor_game(port)), default=0)
        common = max((len(addrs) for (_, port), addrs in self.by_service.items()
                      if port in (53, 80, 443) or beacon.tor_game(port)), default=0)
        if common >= 32:
            out.append(finding("Много адресов на распространённом порту", 0, 0,
                               f"Разных адресов — {common}", "Возможны обновления, игра или звонок"))
        if vertical >= 16:
            out.append(finding("Возможное вертикальное сканирование", 2, 1,
                               f"Портов одного узла по одному протоколу — {vertical}"))
        if horizontal >= 32:
            out.append(finding("Возможное горизонтальное сканирование", 2, 1,
                               f"Адресов на одном порту — {horizontal}",
                               "Есть признаки P2P" if self.p2p else "Проверить назначение обращений"))
        if self.protected:
            out.append(finding("Обращения к указанным служебным портам", 2, 2,
                               f"Совпадений с локальной политикой — {self.protected}", "Успех доступа неизвестен"))
        elif self.internal:
            out.append(finding("Обращения к локальным адресам", 1 if self.internal >= 3 else 0, 1,
                               f"Запросов — {self.internal}", "Возможна штатная работа локальной сети"))
        if self.denied:
            out.append(finding("Правило отказа для внутренних направлений", 1, 1,
                               f"Запросов с меткой запрета — {self.denied}"))
        if self.blocked >= 20 and self.blocked * 2 >= self.count:
            out.append(finding("Много запросов с меткой запрета", 1, 1,
                               f"Отмечено {self.blocked} из {self.count}"))
        peak = max(self.by_second.values(), default=0)
        if peak >= 100 or self.count >= 3000:
            out.append(finding("Всплеск запросов через VPN", 1, 0,
                               f"Пик за секунду — {peak}", "Число запросов не показывает объём трафика"))
        if self.p2p >= 2:
            out.append(finding("Метка P2P в маршрутизации", 1, 1, f"Запросов — {self.p2p}"))
        if not out and self.game * 2 > self.count:
            out.append(finding("Возможна игра или звонок", 0, 0, "Преобладают типичные порты"))
        return sorted(out, key=lambda x: -x["risk"])


def read_log(path, now, services):
    info = path.lstat()
    inv.require(stat.S_ISREG(info.st_mode))
    stats = dict(lines=0, ignored=0, outside=0, accepted=0, names=0, truncated=info.st_size > LIMIT,
                 limited=False, accounts=0)
    windows, cache = {}, {}
    with path.open("rb") as f:
        start = max(0, info.st_size - LIMIT)
        cut = bool(start)
        if start:
            f.seek(start-1)
            if f.read(1) != b"\n":
                f.readline(LIMIT)
        # Preserve the newest complete lines when a busy log exceeds the row budget.
        pos = f.tell()
        sample = f.read(info.st_size-pos)
        if sample.count(b"\n") >= MAX_ROWS:
            end = len(sample) if sample.endswith(b"\n") else sample.rfind(b"\n")+1
            cursor = end
            for _ in range(MAX_ROWS):
                cursor = sample.rfind(b"\n",0,cursor-1)+1
                if not cursor:
                    break
            if cursor:
                pos += cursor
                cut = True
        del sample
        f.seek(pos)
        low = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(now-WINDOW+1))
        high = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(now))
        stats["unparsed"] = 0
        previous_ts = None
        covered = False
        ordered = True
        while f.tell() < info.st_size:
            if stats["lines"] >= MAX_ROWS:
                stats["limited"] = True
                break
            raw = f.readline(min(info.st_size-f.tell(), 2049))
            if not raw:
                stats["limited"] = True
                break
            stats["lines"] += 1
            if not raw.endswith(b"\n"):
                stats["ignored"] += 1
                stats["unparsed"] += 1
                while raw and not raw.endswith(b"\n") and f.tell() < info.st_size:
                    raw = f.readline(min(info.st_size-f.tell(), 8192))
                continue
            try:
                line = raw.rstrip(b"\r\n").decode("utf8")
            except UnicodeDecodeError:
                stats["unparsed"] += 1
                stats["ignored"] += 1
                continue
            row = parse(line, cache)
            if not row:
                # A normal rejection is not a missed authenticated connection.
                if " accepted " in line and (not HEADER.match(line) or low <= line[:19] <= high):
                    stats["unparsed"] += 1
                stats["ignored"] += 1
                continue
            ts, uid, *rest = row
            if previous_ts is None:
                covered = ts <= now-WINDOW
            elif ts < previous_ts:
                ordered = False
            previous_ts = ts
            if not 0 <= now-ts < WINDOW:
                stats["outside"] += 1
                continue
            if uid not in windows:
                if len(windows) >= MAX_USERS:
                    stats["limited"] = True
                    continue
                windows[uid] = Window()
            w = windows[uid]
            if w.count >= MAX_EVENTS:
                stats["limited"] = True
                continue
            w.observe(ts, *rest, services)
            stats["accepted"] += 1
            stats["names"] += rest[2] is None
        # A byte/row cap may discard only older history. Keep real limits independent.
        if not ordered:
            stats["limited"] = True
        stats["history_cut"] = cut
        stats["truncated"] = cut and not (covered and ordered)
        if stats["truncated"] or f.tell() < info.st_size:
            stats["limited"] = True
        current = path.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino) or current.st_size < info.st_size:
            stats["limited"] = True
    stats["accounts"] = len(windows)
    return windows, stats


def policy(path):
    if not path.exists() and not path.is_symlink():
        return []
    entries = inv.rows(inv.read(path))
    inv.require(len(entries) <= 64)
    rules = []
    for row in entries:
        inv.require(set(row) == {"network", "ports"} and isinstance(row["network"], str))
        net = ipaddress.ip_network(row["network"], strict=True)
        inv.require(net.prefixlen > 0 and isinstance(row["ports"], list) and 0 < len(row["ports"]) <= 64)
        rules.append((net, {inv.port(p) for p in row["ports"]}))
    return rules


def metrics(data, now, finding):
    """Optional independent five-minute counters from a trusted collector."""
    inv.require(isinstance(data, dict))
    if type(data.get("ts")) not in (int, float) or not 0 <= now-data["ts"] < WINDOW:
        return [finding("Счётчики устарели или отсутствует время", 0, 0)]
    keys = {"attempts", "failed", "peak_sessions", "session_limit", "egress_pps",
            "usual_pps", "usual_requests", "requests", "baseline_days", "auth_alerts"}
    inv.require(data.keys() <= keys | {"ts"})
    for k in data.keys() & keys:
        inv.require(type(data[k]) is int and 0 <= data[k] <= 10**12)
    out = []
    if "failed" in data:
        inv.require(data["failed"] <= data["attempts"])
        if data["failed"] >= 30 and data["failed"] * 2 >= data["attempts"]:
            out.append(finding("Массовые ошибки соединений", 1, 1,
                               f'Ошибок {data["failed"]} из {data["attempts"]}', "Проверить доступность сети"))
    if data.get("session_limit", 0) and data.get("peak_sessions", 0) > data["session_limit"]:
        out.append(finding("Превышен заданный лимит одновременных сессий", 1, 2,
                           f'Пик {data["peak_sessions"]}, лимит {data["session_limit"]}'))
    if data.get("baseline_days", 0) >= 7:
        if data.get("usual_pps", 0) and data.get("egress_pps", 0) >= max(5000, data["usual_pps"] * 8):
            out.append(finding("Возможный исходящий флуд", 2, 1, "Резкий рост исходящих пакетов относительно нормы"))
        if data.get("usual_requests", 0) and data.get("requests", 0) >= max(500, data["usual_requests"] * 5):
            if data.get("auth_alerts", 0):
                out.append(finding("Возможная компрометация доступа", 2, 1, "Резкий рост запросов и аномалия входа"))
            else:
                out.append(finding("Изменение привычной активности", 1, 0, "Рост запросов относительно нормы"))
    return out
