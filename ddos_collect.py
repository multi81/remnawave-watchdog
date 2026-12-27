#!/usr/bin/env python3
"""ddos-collect: сборщик метрик сервера для сторожа каналов (DDoS и нагрузка). Логика сбора — из ddos-agent
(плагин ddos-monitoring к Remnawave, MIT), с правками:
  - трафик и пакеты — только внешний интерфейс (маршрут по умолчанию): ddos-agent суммировал все, кроме lo, и
    считал трафик docker/veth/туннелей по второму разу;
  - добавлены SYN cookies, listen drops/overflows (/proc/net/netstat) — по ним плагин ловил SYN-флуд и переполнение;
  - состояние контейнеров Docker (1.1.0):
    раз в минуту вместе с systemctl — имя, состояние, healthcheck, политика перезапуска, счётчик перезапусков, код
    выхода; читает сокет Docker напрямую (без запуска docker CLI — лимит памяти службы 64M);
  - щит (1.2.0, блокировки только с подтверждением в Telegram): раз в минуту — режим щита, число
    блокировок и до 10 «подозрительных» адресов (кто за 10 минут открывал соединения сверх порога) — чтобы сторож мог
    предложить заблокировать их кнопкой; это единственные адреса в срезе, живут в нём 5 минут;
  - наши клиенты (1.3.0, щит сверяется с адресами настоящих клиентов): раз в минуту
    дочитывает журнал Xray (/var/log/remnanode/access.log, строки accepted … email: — прошедшие проверку подписки),
    держит адреса за сутки в /run/storozh-shield/clients.json (600, только на этом сервере) и в наборе щита clients4/6;
    в срез идёт только их число;
  - других адресов не собирает и не хранит: только счётчики (сколько разных адресов, сколько SYN_RECV и т.п.);
  - ничего не отправляет и не принимает: раз в STEP секунд пишет /run/ddos-collect/state.json (последние KEEP
    срезов), сторож на rf1 забирает файл сам ключом, который умеет только прочитать этот файл.
Без внешних зависимостей (python3 из Ubuntu). Запуск: ddos_collect.py [файл] — служба ddos-collect.service.
"""
import calendar
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse

VERSION = "1.8.0"   # 1.8.0: предупреждения щита (warn, tick) в срезе, клиент — только accepted сразу после адреса; 1.7.0: бэкапы по журналам (backups.json); 1.6.0: метка compose и --rm у контейнеров; 1.5.0 (27.10): переполнение буфера карты и сбросы ядра; 1.4.0 (25.10): протоколы и порты из щита
SHIELD_CTL = "/usr/local/sbin/shield-ctl"
SHIELD_TOP = 10
XRAY_LOG = "/var/log/remnanode/access.log"
CLIENTS_FILE = "/run/storozh-shield/clients.json"
CLIENTS_KEEP = 86400        # клиент «наш» сутки после последнего подключения
CLIENTS_MAX = 200000
LOG_FIRST = 16 * 2 ** 20    # при первом запуске — хвост журнала (≈ сутки на ноде), не весь
LOG_CHUNK = 4 * 2 ** 20     # за проход — не больше (ноды по 1 ядру, CPUQuota 5%)
DOCKER_SOCK = "/var/run/docker.sock"
DOCKER_MAX = 40    # контейнеров в срезе, не больше
STEP = 10          # секунд между срезами
KEEP = 30          # срезов в файле (5 минут): сторож забирает раз в минуту и не пропускает короткие всплески
FAILED_EVERY = 60  # секунд между опросами systemctl --failed
# бэкапы этого сервера: [{"name": "панель", "log": "/var/log/x-backup.log", "ok": "DONE", "err": "\\[ERR\\]|FAILURE"}]
# (ok/err — регулярные выражения строк журнала; по умолчанию как ниже). Нет файла — бэкапы не смотрим.
BACKUP_CONF = "/etc/ddos-collect/backups.json"
BACKUP_OK, BACKUP_ERR = r"\bDONE\b", r"\[ERR\]|\bFAILURE\b|\bERROR\b"
BACKUP_TAIL = 262144
OUT = sys.argv[1] if len(sys.argv) > 1 else "/run/ddos-collect/state.json"


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def default_iface():
    for ln in read("/proc/net/route").splitlines()[1:]:
        c = ln.split()
        if len(c) > 2 and c[1] == "00000000":
            return c[0]
    return ""


def overload(iface, sysfs="/sys/class/net", softnet="/proc/net/softnet_stat"):
    """Настоящие признаки перегрузки сети (сообщать только при переполнении буфера карты и сбросах ядра):
    rx_missed_errors — сетевой карте некуда положить пакет; softnet dropped — ядро не успевает разбирать очередь.
    Общий rx_dropped у облачных серверов — в основном фон сети хостера (кадры «не для меня»), его здесь нет."""
    out = {"missed": 0, "softnet": 0}
    try:
        out["missed"] = int(read("%s/%s/statistics/rx_missed_errors" % (sysfs, iface)).strip() or 0)
    except ValueError:
        pass
    for ln in read(softnet).splitlines():
        c = ln.split()
        if len(c) > 1:
            try:
                out["softnet"] += int(c[1], 16)
            except ValueError:
                pass
    return out


def netdev(iface):
    for ln in read("/proc/net/dev").splitlines():
        if ":" in ln and ln.split(":", 1)[0].strip() == iface:
            c = ln.split(":", 1)[1].split()
            # колонки: rx bytes packets errs DROP … | tx bytes packets errs DROP … (ddos-agent брал errs вместо drop)
            return {"rx_b": int(c[0]), "rx_p": int(c[1]), "rx_d": int(c[3]), "tx_b": int(c[8]), "tx_p": int(c[9]),
                    "tx_d": int(c[11])}
    return None


def netstat():
    """TcpExt: SyncookiesSent, ListenDrops, ListenOverflows."""
    out, lines = {}, read("/proc/net/netstat").splitlines()
    for i in range(0, len(lines) - 1, 2):
        head, vals = lines[i].split(), lines[i + 1].split()
        if head and head[0] == "TcpExt:":
            d = dict(zip(head[1:], vals[1:]))
            for k in ("SyncookiesSent", "ListenDrops", "ListenOverflows"):
                out[k] = int(d.get(k, 0))
    return out


def cpu_times():
    for ln in read("/proc/stat").splitlines():
        if ln.startswith("cpu "):
            p = [int(x) for x in ln.split()[1:]]
            return sum(p), p[3] + p[4]
    return 0, 0


def tcp_states():
    syn = est = 0
    uniq = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for ln in read(path).splitlines()[1:]:
            c = ln.split()
            if len(c) < 4:
                continue
            if c[3] == "03":      # SYN_RECV (ddos-agent считал "02" — это SYN_SENT, исходящие соединения)
                syn += 1
            elif c[3] == "01":    # ESTABLISHED
                est += 1
                uniq.add(c[2].rsplit(":", 1)[0])
    return syn, est, len(uniq)


def failed_units():
    try:
        out = subprocess.run(["systemctl", "list-units", "--failed", "--no-legend", "--plain"],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return [p.split()[0] for p in out.splitlines() if p.split() and not p.split()[0].endswith(".target")][:10]


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self.sock = s


def _docker_get(path, sock, timeout):
    c = _UnixHTTP(sock, timeout)
    try:
        c.request("GET", path)
        r = c.getresponse()
        body = r.read()
        if r.status != 200:
            raise OSError("docker %s: HTTP %s" % (path, r.status))
        return json.loads(body)
    finally:
        c.close()


def containers(sock=DOCKER_SOCK, get=None, timeout=10):
    """-> (docker_ok, [контейнеры]) или (None, None), если Docker на сервере нет.
    Контейнер: n имя, s состояние (running/exited/restarting/dead/…), h healthcheck (""/healthy/unhealthy/starting),
    rp политика перезапуска, rc счётчик перезапусков, ex код выхода; cp — проект docker compose (если поднят им),
    ar — True, если запущен с --rm (сам удалится после выхода)."""
    if get is None:
        if not os.path.exists(sock):
            return (False, []) if os.path.exists("/usr/bin/docker") else (None, None)
        get = lambda p: _docker_get(p, sock, timeout)  # noqa: E731
    try:
        lst = get("/containers/json?all=1")
    except (OSError, ValueError, http.client.HTTPException):
        return False, []
    out = []
    for item in (lst or [])[:DOCKER_MAX]:
        try:
            i = get("/containers/%s/json" % urllib.parse.quote(str(item.get("Id", "")), safe=""))
        except (OSError, ValueError, http.client.HTTPException):
            continue   # удалили между запросами
        st, hc = i.get("State") or {}, i.get("HostConfig") or {}
        c = {"n": str(i.get("Name") or "").lstrip("/"), "s": st.get("Status") or "",
             "h": (st.get("Health") or {}).get("Status") or "",
             "rp": (hc.get("RestartPolicy") or {}).get("Name") or "no",
             "rc": int(i.get("RestartCount") or 0), "ex": int(st.get("ExitCode") or 0)}
        cp = ((i.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.project")
        if cp:
            c["cp"] = str(cp)[:64]
        if hc.get("AutoRemove"):
            c["ar"] = True
        out.append(c)
    return True, out


SHIELD_WARN_MAX = 5      # предупреждений щита в срезе — не больше стольких, каждое не длиннее SHIELD_WARN_LEN
SHIELD_WARN_LEN = 200


def shield(ctl=SHIELD_CTL, run=None, now=None):
    """-> {mode, until, blocked, suspects: [[адрес, пакетов сверх порога]], over, dropped, warn, tick, v, table_v, at}
    или None (щита нет). warn — что щит сам считает неладным (таймер tick встал, ядро режет при watch и т. п.),
    tick — состояние таймера, v — версия shield-ctl, table_v — версия таблицы в ядре (если щит её сообщает),
    at — время опроса: срезы раз в 10 с несут один и тот же опрос, сторож считает подряд именно опросы."""
    if run is None:
        if not os.path.exists(ctl):
            return None
        try:
            run = lambda: subprocess.run([ctl, "status"], capture_output=True, text=True, timeout=20).stdout  # noqa: E731
        except OSError:
            return None
    try:
        d = json.loads(run() or "null")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"loaded": False}
    if not isinstance(d, dict) or not d.get("loaded"):
        return {"loaded": False}
    cn = d.get("counters") or {}
    return {"loaded": True, "mode": d.get("mode"), "until": d.get("until", 0), "blocked": len(d.get("blocked") or []),
            "suspects": [x for x in (d.get("suspects") or [])[:SHIELD_TOP] if isinstance(x, list) and len(x) == 2],
            "suspects_total": d.get("suspects_total", 0), "limits": d.get("limits") or {},
            "over": int(cn.get("over_rate", 0)) + int(cn.get("over_conns", 0)),
            "dropped": int(cn.get("dropped_blocked", 0)) + int(cn.get("dropped_shield", 0)),
            "scan": {k: (d.get("scan") or {}).get(k) for k in ("mode", "nets", "updated", "sources", "packets")},
            "proto": d.get("proto") or {}, "ports": [x for x in (d.get("ports") or [])[:5] if isinstance(x, list)],
            "warn": [str(w)[:SHIELD_WARN_LEN] for w in (d.get("warn") if isinstance(d.get("warn"), list) else [])[:SHIELD_WARN_MAX]],
            "tick": str(d["tick"])[:20] if d.get("tick") else None,
            "v": str(d["v"])[:16] if d.get("v") else None,
            "table_v": str(d["table_v"])[:16] if d.get("table_v") else None,
            "at": int(now or time.time())}


def proto_rates(sh, prev, now):
    """Счётчики щита по протоколам (с начала) -> пакетов в секунду за время с прошлого опроса. prev меняется."""
    cur = (sh or {}).get("proto") or {}
    out = {}
    if prev.get("t") and now > prev["t"]:
        for k, v in cur.items():
            if k in prev.get("c", {}) and v >= prev["c"][k]:
                out[k] = round((v - prev["c"][k]) / (now - prev["t"]), 1)
    prev["t"], prev["c"] = now, dict(cur)
    return out


def client_key(addr):
    """Как в shield-ctl: IPv4 как есть, IPv6 — сеть /64. None — не адрес."""
    import ipaddress
    try:
        a = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return None
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network("%s/64" % a, strict=False).network_address)
    return str(a)


def parse_access(line):
    """Строка журнала Xray -> (ts, ключ адреса, пользователь) или None. Только accepted с email (прошёл проверку).
    accepted должно стоять словом сразу после «from адрес:порт»: у строки rejected в тексте причины бывают
    и « accepted », и « email: » — такая строка не клиент, и email из неё не берётся."""
    try:
        head, rest = line.split(" from ", 1)
        src, _, tail = rest.partition(" ")
        if not tail.startswith("accepted "):
            return None
        tail = " " + tail[len("accepted "):]
        if " email: " not in tail:
            return None
        if src.startswith(("tcp:", "udp:")):
            src = src[4:]
        host = src.rsplit(":", 1)[0]
        user = tail.rsplit(" email: ", 1)[1].split()[0]
        ts = calendar.timegm(time.strptime(head[:19], "%Y/%m/%d %H:%M:%S"))   # время журнала Xray — UTC
    except (ValueError, IndexError):
        return None
    k = client_key(host)
    return (ts, k, user[:64]) if k else None


def save_private(path, data):
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".sample-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def client_reader(current):
    if current is None and os.path.isfile(XRAY_LOG):
        return Clients(XRAY_LOG, CLIENTS_FILE)
    return current


class Clients:
    """Наши клиенты по журналу Xray: дочитывает новые строки, держит сутки."""

    def __init__(self, log=XRAY_LOG, out=CLIENTS_FILE):
        self.log, self.out = log, out
        self.continuous_since = self.checked = 0
        self.pos, self.ino, self.map, self.dirty = None, None, {}, False
        try:
            with open(out, encoding="utf-8") as source:
                d = json.load(source)
            if type(d.get("continuous_since")) is int and type(d.get("checked")) is int:
                self.continuous_since, self.checked = d["continuous_since"], d["checked"]
            self.map, self.pos, self.ino = d.get("clients", {}), d.get("pos"), d.get("ino")
        except (OSError, ValueError):
            pass

    def read(self, now=None):
        now = now or time.time()
        try:
            st = os.stat(self.log)
        except OSError:
            return False
        if self.checked > now or now - self.checked > 145:
            self.continuous_since = 0
        self.checked = int(now)
        if self.ino != st.st_ino or self.pos is None or self.pos > st.st_size:
            self.continuous_since = 0   # новый файл (ротация) или первый запуск
            self.pos = max(st.st_size - LOG_FIRST, 0) if self.ino is None else 0
            self.ino = st.st_ino
        with open(self.log, "rb") as f:
            f.seek(self.pos)
            data = f.read(LOG_CHUNK)
        cut = data.rfind(b"\n") + 1
        self.pos += cut
        before = len(self.map)
        for raw in data[:cut].decode("utf-8", "replace").splitlines():
            r = parse_access(raw)
            if not r:
                continue
            ts, k, user = r
            v = self.map.get(k)
            self.map[k] = [max(int(ts), v[0]) if v else int(ts), user, (v[2] + 1) if v else 1]
        old = [k for k, v in self.map.items() if now - v[0] > CLIENTS_KEEP]
        for k in old:
            del self.map[k]
        if len(self.map) > CLIENTS_MAX:
            for k, _ in sorted(self.map.items(), key=lambda kv: kv[1][0])[:len(self.map) - CLIENTS_MAX]:
                del self.map[k]
        if self.pos < st.st_size or len(self.map) >= CLIENTS_MAX:
            self.continuous_since = 0
        elif not self.continuous_since:
            self.continuous_since = int(now)
        self.dirty = self.dirty or bool(old) or len(self.map) != before
        return True

    def save(self):
        os.makedirs(os.path.dirname(self.out), exist_ok=True)
        save_private(self.out, {"clients": self.map, "pos": self.pos, "ino": self.ino,
                                "continuous_since": self.continuous_since, "checked": self.checked})

    def push(self):
        """В набор щита — только когда список изменился (одной транзакцией nft)."""
        if not self.dirty or not os.path.exists(SHIELD_CTL):
            return
        v4 = [k for k in self.map if ":" not in k]
        v6 = [k for k in self.map if ":" in k]
        lines = ["flush set inet storozh_shield clients4", "flush set inet storozh_shield clients6"]
        for name, items in (("clients4", v4), ("clients6", v6)):
            for i in range(0, len(items), 2000):
                lines.append("add element inet storozh_shield %s { %s }" % (name, ", ".join(items[i:i + 2000])))
        try:
            r = subprocess.run(["nft", "-f", "-"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=30)
            self.dirty = r.returncode != 0
        except (OSError, subprocess.SubprocessError):
            pass


def _log_ts(line):
    """Время строки журнала: «[2026-11-13 18:20:09]» или «[2026-11-13T18:20:09]» (время сервера) -> секунды."""
    m = re.match(r"\[(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)", line)
    if not m:
        return None
    try:
        return int(time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return None


def backups(conf=BACKUP_CONF):
    """Последняя удачная копия и последняя ошибка по журналу каждого бэкапа. None — бэкапы здесь не настроены."""
    try:
        items = json.load(open(conf, encoding="utf-8"))
    except (OSError, ValueError):
        return None
    out = []
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict) or not it.get("log"):
            continue
        r = {"name": str(it.get("name") or os.path.basename(it["log"])), "ok_ts": None, "ok": "", "err_ts": None, "err": ""}
        try:
            with open(it["log"], "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(size - BACKUP_TAIL, 0))
                text = f.read().decode("utf-8", "replace")
            r["log_ts"] = int(os.path.getmtime(it["log"]))
        except OSError:
            r["missing"] = True
            out.append(r)
            continue
        ok_re, err_re = re.compile(it.get("ok") or BACKUP_OK), re.compile(it.get("err") or BACKUP_ERR)
        for ln in text.splitlines():
            ts = _log_ts(ln)
            if ts is None:
                continue
            if ok_re.search(ln):
                r["ok_ts"], r["ok"] = ts, ln[ln.find("]", ln.find("]") + 1) + 1:].strip()[:100]
            elif err_re.search(ln):
                r["err_ts"], r["err"] = ts, ln[ln.find("]") + 1:].strip()[:140]
        out.append(r)
    return out


def static_part(iface, failed, docker=(None, None), sh=None, bk=None):
    m = {}
    la = read("/proc/loadavg").split()
    if la:
        m["load1"] = float(la[0])
    info = {}
    for ln in read("/proc/meminfo").splitlines():
        if ":" in ln and len(ln.split()) > 1:
            info[ln.split(":", 1)[0]] = int(ln.split()[1])
    if info.get("MemTotal"):
        m["ram_pct"] = round(100.0 * (info["MemTotal"] - info.get("MemAvailable", 0)) / info["MemTotal"], 1)
    if info.get("SwapTotal"):
        m["swap_pct"] = round(100.0 * (info["SwapTotal"] - info.get("SwapFree", 0)) / info["SwapTotal"], 1)
    m["cores"] = max(os.cpu_count() or 1, 1)
    try:
        st = os.statvfs("/")
        m["disk_pct"] = round(100.0 * (st.f_blocks - st.f_bfree) / max(st.f_blocks, 1), 1)
    except OSError:
        pass
    m["syn_recv"], m["established"], m["unique_ips"] = tcp_states()
    ct = read("/proc/sys/net/netfilter/nf_conntrack_count").strip()
    cm = read("/proc/sys/net/netfilter/nf_conntrack_max").strip()
    if ct.isdigit():
        m["conntrack_count"] = int(ct)
    if cm.isdigit():
        m["conntrack_max"] = int(cm)
    m["failed_units"] = failed
    if docker[0] is not None:
        m["docker_ok"], m["containers"] = docker
        m["docker_v"] = 2   # есть cp/ar: сторож отличает временные контейнеры от постоянных
    if sh is not None:
        m["shield"] = sh
    if bk is not None:
        m["backups"] = bk
    m["iface"] = iface
    return m



def scanner_digest(path="/etc/storozh-shield/scanners.txt"):
    """Read only a bounded, ordinary, root-owned snapshot. Never send its contents."""
    import hashlib
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022
                    or not 0 < st.st_size <= 4194304):
                return None
            raw = stream.read(st.st_size)
            end = os.stat(path, follow_symlinks=False)
            if (len(raw) == st.st_size and os.path.samestat(st, end)
                    and st.st_mtime_ns == end.st_mtime_ns and end.st_size == st.st_size):
                return hashlib.sha256(raw).hexdigest()
    except (OSError, AttributeError):
        pass
    return None


def window_sample(log, checked, start, pos, ino, limit, rule="/etc/logrotate.d/remnanode"):
    """Optional diagnostics only. A simple local rule is a hint, not a rotation event."""
    try:
        st = os.stat(log, follow_symlinks=False)
        import stat
        if not stat.S_ISREG(st.st_mode) or st.st_ino != ino:
            return None
        row = dict(checked=checked, start=start, ino=ino, size=st.st_size,
                   lag=pos is None or pos < st.st_size and not start, limit=bool(limit))
        try:
            with open(rule, encoding="utf-8") as fh:
                text = fh.read(16385)
            if len(text) <= 16384:
                lines = [line.split("#", 1)[0].strip() for line in text.splitlines()]
                for line_no, line in enumerate(lines):
                    if line not in (str(log) + " {", os.path.dirname(str(log)) + "/*.log {"):
                        continue
                    end = lines.index("}", line_no + 1)
                    options = [opt.split()[0] for opt in lines[line_no + 1:end] if opt]
                    periods = [x for x in options if x in
                               ("hourly", "daily", "weekly", "monthly", "yearly", "size", "minutes")]
                    if periods in (["hourly"], ["daily"]) and "minsize" not in options:
                        row["rule"] = periods[0]
                    break
        except (OSError, ValueError):
            pass
        return row
    except (OSError, ValueError, TypeError):
        return None


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    samples, prev, failed, failed_at, docker, sh, bk = [], None, [], 0.0, (None, None), None, None
    prev_proto = {}
    cl = None
    while True:
        t0 = time.time()
        if t0 - failed_at >= FAILED_EVERY:
            cl = client_reader(cl)
            complete = False
            if cl:
                try:
                    if cl.read(t0):
                        complete = True
                        cl.save()
                        cl.push()
                except OSError:
                    pass
            failed, docker, sh, bk, failed_at = failed_units(), containers(), shield(now=t0), backups(), t0
            if sh is not None and cl and complete:
                sh["clients"] = len(cl.map)
                window = window_sample(cl.log, cl.checked, cl.continuous_since, cl.pos,
                                       cl.ino, len(cl.map) >= CLIENTS_MAX)
                if window:
                    sh["window"] = window
            if sh is not None and sh.get("loaded"):
                sh["proto_pps"] = proto_rates(sh, prev_proto, t0)
                digest = scanner_digest()
                if digest:
                    sh["scan"]["sha256"] = digest
        iface = default_iface()
        nd, ns, (ct, ci) = (netdev(iface) if iface else None), netstat(), cpu_times()
        cur = {"t": time.monotonic(), "nd": nd, "ns": ns, "ct": ct, "ci": ci, "ov": overload(iface) if iface else None}
        m = static_part(iface, failed, docker, sh, bk)
        # Optional, bounded read of a locally generated route health sample.
        try:
            with open("/run/storozh-egress/sample.json", "rb") as f:
                outbound = json.loads(f.read(4096))
            if isinstance(outbound, dict):
                m["egress"] = outbound
        except (OSError, ValueError, RecursionError):
            pass
        if prev and prev["nd"] and nd and cur["t"] > prev["t"]:
            dt = cur["t"] - prev["t"]
            m["rx_bps"] = int(max(nd["rx_b"] - prev["nd"]["rx_b"], 0) * 8 / dt)
            m["tx_bps"] = int(max(nd["tx_b"] - prev["nd"]["tx_b"], 0) * 8 / dt)
            m["rx_pps"] = int(max(nd["rx_p"] - prev["nd"]["rx_p"], 0) / dt)
            m["tx_pps"] = int(max(nd["tx_p"] - prev["nd"]["tx_p"], 0) / dt)
            m["rx_drop_ps"] = round(max(nd["rx_d"] - prev["nd"]["rx_d"], 0) / dt, 1)
            m["tx_drop_ps"] = round(max(nd["tx_d"] - prev["nd"]["tx_d"], 0) / dt, 1)
            if cur["ov"] and prev.get("ov"):
                m["nic_missed_ps"] = round(max(cur["ov"]["missed"] - prev["ov"]["missed"], 0) / dt, 1)
                m["softnet_drop_ps"] = round(max(cur["ov"]["softnet"] - prev["ov"]["softnet"], 0) / dt, 1)
            for k, out in (("SyncookiesSent", "syncookies_ps"), ("ListenDrops", "listen_drop_ps"),
                           ("ListenOverflows", "listen_overflow_ps")):
                m[out] = round(max(ns.get(k, 0) - prev["ns"].get(k, 0), 0) / dt, 1)
            if ct > prev["ct"]:
                m["cpu_pct"] = round(100.0 * (1 - (ci - prev["ci"]) / (ct - prev["ct"])), 1)
            m["ts"] = int(t0)
            samples = (samples + [m])[-KEEP:]
            save_private(OUT, {"v": VERSION, "now": int(t0), "step": STEP, "samples": samples})
        prev = cur
        time.sleep(max(STEP - (time.time() - t0), 1))


if __name__ == "__main__":
    main()
