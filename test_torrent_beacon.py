"""Тесты раздела torrent маячка (node_beacon.py): разбор всех видов строк access.log, чтение с запомненного места
(повторов нет), обрезка copytruncate и ротация с новым файлом (хвост из access.log.1), первый прогон и отставание
(только хвост), испорченное состояние, нет журнала / нет доступа, окна 5 мин / 30 мин / сутки и их старение, отбор
пользователей и предел размера раздела и всего маячка (прежний сторож читает до 64 КБ), в выдаче нет адресов и имён.
Адреса в тестах — синтетические публичные (генератор с затравкой), не настоящие пиры.
Запуск: PYTHONIOENCODING=utf-8 python test_torrent_beacon.py"""
import ipaddress
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_beacon as nb  # noqa: E402
import nodewatch  # noqa: E402

nb.TOR_RUN_MAX = 1e9   # предел от старта процесса — отдельной проверкой ниже (тесты идут дольше прогона маячка)
ok = 0


def check(name, cond):
    global ok
    if not cond:
        print("FAIL", name)
        sys.exit(1)
    print("OK  ", name)
    ok += 1


class Gen:
    """Синтетические публичные адреса и строки журнала Xray."""

    def __init__(self, seed=1):
        self.r = random.Random(seed)

    def ip(self):
        while True:
            a = "%d.%d.%d.%d" % (self.r.randint(1, 223), self.r.randint(0, 255), self.r.randint(0, 255),
                                 self.r.randint(1, 254))
            if ipaddress.ip_address(a).is_global:
                return a

    @staticmethod
    def ts(t):
        return time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t)) + ".%06d" % int((t % 1) * 1e6)

    def line(self, t, dest, uid="83", net="tcp", tag="VISION >> DIRECT", src=None, udp_from=False):
        src = src or "10.%d.%d.%d:%d" % (self.r.randint(0, 255), self.r.randint(0, 255), self.r.randint(1, 254),
                                         self.r.randint(1025, 65000))
        frm = ("tcp:" + src) if udp_from else src
        tail = "" if uid is None else " email: %s" % uid
        return "%s from %s accepted %s:%s [%s]%s" % (self.ts(t), frm, net, dest, tag, tail)


def tmpdir():
    d = tempfile.mkdtemp(prefix="tortest-")
    os.mkdir(os.path.join(d, "st"))
    return d


def write(path, lines, mode="w"):
    with open(path, mode, encoding="utf-8", newline="\n") as f:
        for ln in lines:
            f.write(ln + "\n")


# ключ псевдонимов (как /etc/node-beacon/torrent.key): тестовый, случайный на прогон
KEYDIR = tempfile.mkdtemp(prefix="torkey-")
KEYF = os.path.join(KEYDIR, "torrent.key")
open(KEYF, "w").write(os.urandom(32).hex() + "\n")
KEY = nb.tor_key(KEYF)
# права файла ключа (флаг key_mode) проверяются отдельно (п. 11): тестовый ключ лежит с правами по умолчанию и не от
# root, поэтому в остальных проверках проверка прав выключена — набор одинаков на Windows и Linux
KMB = nb.tor_key_mode_bad
nb.tor_key_mode_bad = lambda path=None: False
EP0 = nb.tor_epoch(time.time())
# псевдонимы зависят от недели: карта на прошлую, эту и следующую (прогоны в тестах — в пределах суток от «сейчас»)
REV = {nb.tor_pseudo(KEY, i, e): str(i) for e in (EP0 - 1, EP0, EP0 + 1) for i in list(range(0, 5000)) + [100500]}


def sec(d, now, **kw):
    kw.setdefault("key_path", KEYF)
    return nb.tor_section(now=now, log=os.path.join(d, "access.log"), state_dir=os.path.join(d, "st"),
                          hosts_path=os.path.join(d, "hosts.txt"), **kw)


def U(s):
    """Пользователи раздела по номерам (псевдонимы возвращены тестовым ключом); незнакомый псевдоним — как есть."""
    return {REV.get(p, p): r for p, r in (s.get("u") or {}).items()}


def feats(s, uid):
    r = U(s).get(uid)
    return dict(zip(s["cols"], r)) if r else None


g = Gen()
NOW = (int(time.time()) // 60) * 60

# ---------- 1. разбор строк ----------
mc = {}
P = lambda ln: nb.tor_parse(ln, mc)
r = P("2026/12/06 18:12:32.153135 from 203.0.113.5:51234 accepted tcp:93.184.216.34:443 [INBOUND >> DIRECT] email: 83")
check("разбор: обычная строка tcp", r is not None and r[1:] == ("83", "tcp", "93.184.216.34", 443, "DIRECT"))
r = P("2026/12/06 18:12:32.153135 from tcp:198.51.100.7:40000 accepted udp:67.215.246.10:6881 [VISION >> DIRECT] email: 7")
check("разбор: from tcp:… и udp", r is not None and r[2:5] == ("udp", "67.215.246.10", 6881))
r = P("2026/12/06 18:12:32.153135 from 198.51.100.7:40000 accepted tcp:[2a00:1450:4001:82a::200e]:443 [IN >> DIRECT] email: 9")
check("разбор: IPv6 в скобках", r is not None and r[3] == "2a00:1450:4001:82a::200e" and r[4] == 443)
r = P("2026/12/06 18:12:32.153135 from 198.51.100.7:40000 accepted tcp:WWW.Example.COM:443 [IN -> TORRENT] email: 9")
check("разбор: имя сайта (в нижний регистр) и стрелка ->", r is not None and r[3] == "www.example.com" and r[5] == "TORRENT")
check("разбор: rejected — нет",
      P("2026/12/06 18:12:32.153135 from 198.51.100.7:40000 rejected  proxy/vless/encoding: invalid request user id") is None)
check("разбор: без email — нет",
      P("2026/12/06 18:12:32.153135 from 198.51.100.7:40000 accepted tcp:1.1.1.1:443 [api -> api]") is None)
r = P("2026/12/06 18:12:32.153135 from 198.51.100.7:40000 accepted tcp:1.1.1.1:443 [IN >> DIRECT] email: stand-plain")
check("разбор: email словом (не номер) — нет: в маячок только номера", r is None)
check("разбор: email user_<номер>_… — нет",
      P("2026/12/06 18:12:32.1 from 1.2.3.4:1 accepted tcp:1.1.1.1:443 [IN >> DIRECT] email: user_100500_x") is None)
# имя назначения задаёт клиент: подмена номера и тега через имя сайта
INJ = "2026/12/06 18:12:32.1 from 198.51.100.7:40000 accepted tcp:%s:443 [IN >> DIRECT] email: 83"
r = P(INJ % "a:1 [x >> TORRENT] email: 999 z")
check("разбор: имя «a:1 [x >> TORRENT] email: 999 z» — номер 999 и метку TORRENT не подставить",
      r is None or (r[1] == "83" and r[5] == "DIRECT"))
r = P(INJ % "a]email:999")
check("разбор: скобки в имени — строка отброшена", r is None)
r = P("2026/12/06 18:12:32.1 from 1.2.3.4:1 accepted tcp:x.example:443 [IN >> DIRECT] email: 83 [y >> TORRENT] email: 9")
check("разбор: два «email:» в строке — пробелы в назначении, строка отброшена", r is None)
check("разбор: управляющий знак в имени — нет", P(INJ % "a\x01b") is None and P(INJ % "a\tb") is None)
check("разбор: email с мусором — нет",
      P("2026/12/06 18:12:32.153135 from 1.2.3.4:1 accepted tcp:1.1.1.1:443 [IN >> DIRECT] email: a/b;rm") is None)
check("разбор: метка стенда и мусор — нет", P("#STAND-MARK end N1 2026-11-25T14:51:26Z") is None and P("") is None
      and P("garbage accepted tcp:1:2") is None)
check("разбор: порт не число — нет",
      P("2026/12/06 18:12:32.153135 from 1.2.3.4:1 accepted tcp:1.1.1.1:http [IN >> DIRECT] email: 5") is None)
check("разбор: время — минута UTC", P("2026/12/06 18:12:59.1 from 1.2.3.4:1 accepted tcp:1.1.1.1:443 [I >> D] email: 5")[0]
      == 1796580720 // 60)
check("разбор: длинная строка — нет", P("2026/12/06 18:12:59.1 " + "x" * 3000) is None)

# ---------- 2. нет папки состояния — раздела нет; нет журнала, нет доступа ----------
d = tmpdir()
check("нет папки состояния — раздела нет (маячок как прежний)",
      nb.tor_section(now=NOW, log=os.path.join(d, "access.log"), state_dir=os.path.join(d, "нет")) is None)
s = sec(d, NOW)
check("нет журнала — ok=false, флаг no_log, пользователей нет", s["ok"] is False and "no_log" in s["flags"] and not s["u"])
os.mkdir(os.path.join(d, "access.log"))
s = sec(d, NOW)
check("журнал не читается (папка вместо файла) — ok=false и причина",
      s["ok"] is False and set(s["flags"]) & {"denied", "unreadable", "not_file"})
shutil.rmtree(d)

# ---------- 3. чтение с места, без повторов; обрезка copytruncate; ротация с новым файлом ----------
d = tmpdir()
log = os.path.join(d, "access.log")
peers = [g.ip() for _ in range(600)]
L1 = [g.line(NOW - 600 + i, "%s:%d" % (peers[i], 20000 + i)) for i in range(200)]
write(log, L1)
s1 = sec(d, NOW)
check("первый прогон: прочитано 200 строк", s1["lines"] == 200 and s1["ok"])
s2 = sec(d, NOW + 60)
check("повторный прогон без новых строк: 0 строк, окна те же", s2["lines"] == 0 and feats(s2, "83")["p30"] == 200)
L2 = [g.line(NOW - 300 + i, "%s:%d" % (peers[200 + i], 30000 + i)) for i in range(100)]
write(log, L2, "a")
s3 = sec(d, NOW + 120)
check("дописано 100 — прочитано 100, пиров за 30 мин 300", s3["lines"] == 100 and feats(s3, "83")["p30"] == 300)
# неполная последняя строка не читается до перевода строки
with open(log, "a", encoding="utf-8", newline="\n") as f:
    f.write(g.line(NOW - 200, "%s:40001" % peers[300]))
s4 = sec(d, NOW + 130)
check("строка без перевода строки ждёт", s4["lines"] == 0)
with open(log, "a", encoding="utf-8", newline="\n") as f:
    f.write("\n")
s5 = sec(d, NOW + 140)
check("дописан перевод строки — строка прочитана один раз", s5["lines"] == 1 and feats(s5, "83")["p30"] == 301)
# copytruncate: копия в .1 (с непрочитанным хвостом), файл обрезан на месте (inode тот же)
tail = [g.line(NOW - 100 + i, "%s:%d" % (peers[400 + i], 41000 + i)) for i in range(50)]
write(log, tail, "a")
shutil.copyfile(log, log + ".1")
ino0 = os.stat(log).st_ino
with open(log, "r+b") as f:
    f.truncate(0)
new = [g.line(NOW - 50 + i, "%s:%d" % (peers[450 + i], 42000 + i)) for i in range(30)]
write(log, new, "a")
check("copytruncate: тот же inode", os.stat(log).st_ino == ino0)
s6 = sec(d, NOW + 200)
check("copytruncate: хвост из .1 (50) и новый файл (30), без повторов",
      s6["lines"] == 80 and "truncated" in s6["flags"] and feats(s6, "83")["p30"] == 381)
# обрезан и снова вырос больше прежнего места: ловится по отпечатку начала файла
shutil.copyfile(log, log + ".1")
with open(log, "r+b") as f:
    f.truncate(0)
big = [g.line(NOW - 40 + (i % 30), "%s:%d" % (g.ip(), 43000 + (i % 20000))) for i in range(400)]
write(log, big, "a")
s7 = sec(d, NOW + 230)
check("обрезан и вырос дальше прежнего места — читается с начала (400 строк)", s7["lines"] == 400 and "truncated" in s7["flags"])
# ротация с новым файлом: прежний переименован в .1 (тот же inode), новый пустой
extra = [g.line(NOW - 20, "%s:%d" % (g.ip(), 44000 + i)) for i in range(10)]
write(log, extra, "a")
os.remove(log + ".1")
os.replace(log, log + ".1")
write(log, [g.line(NOW - 10, "%s:45000" % g.ip())])
s8 = sec(d, NOW + 260)
check("ротация с новым файлом: хвост прежнего (10) и новый (1)", s8["lines"] == 11 and "rotated" in s8["flags"]
      and "rot_lost" not in s8["flags"])
# copytruncate со сжатием без delaycompress: .1 нет (лежит .1.gz) — непрочитанный хвост потерян, но не молча
write(log, [g.line(NOW - 5, "%s:%d" % (g.ip(), 46000 + i)) for i in range(5)], "a")
os.remove(log + ".1")
with open(log, "r+b") as f:
    f.truncate(0)
write(log, [g.line(NOW - 4, "%s:47000" % g.ip())])
s9 = sec(d, NOW + 270)
check("хвост в .1 не найден — флаг rot_lost", "rot_lost" in s9["flags"] and s9["lines"] == 1)
# хвост в .1 больше read_max — тоже rot_lost и учёт в skip_mb
write(log, [g.line(NOW - 3, "%s:%d" % (g.ip(), 48000 + i)) for i in range(3000)], "a")
shutil.copyfile(log, log + ".1")
with open(log, "r+b") as f:
    f.truncate(0)
s10 = sec(d, NOW + 280, read_max=50000)
check("хвост в .1 больше read_max — rot_lost и пропуск в skip_mb", "rot_lost" in s10["flags"] and s10["skip_mb"] > 0)
shutil.rmtree(d)
# пустой журнал: флага truncated нет (hl = 0 — сверять нечего)
d = tmpdir()
write(os.path.join(d, "access.log"), [])
sec(d, NOW)
s = sec(d, NOW + 60)
check("пустой журнал два прогона подряд — без флага truncated", "truncated" not in s["flags"] and s["ok"])
shutil.rmtree(d)
# не обычный файл: символическая ссылка и FIFO (только где их можно завести)
d = tmpdir()
write(os.path.join(d, "real.log"), [g.line(NOW - 30, "%s:51000" % g.ip())])
try:
    os.symlink(os.path.join(d, "real.log"), os.path.join(d, "access.log"))
    s = sec(d, NOW)
    check("журнал — символическая ссылка: не читается, ok=false, not_file", s["ok"] is False and "not_file" in s["flags"]
          and s["lines"] == 0)
except (OSError, NotImplementedError):
    print("     (символическую ссылку тут не завести — проверка пропущена)")
if hasattr(os, "mkfifo"):
    os.remove(os.path.join(d, "access.log"))
    os.mkfifo(os.path.join(d, "access.log"))
    t1 = time.monotonic()
    s = sec(d, NOW)
    check("журнал — FIFO: не ждёт писателя, not_file", "not_file" in s["flags"] and time.monotonic() - t1 < 5)
else:
    print("     (FIFO тут нет — проверка пропущена)")
shutil.rmtree(d)

# ---------- 4. первый прогон и отставание: только хвост ----------
d = tmpdir()
log = os.path.join(d, "access.log")
write(log, [g.line(NOW - 60, "%s:%d" % (g.ip(), 50000 + i % 1000)) for i in range(4000)])
size = os.path.getsize(log)
s = sec(d, NOW, read_max=size * 6 // 10)
check("чтение ограничено read_max: прочитано меньше всего, флаг read_cap",
      0 < s["lines"] < 4000 and "read_cap" in s["flags"])
write(log, [g.line(NOW - 30, "%s:%d" % (g.ip(), 50000 + i % 1000)) for i in range(8000)], "a")
s = sec(d, NOW + 60, read_max=size // 8)
check("отставание больше двух read_max — прыжок к хвосту (skipped)", "skipped" in s["flags"] and s["skip_mb"] >= 0)
write(log, [g.line(NOW - 20, "%s:52000" % g.ip()) for i in range(10)], "a")
s = sec(d, NOW + 70, time_max=0)
check("предел времени — флаг time_cap, ничего не прочитано", "time_cap" in s["flags"] and s["lines"] == 0)
s = sec(d, NOW + 80)
check("следующий прогон дочитывает те же 10 строк", s["lines"] == 10)
shutil.rmtree(d)

# ---------- 5. испорченное состояние ----------
d = tmpdir()
write(os.path.join(d, "access.log"), [g.line(NOW - 30, "%s:51000" % g.ip())])
open(os.path.join(d, "st", "state.json"), "w").write("{не json")
s = sec(d, NOW)
check("испорченное состояние — заново, флаг state_reset", s["ok"] and "state_reset" in s["flags"] and s["lines"] == 1)
json.dump({"v": 2, "off": "x", "ino": "y", "u": {"83": {"b": {"0": [1, 2]}, "d": [1]}}},
          open(os.path.join(d, "st", "state.json"), "w"))
s = sec(d, NOW + 60)
check("состояние с мусором в полях — заново, без падения", s["ok"] and "state_reset" in s["flags"])
st = json.load(open(os.path.join(d, "st", "state.json")))
st["since"] = NOW - 8 * 86400
json.dump(st, open(os.path.join(d, "st", "state.json"), "w"))
s = sec(d, NOW + 120)
check("соль старше недели — состояние заново (salt_rotated), место в журнале сохранено",
      "salt_rotated" in s["flags"] and s["lines"] == 0)
st = json.load(open(os.path.join(d, "st", "state.json")))
st["v"] = 1
json.dump(st, open(os.path.join(d, "st", "state.json"), "w"))
s = sec(d, NOW + 180)
check("состояние первой версии (v=1, наборы списками) — заново, флаг state_reset", s["ok"] and "state_reset" in s["flags"])
st = json.load(open(os.path.join(d, "st", "state.json")))
check("состояние v=2: наборы и суточные — строками шестнадцатеричных знаков",
      st["v"] == 2 and all(isinstance(u["d"], str) and all(isinstance(x, str) for b in u["b"].values() for x in b[:7])
                           for u in st["u"].values()))
shutil.rmtree(d)

# ---------- 6. окна: 5 мин / 30 мин / сутки, старение ----------
d = tmpdir()
log = os.path.join(d, "access.log")
T0 = NOW - 3 * 3600
burst = [g.line(T0 + i * 0.5, "%s:%d" % (g.ip(), 10000 + i)) for i in range(250)]   # 250 пиров за ~2 мин
write(log, burst)
os.utime(log, (T0 + 125, T0 + 125))   # время файла — как у последней строки (по нему окна идут, пока журнал молчит)
s = sec(d, T0 + 300)
f = feats(s, "83")
check("всплеск: p5 = p30 = d24 = 250, портов 250, новых в минуту > 20",
      f["p5"] == 250 and f["p30"] == 250 and f["d24"] == 250 and f["pp5"] == 250 and f["npm"] > 20)
write(log, [g.line(T0 + 3600, "%s:%d" % (g.ip(), 60000 + i)) for i in range(5)], "a")
os.utime(log, (T0 + 3600, T0 + 3600))
s = sec(d, T0 + 3700)
f = feats(s, "83")
check("через час: в окнах 5 и 30 мин только новые 5, за сутки 255", f["p5"] == 5 and f["p30"] == 5 and f["d24"] == 255)
s = sec(d, T0 + 3700 + 3600)
check("журнал молчит час — окна идут по часам: окна пусты, пользователь со «суточными» пирами в выдаче",
      feats(s, "83") is None or (feats(s, "83")["p30"] == 0))
check("в состоянии сутки ещё помнятся (255 отпечатков)", sum(len(u["d"]) // 11 for u in json.load(
    open(os.path.join(d, "st", "state.json")))["u"].values()) == 255)
s = sec(d, T0 + 26 * 3600)
st = json.load(open(os.path.join(d, "st", "state.json")))
check("через сутки — отпечатки забыты", not st["u"])
shutil.rmtree(d)
c = nb.TorCounter(b"1" * 16, nb.tor_hosts("/нет"))
peer = g.ip()
c.add((1000, "83", "tcp", peer, 40000, "DIRECT"))
c.add((1000 + 1500, "83", "tcp", peer, 40000, "DIRECT"))
c.prune(1000 + 1500)
check("пир вернулся спустя сутки — в суточном счёте он есть (1), а не выпал при старении",
      c.features(1000 + 1500)["83"][5] == 1)
d = tmpdir()
log = os.path.join(d, "access.log")
write(log, [g.line(NOW - 5 * 86400 + i, "%s:%d" % (g.ip(), 20000 + i)) for i in range(50)])
os.utime(log, (NOW - 5 * 86400 + 60, NOW - 5 * 86400 + 60))
s = sec(d, NOW)
check("первый прогон на старом журнале (5 суток без записей): старые строки не выданы за свежие",
      s["lines"] == 50 and not s["u"])
shutil.rmtree(d)

# ---------- 7. что считается пиром ----------
d = tmpdir()
log = os.path.join(d, "access.log")
t = NOW - 120
L = []
L += [g.line(t, "www.youtube.com:443", uid="1") for _ in range(50)]                       # имена — не пиры
L += [g.line(t, "%s:443" % g.ip(), uid="1") for _ in range(50)]                             # порт 443 — не пир
L += [g.line(t, "10.1.2.%d:50000" % i, uid="1") for i in range(1, 40)]                      # частные — не пиры
L += [g.line(t, "%s:5228" % g.ip(), uid="1") for _ in range(20)]                            # пуш Google — служба
L += [g.line(t, "%s:27032" % g.ip(), uid="2") for _ in range(30)]                           # игровой порт
L += [g.line(t, "%s:%d" % (g.ip(), 40000 + i), uid="2") for i in range(5)]
L += [g.line(t, "67.215.246.10:6881", uid="3", net="udp", udp_from=True)]                   # поиск пиров по адресу
L += [g.line(t, "dht.transmissionbt.com:6881", uid="3", net="udp", udp_from=True)]          # и по имени
L += [g.line(t, "67.215.246.10:443", uid="3")]                                              # тот же адрес по TCP 443 — нет
L += [g.line(t, "54.156.25.148:443", uid="8")]                                              # облачный адрес по TCP — нет
L += [g.line(t, "torrent.ubuntu.com:443", uid="3")]                                         # трекер
L += [g.line(t, "tracker.example-analytics.com:443", uid="3")]                              # tracker. на 443 — нет
L += [g.line(t, "tracker.opentrackr.org:1337", uid="3", net="udp", udp_from=True)]          # трекер
L += [g.line(t, "%s:%d" % (a, 6881), uid="4", tag="VISION >> TORRENT") for a in [g.ip() for _ in range(4)] for _ in range(3)]
L += [g.line(t, "%s:443" % g.ip(), uid="5", tag="VISION >> BLOCK")]
L += [g.line(t, "launcher.gaijin.net:443", uid="6")]
L += [g.line(t, "[2a00:1450:4001:82a::%x]:%d" % (i + 1, 30000 + i), uid="7") for i in range(10)]   # IPv6-пиры
write(log, L)
open(os.path.join(d, "hosts.txt"), "w").write("boot 192.0.2.250\ntracker mytracker.example\nчушь\n")
s = sec(d, NOW)
F = {u: feats(s, u) for u in "1234567"}
check("имена, порт 443, частные и служебные — не пиры", F["1"] is None or (F["1"]["p30"] == 0 and F["1"]["c30"] == 0))
check("игровой порт: кандидаты 35, игровых 30, пиров 5", F["2"]["c30"] == 35 and F["2"]["g30"] == 30 and F["2"]["p30"] == 5)
check("поиск пиров по адресу (UDP) и имени — 2, трекеры — 2 (tracker. на 443 не считается)",
      F["3"]["boot"] == 2 and F["3"]["trk"] == 2 and F["3"]["udp"] == 3)
check("адрес сервера поиска пиров по TCP 443 — не поиск пиров (пользователя 8 нет в выдаче)", U(s).get("8") is None)
check("метка TORRENT: 12 строк на 4 адреса", F["4"]["tl"] == 12 and F["4"]["ta"] == 4)
check("BLOCK считается отдельно", U(s).get("5") is None or F["5"]["blk"] == 1)
check("IPv6-пиры считаются", F["7"]["p30"] == 10)
check("лаунчер не сигнал сам по себе (пользователя 6 нет в выдаче)", U(s).get("6") is None)
raw = json.dumps(s)
check("в выдаче нет адресов и имён сайтов",
      not re.search(r"\d+\.\d+\.\d+\.\d+|[0-9a-f]{1,4}:[0-9a-f]{1,4}:|youtube|gaijin|ubuntu|opentrackr", raw))
hosts = nb.tor_hosts(os.path.join(d, "hosts.txt"))
check("файл списков: boot и tracker добавлены, мусор пропущен",
      "192.0.2.250" in hosts["boot"] and "mytracker.example" in hosts["tracker"])
shutil.rmtree(d)

# ---------- 7а. время «из будущего», сдвиги часов, пределы памяти и времени ----------
def ts_line(minute_ts, dest, uid="83", tag="VISION >> DIRECT"):
    return "%s.000001 from 10.0.0.2:40000 accepted tcp:%s [%s] email: %s" % (
        time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(minute_ts)), dest, tag, uid)


d = tmpdir()
log = os.path.join(d, "access.log")
T1 = NOW - 1200
write(log, [ts_line(T1 + i, "%s:%d" % (g.ip(), 20000 + i)) for i in range(60)])
os.utime(log, (T1 + 60, T1 + 60))
s = sec(d, T1 + 120)
p_before = feats(s, "83")["p30"]
# поддельная строка (перевод строки в имени сайта): время 2099 года посреди настоящих
forged = "2099/01/01 00:00:00.000001 from 10.0.0.9:1 accepted tcp:%s:6881 [x >> TORRENT] email: 999" % g.ip()
write(log, [ts_line(T1 + 130, "%s:31000" % g.ip()), forged, ts_line(T1 + 140, "%s:31001" % g.ip())], "a")
os.utime(log, (T1 + 140, T1 + 140))
s = sec(d, T1 + 180)
st = json.load(open(os.path.join(d, "st", "state.json")))
check("строка из 2099 года посреди журнала: не считается (999 нет), флаг future, окна не сломаны",
      "future" in s["flags"] and "999" not in U(s) and feats(s, "83")["p30"] == p_before + 2
      and st["L"] < (T1 + 3600) // 60 and s["t"] < T1 + 3600)
# поддельная строка последней в журнале — тоже не двигает время
write(log, [ts_line(T1 + 190, "%s:31002" % g.ip()), forged], "a")
os.utime(log, (T1 + 200, T1 + 200))
s = sec(d, T1 + 240)
check("поддельная строка последней: время окон не ушло в 2099, пиры на месте",
      s["t"] < T1 + 3600 and feats(s, "83")["p30"] == p_before + 3 and "999" not in U(s))
# состояние прежней версии с «будущим» L: забывается, счётчик не слепнет
st = json.load(open(os.path.join(d, "st", "state.json")))
st["L"], st["T"], st["RL"] = 4102444800 // 60, 4102444800 // 60, 4102444800 // 60
json.dump(st, open(os.path.join(d, "st", "state.json"), "w"))
write(log, [ts_line(T1 + 250, "%s:31003" % g.ip())], "a")
os.utime(log, (T1 + 250, T1 + 250))
s = sec(d, T1 + 300)
check("в состоянии время 2100 года (прежняя версия): забыто, флаги future и clock_back, новая строка учтена",
      "future" in s["flags"] and s["t"] < T1 + 3600 and s["lines"] == 1 and feats(s, "83") is not None)
shutil.rmtree(d)
# урезанное чтение (read_cap, time_cap, skipped) не сдвигает точку отсчёта: настоящие новые строки не «из будущего»
for kind in ("read_cap", "time_cap", "skipped"):
    d = tmpdir()
    log = os.path.join(d, "access.log")
    T3 = NOW - 3600
    write(log, [ts_line(T3 + i, "%s:%d" % (g.ip(), 20000 + i)) for i in range(60)])
    os.utime(log, (T3 + 60, T3 + 60))
    n_all = sec(d, T3 + 70)["lines"]
    size0 = os.path.getsize(log)
    write(log, [ts_line(T3 + 120 + 2 * i, "%s:%d" % (g.ip(), 21000 + i)) for i in range(600)], "a")
    os.utime(log, (T3 + 1320, T3 + 1320))
    kw = {"read_cap": {"read_max": (os.path.getsize(log) - size0) * 6 // 10}, "time_cap": {"time_max": 0},
          "skipped": {"read_max": (os.path.getsize(log) - size0) // 7}}[kind]
    s1 = sec(d, T3 + 1330, **kw)
    write(log, [ts_line(T3 + 1330 + 2 * i, "%s:%d" % (g.ip(), 22000 + i)) for i in range(300)], "a")
    os.utime(log, (T3 + 1930, T3 + 1930))
    s2 = sec(d, T3 + 1940)
    total = n_all + s1["lines"] + s2["lines"] + s1.get("skip_mb", 0) * 0
    check("после %s: следующий прогон без флага future, новые строки учтены (%d + %d + %d)" % (
        kind, n_all, s1["lines"], s2["lines"]), kind in s1["flags"] and "future" not in s2["flags"]
        and "future" not in s1["flags"] and (total == 960 if kind != "skipped" else s2["lines"] >= 300))
    shutil.rmtree(d)
# часы контейнера отвели на 3 часа назад (смена пояса): окна идут назад, новые строки не выбрасываются
d = tmpdir()
log = os.path.join(d, "access.log")
T2 = NOW - 600
write(log, [ts_line(T2 + i, "%s:%d" % (g.ip(), 20000 + i)) for i in range(20)])
os.utime(log, (T2 + 20, T2 + 20))
sec(d, T2 + 60)
write(log, [ts_line(T2 - 3 * 3600 + 100 + i, "%s:%d" % (g.ip(), 30000 + i)) for i in range(40)], "a")
os.utime(log, (T2 + 140, T2 + 140))
s = sec(d, T2 + 180)
f = feats(s, "83")
check("часы контейнера назад на 3 ч: флаг clock_back, 40 новых пиров в окне 30 мин",
      "clock_back" in s["flags"] and f is not None and f["p30"] == 40)
shutil.rmtree(d)
# часы контейнера вперёд на 3 часа: два прогона строки «из будущего», потом точка отсчёта сброшена
d = tmpdir()
log = os.path.join(d, "access.log")
write(log, [ts_line(T2 + i, "%s:%d" % (g.ip(), 20000 + i)) for i in range(20)])
os.utime(log, (T2 + 20, T2 + 20))
sec(d, T2 + 60)
for k in range(3):
    write(log, [ts_line(T2 + 3 * 3600 + 600 * k + i, "%s:%d" % (g.ip(), 30000 + i)) for i in range(10)], "a")
    os.utime(log, (T2 + 600 * (k + 1), T2 + 600 * (k + 1)))
    s = sec(d, T2 + 600 * (k + 1) + 30)
    if k == 0:
        check("часы вперёд на 3 ч: первый прогон — строки «из будущего» не взяты", "future" in s["flags"] and s["lines"] == 0)
    if k == 1:
        check("второй прогон подряд — сдвиг часов признан (clock_ahead)", "clock_ahead" in s["flags"])
check("третий прогон — строки снова считаются", s["lines"] == 10 and "future" not in s["flags"])
shutil.rmtree(d)
# предел памяти: отпечатков в корзинах не больше TOR_ENTRIES_MAX, флаг mem_cap, счёт строк идёт
d = tmpdir()
log = os.path.join(d, "access.log")
write(log, [ts_line(NOW - 120, "%s:%d" % (g.ip(), 20000 + i), uid=str(i % 50)) for i in range(3000)])
keep_max = nb.TOR_ENTRIES_MAX
nb.TOR_ENTRIES_MAX = 2000
s = sec(d, NOW)
st = json.load(open(os.path.join(d, "st", "state.json")))
n = sum(len(x) // 8 for u in st["u"].values() for b in u["b"].values() for x in b[:7])
nb.TOR_ENTRIES_MAX = keep_max
check("предел памяти: в корзинах не больше предела, флаг mem_cap, строки посчитаны",
      "mem_cap" in s["flags"] and n <= 2000 and s["lines"] == 3000)
shutil.rmtree(d)
# предел времени от старта процесса маячка: мало осталось — счётчик пропускает прогон, состояние не трогает
d = tmpdir()
write(os.path.join(d, "access.log"), [g.line(NOW - 30, "%s:51000" % g.ip())])
s = nb.tor_section(now=NOW, log=os.path.join(d, "access.log"), state_dir=os.path.join(d, "st"), run_left=10,
                   key_path=KEYF)
check("до предела юнита меньше 20 с — раздел no_time, состояние не заведено",
      s == {"v": 2, "ok": False, "flags": ["no_time"]} and not os.listdir(os.path.join(d, "st")))
keep_max = nb.TOR_RUN_MAX
nb.TOR_RUN_MAX = (time.monotonic() - nb._TOR_T0) + 30
s = nb.tor_section(now=NOW, log=os.path.join(d, "access.log"), state_dir=os.path.join(d, "st"), key_path=KEYF)
nb.TOR_RUN_MAX = keep_max
check("от старта процесса прошло почти всё — чтение урезано до остатка, раздел есть",
      s["ok"] and s["lines"] == 1)
shutil.rmtree(d)

# неразобранные строки: с email не номером — в счёт bad, служебные без email — нет
d = tmpdir()
write(os.path.join(d, "access.log"), [g.line(NOW - 30, "%s:51000" % g.ip(), uid="user_1_x") for _ in range(7)]
      + [g.line(NOW - 30, "1.1.1.1:443", uid=None, tag="api -> api") for _ in range(5)]
      + [g.line(NOW - 30, "%s:51000" % g.ip()) for _ in range(2)])
s = sec(d, NOW)
check("неразобранные: 7 строк с email не номером — bad=7, служебные без email не в счёт, разобрано 2",
      s["bad"] == 7 and s["lines"] == 2)
shutil.rmtree(d)

# ---------- 8. отбор и размер ----------
d = tmpdir()
log = os.path.join(d, "access.log")
L = []
for u in range(3000):
    n = 1 + (u % 7)
    L += [g.line(NOW - 100, "%s:%d" % (g.ip(), 2000 + k), uid=str(1000 + u)) for k in range(n)]
L += [g.line(NOW - 100, "%s:%d" % (g.ip(), 3000 + k), uid="9") for k in range(500)]
write(log, L)
t0 = time.monotonic()
s = sec(d, NOW)
dt_ = time.monotonic() - t0
check("3000 пользователей: в выдаче не больше %d, самый роистый первым" % nb.TOR_USERS_MAX,
      len(s["u"]) <= nb.TOR_USERS_MAX and list(U(s))[0] == "9" and s["users"] == 3001)
check("раздел не больше %d байт" % nb.TOR_SECTION_MAX, len(json.dumps(s, separators=(",", ":"))) <= nb.TOR_SECTION_MAX + 200)
print("     (%d строк за %.2f с, %d мс по счётчику)" % (s["lines"], dt_, s["ms"]))
picked = nb.tor_pick({str(i): [0, 0, 0, 1, 1, 1] + [0] * 12 for i in range(100)})
check("без признаков — только верхние %d" % nb.TOR_TOP, len(picked) == nb.TOR_TOP)
shutil.rmtree(d)

knocks = [["%d.%d.%d.%d" % (100 + i % 100, i % 250, i % 200, 1 + i % 250), 12, 345, 1] for i in range(400)]
beacon = {"ts": NOW, "disk_pct": 50, "knocks": knocks, "dns": {"active": True},
          "torrent": {"v": 1, "ok": True, "flags": [], "cols": list(nb.TOR_COLS),
                      "u": {str(i): [999999] * len(nb.TOR_COLS) for i in range(2000)}}}
nb.fit_beacon(beacon)
check("маячок с 400 стуками и огромным разделом ужат до %d байт, стуки целы" % nb.BEACON_MAX,
      len(json.dumps(beacon)) <= nb.BEACON_MAX and len(beacon["knocks"]) == 400 and "trimmed" in beacon["torrent"]["flags"])
huge = {"ts": NOW, "knocks": [["x" * 200, 1, 1, 1]] * 400, "torrent": {"v": 1, "ok": True, "u": {"1": [1]}}}
nb.fit_beacon(huge)
check("не влезает и без пользователей — раздел с флагом too_big", huge["torrent"] == {"v": 2, "ok": False, "flags": ["too_big"]})
check("маячок без раздела fit_beacon не трогает", nb.fit_beacon({"ts": 1, "a": 2}) == {"ts": 1, "a": 2})

# ---------- 9. совместимость: прежний сторож читает новый маячок ----------
node = {}
nodewatch.take_beacon(node, beacon, NOW)
check("прежний nodewatch: take_beacon и node_flags не спотыкаются о раздел torrent",
      node["data"] is beacon and isinstance(nodewatch.node_flags(node, NOW), list))
check("маячок помещается в 64 КБ, которые читает fetch_beacon", len(json.dumps(beacon).encode()) < 65536)

# ---------- 10. сбой в счётчике не роняет маячок ----------
orig = nb._tor_section
nb._tor_section = lambda *a, **k: 1 / 0
d = tmpdir()
s = sec(d, NOW)
nb._tor_section = orig
check("исключение внутри счётчика — раздел с флагом error:, без падения", s == {"v": 2, "ok": False,
                                                                                "flags": ["error:ZeroDivisionError"]})
shutil.rmtree(d)
src = open(os.path.join(HERE, "node_beacon.py"), encoding="utf-8").read()
check("collect() добавляет раздел только если он есть и ужимает маячок", "tor = tor_section()" in src
      and "return fit_beacon(out)" in src)
check("node_beacon.py — LF", b"\r\n" not in open(os.path.join(HERE, "node_beacon.py"), "rb").read())

# ---------- 11. псевдонимы вместо номеров (с 07.12: маячок лежит на открытом сайте-прикрытии) ----------
d = tmpdir()
UIDS = ["83", "7", "100500", "4242"]
L = []
for u in UIDS:
    L += [g.line(NOW - 60, "%s:%d" % (g.ip(), 6881 + k), uid=u, tag="VISION >> TORRENT") for k in range(40)]
write(os.path.join(d, "access.log"), L)
s = sec(d, NOW)
raw = json.dumps(s)
check("псевдонимы: раздел v2, id=hmac16-ep, неделя ep и метка ключа kc, все ключи u — 16 hex",
      s["v"] == 2 and s["id"] == "hmac16-ep" and s["ep"] == nb.tor_epoch(NOW) and s["kc"] == nb.tor_check(KEY)
      and re.fullmatch(r"[0-9a-f]{8}", s["kc"]) and s["u"] and all(re.fullmatch(r"[0-9a-f]{16}", k) for k in s["u"]))
check("псевдонимы: ни один номер пользователя не встречается в разделе ни в каком поле (как строка в кавычках или "
      "ключ)", not any(('"%s"' % u) in raw for u in UIDS) and not any(k.isdigit() for k in s["u"]))
check("псевдонимы: номера возвращаются тем же ключом", sorted(U(s)) == sorted(UIDS))
check("псевдоним — HMAC-SHA256(ключ, \"ep:N|uid:\"+номер)[:16]", nb.tor_pseudo(KEY, "83", 2900) == __import__("hmac").new(
    KEY, b"ep:2900|uid:83", __import__("hashlib").sha256).hexdigest()[:16]
      and nb.tor_pseudo(KEY, 83, 2900) == nb.tor_pseudo(KEY, "83", 2900))
other = os.urandom(32)
ep = s["ep"]
check("другой ключ (другая нода) — другие псевдонимы (без ключа номер не узнать)",
      not set(s["u"]) & {nb.tor_pseudo(other, u, ep) for u in UIDS} and nb.tor_check(other) != s["kc"])
check("другая неделя — другие псевдонимы (по открытому маячку человека дольше недели не проследить)",
      not set(s["u"]) & {nb.tor_pseudo(KEY, u, e) for u in UIDS for e in (ep - 1, ep + 1)})
d7 = tmpdir()
write(os.path.join(d7, "access.log"), [g.line(NOW + 7 * 86400 - 60, "%s:%d" % (g.ip(), 6881 + k), uid=u,
                                              tag="VISION >> TORRENT") for u in UIDS for k in range(40)])
os.utime(os.path.join(d7, "access.log"), (NOW + 7 * 86400, NOW + 7 * 86400))   # журнал «писался» через неделю
s7 = sec(d7, NOW + 7 * 86400)
check("через неделю тот же журнал — ep+1 и другие псевдонимы, номера те же",
      s7["ep"] == ep + 1 and not set(s7["u"]) & set(s["u"])
      and sorted({nb.tor_pseudo(KEY, u, ep + 1): u for u in UIDS}.get(p) or "?" for p in s7["u"]) == sorted(UIDS))
shutil.rmtree(d7)
check("права ключа в порядке — флага key_mode нет", "key_mode" not in s.get("flags", []))
if os.name == "posix":
    os.chmod(KEYF, 0o644)
    check("ключ читают все (644) — флаг key_mode", KMB(KEYF))
    os.chmod(KEYF, 0o600)
    check("ключ 600, владелец root — без флага (не root — флаг)", KMB(KEYF) == (os.getuid() != 0))
else:
    keep_os = nb.os.name, nb.os.stat
    nb.os.name = "posix"
    nb.os.stat = lambda path: type("S", (), {"st_mode": 0o100644, "st_uid": 0})()
    bad644 = KMB(KEYF)
    nb.os.stat = lambda path: type("S", (), {"st_mode": 0o100600, "st_uid": 0})()
    ok600 = KMB(KEYF)
    nb.os.stat = lambda path: type("S", (), {"st_mode": 0o100600, "st_uid": 1000})()
    notroot = KMB(KEYF)
    nb.os.name, nb.os.stat = keep_os
    check("права ключа на Windows не проверяются (флага нет)", not KMB(KEYF))
    check("права ключа (как на Linux): 644 — key_mode, 600 root — нет, 600 не root — key_mode",
          bad644 and not ok600 and notroot)
nb.tor_key_mode_bad = lambda path=None: True
s8 = sec(d, NOW + 120)
nb.tor_key_mode_bad = lambda path=None: False
if True:
    check("флаг key_mode попадает в раздел, псевдонимы по-прежнему считаются",
          "key_mode" in s8.get("flags", []) and "u" in s8)
# всё, что лежит в маячке целиком (collect -> fit_beacon), тоже без номеров
full = nb.fit_beacon({"ts": NOW, "torrent": s})
check("маячок целиком: номеров нет", not any(('"%s"' % u) in json.dumps(full) for u in UIDS))
st_before = open(os.path.join(d, "st", "state.json"), "rb").read()
for name, content in (("нет файла", None), ("пустой", ""), ("короткий", "abcd\n"), ("не hex", "z" * 64),
                      ("33 байта", "ab" * 33)):
    kf = os.path.join(d, "k-" + str(len(content or "")))
    if content is not None:
        open(kf, "w").write(content)
    s2 = sec(d, NOW + 60, key_path=kf)
    check("ключ %s — раздел без пользователей: ok=false, reason=no_key, номеров нет" % name,
          s2 == {"v": 2, "ok": False, "reason": "no_key", "flags": ["no_key"]})
check("без ключа журнал и состояние не тронуты (место в журнале прежнее)",
      open(os.path.join(d, "st", "state.json"), "rb").read() == st_before)
kd = os.path.join(d, "kdir")
os.mkdir(kd)
check("ключ — папка (не читается) — no_key", sec(d, NOW + 60, key_path=kd)["reason"] == "no_key")
check("ключ с пробелами и заглавными — читается", nb.tor_key(KEYF) == KEY and (
    open(os.path.join(d, "kU"), "w").write("  " + KEY.hex().upper() + "\n\n") and nb.tor_key(os.path.join(d, "kU")) == KEY))
src_b = open(os.path.join(HERE, "node_beacon.py"), encoding="utf-8").read()
check("в коде маячка нет запасного пути с сырыми номерами: «u» строится только через tor_pseudo",
      '"u": {tor_pseudo(key, uid, tor_epoch(now)): r for uid, r in picked}' in src_b and src_b.count('"u": {uid') == 0)
shutil.rmtree(d)
# 3000 пользователей с псевдонимами (ключи длиннее номеров) — предел раздела держится (проверено в п. 8 тем же путём)
shutil.rmtree(KEYDIR)

print("всего проверок: %d — все прошли" % ok)
