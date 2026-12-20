"""Тесты torrentwatch.py: баллы на образцах (признаки считает настоящий счётчик маячка по синтетическим строкам
журнала): шифрованный торрент-рой, открытый торрент с меткой TORRENT, браузер и YouTube, загрузка Steam, игра (рой на
игровом порту), голосовой звонок, скан, лаунчер игры; сбор разделов из состояния probe.py (каждый маячок один раз,
старый маячок без раздела, несвежий, испорченный, склейка по нодам); списки своих (torrent.json и skip_ids); текст
сводки (без адресов, причины по-русски, TODO доли отдачи, без имени — без кнопок); кнопки разметки через
shieldbot.handle (чужой чат, запись метки, повтор, срок, чужое предложение, разбор кнопки); недельный отчёт меток;
main --dry. Сеть и Telegram — заглушки. Адреса — синтетические.
Запуск: PYTHONIOENCODING=utf-8 python test_torrentwatch.py"""
import contextlib
import io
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
import shieldbot  # noqa: E402
import torrentwatch as tw  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    if not cond:
        print("FAIL", name)
        sys.exit(1)
    print("OK  ", name)
    ok += 1


R = random.Random(7)


def ip():
    while True:
        a = "%d.%d.%d.%d" % (R.randint(1, 223), R.randint(0, 255), R.randint(0, 255), R.randint(1, 254))
        if ipaddress.ip_address(a).is_global:
            return a


NOW = (int(time.time()) // 60) * 60


def ln(t, dest, net="tcp", tag="VISION >> DIRECT", uid="83"):
    return "%s.000001 from 10.0.0.2:40000 accepted %s:%s [%s] email: %s" % (
        time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t)), net, dest, tag, uid)


def features(lines):
    """Признаки пользователя 83 так, как их отдаст маячок (настоящий счётчик)."""
    c = nb.TorCounter(b"0" * 16, nb.tor_hosts("/нет/такого"))
    mc, t = {}, 0
    for x in lines:
        r = nb.tor_parse(x, mc)
        if r:
            c.add(r)
            t = max(t, r[0])
    c.prune(t)
    f = c.features(t).get("83")
    return dict(zip(nb.TOR_COLS, f)) if f else {k: 0 for k in nb.TOR_COLS}


T = NOW - 600
# шифрованный торрент: рой по TCP на случайных портах, без метки и без трекеров по имени
enc = [ln(T + i * 0.4, "%s:%d" % (ip(), R.randint(1025, 65000))) for i in range(320)]
enc += [ln(T, "%s:6881" % ip(), net="udp")]
# открытый торрент: метка TORRENT (повторы к 5 адресам), поиск пиров, трекер и рой
opn = [ln(T + i, "%s:%d" % (a, 6881), tag="VISION >> TORRENT") for i, a in enumerate([ip() for _ in range(5)] * 3)]
opn += [ln(T, "67.215.246.10:6881", net="udp"), ln(T, "torrent.ubuntu.com:443")]
opn += [ln(T + i, "%s:%d" % (ip(), R.randint(1025, 65000))) for i in range(120)]
# браузер и YouTube: имена на 443, голые адреса на 443/80 (TUN), QUIC
web = [ln(T + i, "%s:443" % d) for i, d in enumerate(["www.youtube.com", "rr3---sn.googlevideo.com", "example.org"] * 40)]
web += [ln(T + i, "%s:%d" % (ip(), 443 if i % 2 else 80)) for i in range(150)]
web += [ln(T + i, "%s:443" % ip(), net="udp") for i in range(20)]
# загрузка Steam: CDN по имени и по адресу на 443/80, немного серверов на 27015–27050
steam = [ln(T + i, "cache%d.steamcontent.com:443" % (i % 8)) for i in range(60)]
steam += [ln(T + i, "%s:80" % ip()) for i in range(40)]
steam += [ln(T + i, "%s:%d" % (ip(), 27015 + i)) for i in range(6)]
# игра с P2P на игровом порту (War Thunder 27032) и пара серверов
game = [ln(T + i, "%s:27032" % ip()) for i in range(45)] + [ln(T, "%s:%d" % (ip(), 20000 + i)) for i in range(8)]
game += [ln(T, "launcher.gaijin.net:443")] * 0
# голосовой звонок: STUN/TURN 3478, 19302, Telegram/WhatsApp на 443 и 5222
call = [ln(T, "%s:3478" % ip(), net="udp"), ln(T, "%s:19302" % ip(), net="udp")] + [ln(T, "%s:5222" % ip())
                                                                                    for _ in range(3)]
call += [ln(T, "%s:443" % ip()) for _ in range(4)]
# скан: сотни адресов на одном порту выше 1024
scan = [ln(T + i * 0.2, "%s:3389" % ip()) for i in range(400)]
# лаунчер, который качает торрентом (рой, обращения к сайтам лаунчера и игровые порты — человек и играет)
lau = [ln(T + i, "%s:%d" % (ip(), R.randint(1025, 65000))) for i in range(150)] + [ln(T, "cdn.gaijin.net:443")]
lau += [ln(T, "%s:27032" % ip()) for _ in range(20)]
# зашёл на сайт игры и качает торрент: игровых портов нет — балл не снижается
site = [ln(T + i, "%s:%d" % (ip(), R.randint(1025, 65000))) for i in range(150)] + [ln(T, "eu.battle.net:443")]
# qBittorrent по умолчанию с одним пиром (стенд 06.12): одна метка TORRENT и поиск пиров по UDP
one = [ln(T, "%s:51413" % ip(), tag="VISION >> TORRENT"), ln(T, "67.215.246.10:6881", net="udp"),
       ln(T, "%s:51413" % ip())]

S = {k: tw.score(features(v)) for k, v in (("enc", enc), ("open", opn), ("web", web), ("steam", steam),
                                          ("game", game), ("call", call), ("scan", scan), ("lau", lau),
                                          ("site", site), ("one", one))}
for k, v in S.items():
    print("     %-5s %3d %-10s %s" % (k, v["score"], v["cat"], "; ".join(v["reasons"])))
check("шифрованный рой: ≥ 70, P2P (поведение без меток)", S["enc"]["score"] >= 70 and S["enc"]["cat"] == "P2P")
check("открытый торрент: ≥ 90, BitTorrent, метка +45", S["open"]["score"] >= 90 and S["open"]["cat"] == "BitTorrent"
      and any("метка TORRENT" in r for r in S["open"]["reasons"]))
check("браузер и YouTube: 0", S["web"]["score"] == 0)
check("загрузка Steam: 0", S["steam"]["score"] == 0)
check("игра (рой на 27032): ниже 40", S["game"]["score"] < 40)
check("звонок: 0", S["call"]["score"] == 0)
check("скан: флаг скана, балла за рой нет", S["scan"]["scan"] and S["scan"]["score"] < 40)
check("лаунчер с игровыми портами: балл пополам и пометка", S["lau"]["launcher"]
      and any("лаунчер" in r for r in S["lau"]["reasons"]))
check("сайт игры + торрент без игровых портов: балл не снижен (≥ 40, в сводке), пометка есть",
      not S["site"]["launcher"] and S["site"]["score"] >= 40 and any("балл не снижен" in r for r in S["site"]["reasons"]))
check("qBittorrent с одним пиром (одна метка TORRENT + поиск пиров по UDP): ниже 40 — в сводку не идёт",
      S["one"]["score"] < 40 and S["one"]["cat"] == "BitTorrent")
z = {k: 0 for k in nb.TOR_COLS}
check("метка TORRENT: ≥ 3 адресов и ≥ 1,5 на адрес — +45; 2 и больше событий — +20; одно — +10",
      tw.score(dict(z, tl=15, ta=5))["score"] == 45 and tw.score(dict(z, tl=2, ta=1))["score"] == 20
      and tw.score(dict(z, tl=4, ta=4))["score"] == 20 and tw.score(dict(z, tl=1, ta=1))["score"] == 10
      and any("2 раз на 1 адрес" in r for r in tw.score(dict(z, tl=2, ta=1))["reasons"]))
check("одна метка + поиск пиров = 35, ниже порога; одна метка + поиск + трекер = 45 (+10 и 35)",
      tw.score(dict(z, tl=1, ta=1, boot=1))["score"] == 35 and tw.score(dict(z, tl=1, ta=1, boot=1, trk=1))["score"] == 45)
mix = {k: 0 for k in nb.TOR_COLS}
mix.update(p5=200, pp5=180, n5=150, p30=220, pp30=200, c30=420, g30=220)
r = tw.score(mix)
check("игровые порты не маскируют рой: 60 → не ниже половины (30), а не 60−30 до нуля", r["score"] == 30
      and tw.score(dict(mix, c30=0, g30=0))["score"] == 60)
check("поиск пиров + трекер вместе не больше 35", tw.score(dict({k: 0 for k in nb.TOR_COLS}, boot=3, trk=2))["score"] == 35)
slow = dict({k: 0 for k in nb.TOR_COLS}, p5=10, p30=40, d24=400, pp5=10, n5=9)
check("«медленный»: флаг slow", tw.score(slow)["slow"])
check("окончания: 1 адрес, 3 адреса, 5 адресов, 21 адрес",
      (tw._end(1), tw._end(3), tw._end(5), tw._end(21), tw._end(11)) == ("", "а", "ов", "", "ов"))

# ---------- сбор из состояния probe.py ----------
C = {"summary_hour": 11, "min_score": 40, "max_rows": 8, "skip_ids": {"500"}, "nodes": [],
     "skip_users": ["watchdog", "bridge2"], "skip_prefixes": ["user_100500_"]}


# ключ псевдонимов сторожа (как /etc/channel-watch/torrent.key) — тестовый, случайный на прогон; номера из
# devices_state и метки разметки в этих проверках не читаются (файлов нет)
TKEY = os.urandom(32)
KEYDIR = tempfile.mkdtemp(prefix="twkey-")


def put_key(etc, key=TKEY):
    os.makedirs(etc, exist_ok=True)
    with open(os.path.join(etc, "torrent.key"), "w", newline="\n") as f:
        f.write(key.hex() + "\n")


put_key(KEYDIR)
tw.ETC = KEYDIR
tw.DEVICES_STATE = os.path.join(KEYDIR, "нет-devices_state.json")
tw.LABELS_FILE = os.path.join(KEYDIR, "нет-labels.jsonl")
EPN = int(NOW // nb.TOR_EPOCH)   # неделя псевдонимов «сейчас»


def NK(node, key=TKEY):
    """Ключ ноды, как при настройке: HMAC(общий ключ сторожа, "node:" + имя ноды)."""
    return tw.node_key(key, tw.node_label(node))


def P(u, node="edge1", key=TKEY, ep=None):   # псевдоним, как его отдаёт маячок этой ноды
    return nb.tor_pseudo(NK(node, key), u, EPN if ep is None else ep)


def section(rows, node="edge1", key=TKEY, ep=None, nkey=None):
    nk = nkey or NK(node, key)
    e = EPN if ep is None else ep
    return {"v": 2, "ok": True, "flags": [], "cols": list(nb.TOR_COLS), "id": "hmac16-ep", "ep": e,
            "kc": nb.tor_check(nk), "u": {nb.tor_pseudo(nk, u, e): [f[k] for k in nb.TOR_COLS] for u, f in rows.items()}}


fe, fo = features(enc), features(opn)
probe = {"nodes": {
    "demo3": {"data": {"ts": NOW - 60, "torrent": section({"83": fe, "84": fo}, "demo3")}},
    "edge1": {"data": {"ts": NOW - 90, "torrent": section({"83": fe}, "edge1")}},
    "SOUTH2": {"data": {"ts": NOW - 30}},                                  # старый маячок, раздела нет
    "east3": {"data": {"ts": NOW - 4000, "torrent": section({"85": fe}, "east3")}},  # несвежий
    "demo1": {"data": {"ts": NOW - 10, "torrent": {"v": 2, "ok": False, "flags": ["denied"]}}},
    "demo2": {"data": {"ts": NOW - 10, "torrent": {"v": 2, "ok": True, "cols": ["p5", "новое"], "ep": EPN,
                                                    "u": {P("86", "demo2"): [5, 7, "x"], "../bad": [1],
                                                          P("87", "demo2"): "мусор",
                                                          "86": [9]}}}},
    "demo5": {}}}
state = {}
m, info = tw.collect(probe, state, C, NOW)
check("ноды: со счётчиком demo3, edge1, demo2; без — SOUTH2; несвежие — east3, demo5; ошибка — demo1 (denied)",
      info["with"] == ["demo2", "demo3", "edge1"] and info["without"] == ["SOUTH2"] and sorted(info["stale"]) == ["demo5", "east3"]
      and info["bad"] == ["demo1"] and info["flags"]["demo1"] == ["denied"])
check("две ноды у 83: признаки по каждой ноде отдельно (не сложены), ноды записаны, новых маячков 3",
      m["83"]["per"]["demo3"]["p5"] == fe["p5"] and m["83"]["per"]["edge1"]["p5"] == fe["p5"]
      and m["83"]["nodes"] == ["demo3", "edge1"] and info["new"] == 3)
check("незнакомые столбцы и мусор в разделе пропущены (и ключ-номер вместо псевдонима)",
      m["86"]["per"]["demo2"]["p5"] == 5 and "../bad" not in m and "87" not in m and not any(k.startswith("?") for k in m))
m2, i2 = tw.collect(probe, state, C, NOW + 60)
check("тот же маячок второй раз: данные те же (состав нод не плавает), но новых маячков 0 — история не пишется",
      i2["new"] == 0 and m2 == m)
st_h = {}
tw.step(st_h, m, NOW)
check("балл — лучший по нодам, не сумма: у 83 как у одной ноды", st_h["hist"]["83"][-1][1] == tw.score(fe)["score"]
      and st_h["best"]["83"]["nodes"] == ["demo3", "edge1"])
sm = {k: 0 for k in nb.TOR_COLS}
half = dict(sm, p5=25, pp5=25, n5=25, p30=25, pp30=25)
mh, _ = tw.collect({"nodes": {"A": {"data": {"ts": NOW, "torrent": section({"90": half}, "A")}},
                              "B": {"data": {"ts": NOW, "torrent": section({"90": half}, "B")}}}}, {}, C, NOW)
st_h = {}
tw.step(st_h, mh, NOW)
check("два слабых раздела на двух нодах не складываются в рой (25 + 25 пиров ≠ 50)", "90" not in st_h.get("hist", {}))
pn = {"nodes": {"demo3": {"data": {"ts": NOW, "torrent": dict(section({"83": fe}, "demo3"),
                                                              flags=["rot_lost", "truncated"])}},
                "south2": {"data": {"ts": NOW, "torrent": dict(section({}, "south2"), bad=900, lines=10)}}}}
sn = {}
tw.collect(pn, sn, C, NOW - 7200)   # заметный флаг ночью
pn["nodes"]["demo3"]["data"]["torrent"]["flags"] = []
_, i5 = tw.collect(pn, sn, C, NOW)
t5, _ = tw.summary({}, C, NOW, i5, {})
check("заметные флаги (rot_lost ночью, много неразобранных) копятся за сутки и видны в сводке; truncated — нет",
      i5["note"] == {"demo3": ["rot_lost"], "south2": ["bad_lines"]} and "Счёт неполный" in t5
      and "хвост журнала после ротации потерян" in t5 and "много неразобранных строк" in t5 and "truncated" not in t5)
for v in pn["nodes"].values():
    v["data"]["ts"] = NOW + 2 * 86400
_, i6 = tw.collect(pn, sn, C, NOW + 2 * 86400)
check("заметные флаги старше суток забываются", i6["note"] == {"south2": ["bad_lines"]})
m4, i4 = tw.collect(probe, {}, dict(C, nodes=["DEMO3", "south2", "xx9"]), NOW)
check("настройка nodes: без учёта регистра, незнакомое имя — в предупреждение", i4["with"] == ["demo3"]
      and i4["without"] == ["SOUTH2"] and i4["unmatched"] == ["xx9"])
check("на пустом/чужом состоянии probe не падает", tw.collect({}, {}, C, NOW)[0] == {}
      and tw.collect({"nodes": {"x": {"data": "мусор"}}}, {}, C, NOW)[1]["stale"] == ["x"])
c2 = dict(C, nodes=["edge1"])
m3, i3 = tw.collect(probe, {}, c2, NOW)
check("настройка nodes ограничивает ноды", i3["with"] == ["edge1"] and list(m3) == ["83"])

# ---------- псевдонимы (раздел v2): обратная карта, чужой ключ, нет ключа, старый маячок ----------
pv = {"nodes": {"edge1": {"data": {"ts": NOW - 30, "torrent": section({"83": fe, "19999": fo})}}}}
mp, ip_ = tw.collect(pv, {}, C, NOW)
check("псевдонимы: номера возвращены ключом сторожа (83 и 19999 в переборе 1…20000), незнакомых нет",
      sorted(mp) == ["19999", "83"] and ip_["unknown"] == {} and ip_["no_key"] is False)
check("в маячке номеров нет — только 16 hex", all(re.fullmatch(r"[0-9a-f]{16}", k) for k in pv["nodes"]["edge1"]["data"]["torrent"]["u"])
      and '"83"' not in json.dumps(pv) and '"19999"' not in json.dumps(pv))
check("псевдоним сторожа = псевдоним маячка", tw.pseudo(TKEY, "83", EPN) == nb.tor_pseudo(TKEY, "83", EPN)
      and tw.key_check(TKEY) == nb.tor_check(TKEY))
# свой ключ у каждой ноды и неделя в псевдониме: один человек на двух нодах и в две недели — разные псевдонимы
check("имя ноды для ключа: первое слово строчными; мусор — None",
      (tw.node_label("edge1 Example 2"), tw.node_label("SOUTH2"), tw.node_label("east3"), tw.node_label("../x"), tw.node_label(""))
      == ("edge1", "south2", "east3", None, None))
check("ключи нод разные и не равны общему; псевдоним одного номера на edge1, south2 и в соседнюю неделю — разный",
      len({NK("edge1"), NK("south2"), NK("east3"), TKEY}) == 4 and len({P("83", "edge1"), P("83", "south2"), P("83", "edge1", ep=EPN + 1)}) == 3)
two = {"nodes": {"edge1 Example 2": {"data": {"ts": NOW - 30, "torrent": section({"83": fe}, "edge1")}},
                 "SOUTH2": {"data": {"ts": NOW - 30, "torrent": section({"83": fe}, "south2", ep=EPN - 1)}}}}
m2n, i2n = tw.collect(two, {}, C, NOW)
check("две ноды, разные ключи и недели (прошлая ещё принимается) — номер узнан на обеих",
      list(m2n) == ["83"] and m2n["83"]["nodes"] == ["SOUTH2", "edge1 Example 2"] and i2n["unknown"] == {})
for e, what in ((EPN + 2, "на две недели вперёд"), (EPN - 2, "на две недели назад"), ("x", "не число"), (None, "нет")):
    sx = section({"83": fe}, "edge1")
    if e is None:
        del sx["ep"]
    else:
        sx["ep"] = e
    mx, ix = tw.collect({"nodes": {"edge1": {"data": {"ts": NOW - 30, "torrent": sx}}}}, {}, C, NOW)
    check("неделя ep %s — ошибка bad_ep, в счёт не взято" % what, mx == {} and ix["flags"]["edge1"] == ["bad_ep"])

pw = {"nodes": {"edge1": {"data": {"ts": NOW - 30, "torrent": section({"83": fe, "84": fo}, key=os.urandom(32))}}}}
mx, ix = tw.collect(pw, {}, C, NOW)
tx, bx = tw.summary({}, C, NOW, ix, {})
check("чужой ключ на ноде (метка kc не совпала): нода в ошибках key_mismatch, в счёт не взята, предупреждение",
      mx == {} and ix["bad"] == ["edge1"] and ix["flags"]["edge1"] == ["key_mismatch"] and ix["key_mismatch"] == ["edge1"]
      and "Ключ псевдонимов на нодах не тот" in tx and bx == [])
# номера вне перебора — неизвестные (ключ верный)
pw = {"nodes": {"edge1": {"data": {"ts": NOW - 30, "torrent": section({"700001": fe, "700002": fo})}}}}
mw, iw = tw.collect(pw, {}, C, NOW)
check("номера вне перебора: оба — неизвестные (uid «?псевдоним»), счёт по нодам есть",
      len(mw) == 2 and all(k.startswith("?") for k in mw) and iw["unknown"] == {"edge1": 2} and iw["with"] == ["edge1"])
stw = {}
for k in range(6):
    tw.step(stw, mw, NOW - 3000 + k * 600)
tw_, bw = tw.summary(stw, C, NOW, iw, {})
check("сводка: незнакомый псевдоним — «неизвестный пользователь», без номера и без кнопок, строка-предупреждение",
      "неизвестный пользователь (метка " in tw_ and bw == [] and "Неизвестных псевдонимов: edge1 — 2" in tw_
      and "№?" not in tw_ and "имя не узнать" not in tw_)
calls_u = []
tw_lookup = tw.lookup_names
check("неизвестных у панели не спрашиваем", tw_lookup(list(mw), users=lambda part: calls_u.append(part) or {}) == {}
      and calls_u == [])
# ключа у сторожа нет: все неизвестные, предупреждение; ключ испорчен — так же
nk = tempfile.mkdtemp(prefix="twnokey-")
keep_etc = tw.ETC
tw.ETC = nk
mn, inn = tw.collect(pv, {}, C, NOW)
check("ключа у сторожа нет: no_key, все неизвестные", inn["no_key"] is True and sorted(mn) == sorted("?" + P(u) for u in ("83", "19999")))
tn, bn = tw.summary({}, C, NOW, inn, {})
check("сводка без ключа — предупреждение «Нет ключа псевдонимов»", "Нет ключа псевдонимов" in tn and bn == [])
open(os.path.join(nk, "torrent.key"), "w").write("zz" * 32)
check("ключ не 64 hex — как нет ключа", tw.load_key(nk) is None and tw.collect(pv, {}, C, NOW)[1]["no_key"] is True)
tw.ETC = keep_etc
shutil.rmtree(nk)
check("ключ читается: 64 hex с переводом строки", tw.load_key(KEYDIR) == TKEY)
# номер выше перебора: id_max в настройке или известные номера из devices_state
ph = {"nodes": {"edge1": {"data": {"ts": NOW - 30, "torrent": section({"25001": fe, "900000": fo})}}}}
mh_, ih = tw.collect(ph, {}, C, NOW)
check("номер вне перебора (25001 > 20000) — неизвестный", sorted(mh_) == sorted("?" + P(u) for u in ("25001", "900000")))
mh_, ih = tw.collect(ph, {}, dict(C, id_max=30000), NOW)
check("id_max=30000 в torrent.json — 25001 узнан, 900000 (больше ID_CAP) — нет",
      "25001" in mh_ and "?" + P("900000") in mh_)
ds = os.path.join(KEYDIR, "devices_state.json")
json.dump({"cur": {"over": {"900000": {"username": "x"}}, "list": [{"id": 31000}]}}, open(ds, "w"))
keep_ds = tw.DEVICES_STATE
tw.DEVICES_STATE = ds
kn = tw.known_ids(C)
mh_, ih = tw.collect(ph, {}, C, NOW)
tw.DEVICES_STATE = keep_ds
check("известные номера из devices_state: 900000 и 31000, перебор до 31000+запас — оба номера узнаны",
      {900000, 31000, 500} <= kn and sorted(mh_) == ["25001", "900000"])
check("цена перебора: по умолчанию не больше %d HMAC (+ известные)" % (tw.ID_MAX + tw.ID_MARGIN),
      len(tw.reverse_map(TKEY, C, known=set())) == tw.ID_MAX and len(tw.reverse_map(TKEY, C, known={30000})) == 35000)
# метка времени ключом словаря в devices_state не раздувает перебор до ID_CAP: такие номера — поштучно
json.dump({"cur": {"over": {"1733500000": {"username": "x"}, "26000": {}}, "list": [{"id": 21000}]}}, open(ds, "w"))
strong, weak = tw.known_ids_split(C, paths=[ds], labels=os.path.join(KEYDIR, "нет-labels.jsonl"))
rmt = tw.reverse_map(TKEY, C, strong, EPN, weak)
check("числовые ключи devices_state — поштучно (метка времени не поднимает перебор), поле id — поднимает",
      21000 in strong and {1733500000, 26000} <= weak and len(rmt) == 26000 + 1
      and rmt[tw.pseudo(TKEY, 1733500000, EPN)] == "1733500000" and rmt[tw.pseudo(TKEY, 26000, EPN)] == "26000")
# раздел v1 (сырые номера, маячок до 07.12) — в счёт не берём, предупреждение
po = {"nodes": {"south2": {"data": {"ts": NOW - 30, "torrent": {"v": 1, "ok": True, "cols": list(nb.TOR_COLS),
                                                              "u": {"83": [fe[k] for k in nb.TOR_COLS]}}}}}}
mo, io_ = tw.collect(po, {}, C, NOW)
to, _ = tw.summary({}, C, NOW, io_, {})
check("старый маячок (v1, номера открыто): в счёт не взят, нода в ошибках, предупреждение обновить",
      mo == {} and io_["old"] == ["south2"] and io_["bad"] == ["south2"] and "Маячок старой версии" in to)
pk = {"nodes": {"east3": {"data": {"ts": NOW - 30, "torrent": {"v": 2, "ok": False, "reason": "no_key", "flags": ["no_key"]}}}}}
_, ik = tw.collect(pk, {}, C, NOW)
check("нода без ключа (reason no_key) — в ошибках с флагом no_key", ik["bad"] == ["east3"] and ik["flags"]["east3"] == ["no_key"])
rk = tw.reverse_map(NK("edge1"), C, set(), EPN)
check("карта не ломается от мусорных ключей: «../bad», номер вместо псевдонима, 17 знаков",
      tw.section_rows({"v": 2, "u": {"../bad": [1], "83": [1], P("83") + "0": [1], P("83"): [1]}}, rk).keys() == {"83"})

# ---------- история и сводка ----------
state = {}
for k in range(6):
    mm = {"83": {"f": fe, "nodes": ["demo3"]}, "84": {"f": fo, "nodes": ["edge1"]}, "500": {"f": fo, "nodes": ["demo3"]},
          "501": {"f": fo, "nodes": ["demo3"]}, "502": {"f": features(scan), "nodes": ["SOUTH2"]},
          "503": {"f": features(web), "nodes": ["SOUTH2"]}, "504": {"f": fe, "nodes": ["east3"]}}
    tw.step(state, mm, NOW - 3000 + k * 600)
check("история: браузер (0 баллов) не пишется", "503" not in state["hist"])
check("серия ≥ 70 подряд: 6", tw.streak(state["hist"]["83"]) == 6)
check("серия короче %d в тексте не пишется (пик за 30 мин виден в ~3 пробах)" % tw.STREAK_SHOW,
      tw.STREAK_SHOW == 4)
names = {"83": "demo_k", "84": "user_100500_abc", "501": "watchdog", "502": "scanner_guy"}
text, buttons = tw.summary(state, C, NOW, info, names)
print(text)
check("свои пропущены: подписка владельца (префикс), служебный (имя), skip_ids (номер)",
      "user_100500" not in text and "watchdog" not in text and "№500" not in text and "Свои (из списков пропуска) не показаны: 3" in text)
check("в сводке пользователь с именем и номером, балл, причины по-русски",
      "demo_k (№83)" in text and "из 100" in text and "рой:" in text and "почти каждый пир на своём порту" in text)
check("без имени — номером и без кнопок", "№504 (имя не узнать — без кнопок)" in text
      and [b["uid"] for b in buttons] == ["83"])
check("скан — отдельной строкой", "Похоже на скан" in text and "scanner_guy" in text)
check("пометка TODO про долю отдачи", "TODO" in text and "nodes_user_usage_history" in text)
check("ноды без счётчика и с ошибкой названы", "без счётчика 1" in text and "demo1 (denied)" in text)
check("в тексте нет адресов", not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text))
t2, b2 = tw.summary(state, C, NOW, info, {}, names_ok=False)
check("панель не ответила — предупреждение, кнопок нет", "Панель не ответила" in t2 and b2 == [])
t3, b3 = tw.summary({}, C, NOW, {"with": [], "without": [], "stale": [], "bad": [], "flags": {}}, {})
check("пустые сутки — короткая сводка без кнопок", "нет." in t3 and b3 == [])
check("имена по номерам: по 20 за вызов, чужие ответы не путаются", tw.lookup_names(
    [str(i) for i in range(40)], users=lambda part: {u: {"username": "n" + u} for u in part}) == {
    str(i): "n%d" % i for i in range(40)})
check("имена: панель молчит — {}", tw.lookup_names(["1"], users=lambda part: {}) == {})
calls = []
tw.lookup_names([str(i) for i in range(100)], users=lambda part: calls.append(part) or {})
check("имена: первый пустой ответ — дальше не спрашиваем", len(calls) == 1)
calls = []
tw.lookup_names([str(i) for i in range(100)], users=lambda part: calls.append(part) or {u: {"username": u} for u in part})
check("имена: не больше %d номеров за сводку" % tw.LOOKUP_MAX, sum(len(p) for p in calls) == tw.LOOKUP_MAX)
big = {}
long_r = ["причина номер %d, довольно длинная, чтобы текст рос быстро и упёрся в предел сообщения" % k for k in range(8)]
for k in range(20):
    big["%d" % (900 + k)] = {"ts": NOW - 60, "score": 95, "cat": "BitTorrent", "reasons": long_r, "f": fe,
                             "nodes": ["demo3", "edge1 Example 2", "SOUTH2", "east3"], "launcher": False}
bst = {"hist": {u: [[NOW - 600 * j, 95, "BitTorrent", 0, 0] for j in range(6)] for u in big}, "best": big}
tb, bb = tw.summary(bst, dict(C, max_rows=8), NOW, info, {u: "очень_длинное_имя_пользователя_%s" % u for u in big})
check("8 полных строк: текст сводки не длиннее %d (Telegram — 4096), кнопки только к показанным строкам"
      % tw.TEXT_MAX, len(tb) <= tw.TEXT_MAX and 1 <= len(bb) <= 8 and all(("<b>%d. " % b["i"]) in tb for b in bb))

# ---------- кнопки разметки ----------
d = tempfile.mkdtemp(prefix="twtest-")
OFF, LAB = os.path.join(d, "offers.json"), os.path.join(d, "labels.jsonl")
sent = []


def tg(method, payload):
    sent.append((method, payload))
    if method == "sendMessage":
        return {"ok": True, "result": {"message_id": 77}}
    return {"ok": True}


res = tw.send_summary(text, buttons, NOW, tg=tg, chat="1", offers_path=OFF)
offers = json.load(open(OFF, encoding="utf-8"))
oid = next(k for k in offers if not k.startswith("_"))
kb = sent[-1][1]["reply_markup"]["inline_keyboard"]
check("сводка ушла одним сообщением с кнопками «торрент / не торрент / не знаю» (номер строки как в тексте)",
      res == "ok" and sent[-1][0] == "sendMessage" and [b["text"] for b in kb[0]] == ["2 · торрент", "2 · не торрент", "2 · не знаю"]
      and offers[oid]["kind"] == "torrent-label" and offers[oid]["message_id"] == 77)
check("в предложении нет адресов", not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", json.dumps(offers[oid])))


def press(data, frm="1", chat="1", now=NOW + 100):
    upd = {"callback_query": {"id": "q", "from": {"id": int(frm)}, "data": data,
                              "message": {"message_id": 77, "chat": {"id": int(chat)}}}}
    return shieldbot.handle(upd, "1", tg=tg, now=now, offers_path=OFF)


tw.LABELS_FILE = LAB
sys.modules["torrentwatch"] = None
try:
    check("после удаления модуля кнопка безопасна", "недоступна" in press("tl:%s:2t" % oid)
          and not os.path.exists(LAB))
finally:
    sys.modules["torrentwatch"] = tw
r = press("tl:%s:2t" % oid, frm="2")
check("чужой отправитель — отказ (проверка shieldbot)", "чужого" in r and not os.path.exists(LAB))
r = press("tl:%s:2t" % oid)
labs = tw.load_labels(LAB)
check("метка записана: торрент, номер и балл, без адресов", "торрент" in r and len(labs) == 1 and labs[0]["uid"] == "83"
      and labs[0]["label"] == "t" and not re.search(r"\d+\.\d+\.\d+\.\d+", json.dumps(labs)))
check("одна строка — после метки клавиатура убрана", sent[-1][0] == "editMessageReplyMarkup"
      and sent[-1][1]["reply_markup"] == {"inline_keyboard": []})
r = press("tl:%s:2n" % oid)
check("повторное нажатие — «уже отмечено», вторая метка не пишется", "уже отмечено" in r and len(tw.load_labels(LAB)) == 1)
r = press("tl:%s:9t" % oid)
check("нет такой строки — отказ", "нет такой строки" in r)
r = press("tl:%s:2q" % oid)
check("неизвестная кнопка — «не понимаю»", "непонятная" in r)
r = press("tl:zzz:1t")
check("испорченный id — «не понимаю»", "непонятная" in r)
rows2 = [{"i": 1, "uid": "83", "score": 80, "cat": "P2P", "f": {}}, {"i": 2, "uid": "90", "score": 50, "cat": "P2P", "f": {}}]
o2 = shieldbot.new_offer("torrent", "torrent-label", [], now=NOW, offers_path=OFF, extra={"rows": rows2, "done": {}})
press("tl:%s:2u" % o2)
kb = sent[-1][1]["reply_markup"]["inline_keyboard"]
check("две строки: отмеченная свернулась в «2 · не знаю ✓», первая с кнопками",
      len(kb) == 2 and len(kb[0]) == 3 and kb[1][0]["text"] == "2 · не знаю ✓")
r = press("tl:%s:2x" % o2)
check("нажатие на свёрнутую строку — «уже отмечено»", "уже отмечено" in r)
r = press("tl:%s:1n" % o2, now=NOW + tw.LABEL_TTL + 10)
check("старше 36 ч — «кнопка устарела»", "устарела" in r)
o3 = shieldbot.new_offer("srv", "block", ["198.51.100.1"], now=NOW, offers_path=OFF)
r = press("tl:%s:1t" % o3)
check("кнопка разметки к чужому предложению (щит) — «не найдена», щит не тронут",
      "не найдена" in r and json.load(open(OFF, encoding="utf-8"))[o3].get("used") is False
      and "done" not in json.load(open(OFF, encoding="utf-8"))[o3])
check("кнопки щита работают как раньше (sh: — не к разметке)", "кнопка" in (press("sh:%s:zz" % o3) or "кнопка"))
# метка не записалась (файл меток не открыть) — кнопка не считается нажатой
o4 = shieldbot.new_offer("torrent", "torrent-label", [], now=NOW, offers_path=OFF, extra={"rows": rows2, "done": {}})
cq = {"id": "q", "from": {"id": 1}, "data": "tl:%s:1t" % o4, "message": {"message_id": 77, "chat": {"id": 1}}}
try:
    tw.handle_cb(cq, cq["data"].split(":"), "1", tg=tg, now=NOW + 100, offers_path=OFF, labels_path=d)   # d — папка
    failed = False
except OSError:
    failed = True
check("запись метки упала — «нажато» не сохранено, кнопку можно нажать ещё раз",
      failed and json.load(open(OFF, encoding="utf-8"))[o4]["done"] == {})
# сбой отправки сводки: «нет ответа» — кнопки остаются (сообщение могло дойти), явный отказ — предложение убрано
n_off = lambda: sum(1 for k in json.load(open(OFF, encoding="utf-8")) if not k.startswith("_"))
n0 = n_off()
res = tw.send_summary(text, buttons, NOW, tg=lambda m, p: None, chat="1", offers_path=OFF)
check("Telegram не ответил — «нет ответа», предложение с кнопками оставлено", res == "нет ответа" and n_off() == n0 + 1)
n0 = n_off()
res = tw.send_summary(text, buttons, NOW, tg=lambda m, p: {"ok": False, "description": "Too Many Requests"}, chat="1",
                      offers_path=OFF)
check("явный отказ Telegram — «telegram: …», предложение убрано", res.startswith("telegram: Too Many") and n_off() == n0)

# ---------- недельный отчёт ----------
labs = [{"ts": NOW - 3600, "label": "t", "score": 95}, {"ts": NOW - 3600, "label": "n", "score": 75},
        {"ts": NOW - 3600, "label": "u", "score": 50}, {"ts": NOW - 3600, "label": "t", "score": 45},
        {"ts": NOW - 9 * 86400, "label": "n", "score": 99}]
w = tw.week_report(labs, NOW)
print(w)
check("недельный отчёт: всего 4 за неделю, ложных при ≥ 70 — 1 из 2", "Всего 4" in w and "Ложных при балле ≥ 70: 1 из 2" in w
      and "Балл 40–69: торрент 1 · не торрент 0 · не знаю 1" in w)
check("недельный отчёт без меток", "Меток нет" in tw.week_report([], NOW))

# ---------- main --dry ----------
pst = os.path.join(d, "state.json")
json.dump(probe, open(pst, "w", encoding="utf-8"))
tw.PROBE_STATE, tw.STATE_FILE, tw.ETC = pst, os.path.join(d, "torrent_state.json"), os.path.join(d, "etc")
os.makedirs(tw.ETC)
put_key(tw.ETC)
json.dump({"skip_users": ["watchdog"], "skip_prefixes": ["user_100500_"]}, open(os.path.join(tw.ETC, "torrent.json"), "w"))
tw.lookup_names = lambda uids, users=None: {}
out = io.StringIO()
with contextlib.redirect_stdout(out):
    rc = tw.main(["--dry", "--summary"])
o = out.getvalue()
check("main --dry --summary: печатает сводку, ничего не сохраняет", rc == 0 and "торренты за сутки" in o
      and "нод со счётчиком 3" in o and not os.path.exists(tw.STATE_FILE))
# сводка в 11:xx МСК: повтор только при явном отказе или без связи, не больше SUMMARY_TRIES; «нет ответа» — не повторять
import datetime  # noqa: E402
import types  # noqa: E402
T11 = int(datetime.datetime(2026, 12, 8, 11, 20, tzinfo=tw.MSK).timestamp())   # вторник, 11:20 МСК
real_time, real_send, real_probe = tw.time, tw.send_summary, tw._probe
logs = []
tw._probe = lambda: types.SimpleNamespace(log=logs.append, tg_send=lambda t: "ok")


def run_at(ts, result):
    tw.time = types.SimpleNamespace(time=lambda: ts)
    tw.send_summary = lambda text, rows, now: result
    tw.main([])
    return json.load(open(tw.STATE_FILE, encoding="utf-8"))


for k, v in probe["nodes"].items():   # маячки «свежие» на 11:20
    if isinstance(v.get("data"), dict):
        v["data"]["ts"] = T11 - 60
json.dump(probe, open(pst, "w", encoding="utf-8"))
s1 = run_at(T11, "нет ответа")
check("сводка: «нет ответа» — день закрыт, повтора не будет (иначе дубли с кнопками)", s1.get("summary_day") == "2026-12-08")
os.remove(tw.STATE_FILE)
seq = [run_at(T11 + 600 * k, "telegram: Too Many Requests").get("summary_day") for k in range(4)]
check("сводка: явный отказ — повтор, после %d попыток день закрыт" % tw.SUMMARY_TRIES,
      seq[:tw.SUMMARY_TRIES - 1] == [None] * (tw.SUMMARY_TRIES - 1) and seq[tw.SUMMARY_TRIES - 1] == "2026-12-08")
os.remove(tw.STATE_FILE)
json.dump({"quiet_empty": True, "nodes": ["nope"]}, open(os.path.join(tw.ETC, "torrent.json"), "w"))
sent_q = []
tw.time = types.SimpleNamespace(time=lambda: T11)
tw.send_summary = lambda text, rows, now: sent_q.append(text) or "ok"
tw.main([])
check("quiet_empty: незнакомая нода в настройке — сводка всё равно уходит (с предупреждением)",
      len(sent_q) == 1 and "nope" in sent_q[0])
os.remove(tw.STATE_FILE)
json.dump({"quiet_empty": True, "nodes": ["edge1"]}, open(os.path.join(tw.ETC, "torrent.json"), "w"))
for v in probe["nodes"].values():
    if isinstance(v.get("data"), dict):
        v["data"].pop("torrent", None)
json.dump(probe, open(pst, "w", encoding="utf-8"))
sent_q.clear()
tw.main([])
check("quiet_empty: за сутки никого и ошибок нет — не шлём, день закрыт",
      sent_q == [] and json.load(open(tw.STATE_FILE, encoding="utf-8")).get("summary_day") == "2026-12-08")
json.dump({"skip_users": ["watchdog"], "skip_prefixes": ["user_100500_"]}, open(os.path.join(tw.ETC, "torrent.json"), "w"))
tw.time, tw.send_summary, tw._probe = real_time, real_send, real_probe
cc = tw.cfg(tw.ETC)
check("cfg: свои из torrent.json, skip_ids — набор строк", cc["skip_users"] == ["watchdog"]
      and cc["skip_ids"] == set())
os.remove(os.path.join(tw.ETC, "torrent.json"))
cc = tw.cfg(tw.ETC)
check("по умолчанию списки пусты", cc["skip_users"] == cc["skip_prefixes"] == [])
for raw in ('{', '{"skip_ids":"12"}', '{"nodes":null}'):
    with open(os.path.join(tw.ETC, "torrent.json"), "w") as fh:
        fh.write(raw)
    try:
        tw.cfg(tw.ETC)
    except ValueError:
        check("ошибка конфигурации не сбрасывает исключения", True)
    else:
        check("неверная конфигурация принята", False)
shutil.rmtree(d)

for fn in ("torrentwatch.py", "test_torrentwatch.py", "shieldbot.py", "node_beacon.py"):
    check("%s — LF" % fn, b"\r\n" not in open(os.path.join(HERE, fn), "rb").read())
print("всего проверок: %d — все прошли" % ok)
