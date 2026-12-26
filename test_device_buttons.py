"""Тесты кнопок к превышению лимита устройств: panel_devices_act.py (исполнитель на панели), devicebot.py (кнопки),
вход в shieldbot.handle, devicewatch.offers — без сети и серверов: python test_device_buttons.py
Имена, номера, HWID и токен — выдуманные."""
import datetime as dt
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

import devicebot as db
import devicewatch as dw
import panel_devices_act as pa
import shieldbot as sb

HERE = os.path.dirname(os.path.abspath(__file__))
MSK = pa.MSK
NOW = dt.datetime(2026, 11, 28, 14, 0, tzinfo=MSK).timestamp()
NIGHT = dt.datetime(2026, 11, 28, 3, 0, tzinfo=MSK).timestamp()
DAY = 86400
TOKEN = "FAKE-TOKEN-abc123xyz"
IP_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
ok = 0


def check(name, cond):
    global ok
    if not cond:
        print("FAIL", name)
        sys.exit(1)
    ok += 1


def iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


HW = {"a": "HWID-FAKE-PHONE-0001", "b": "HWID-FAKE-PC-0002", "c": "HWID-FAKE-OLD-0003", "d": "HWID-FAKE-OLD-0004"}


class FakePanel:
    def __init__(self, users=None, devs=None, fail_delete=False, fail_revoke=False, api=True, change_su=False,
                 fail_user_after_revoke=False, limit=2):
        self.users = users if users is not None else {
            101: {"id": 101, "username": "client_fake", "status": "ACTIVE", "limit": limit}}
        self.su = {}
        self.change_su, self.fail_user_after_revoke = change_su, fail_user_after_revoke
        self.devs = devs if devs is not None else {101: [
            {"hwid": HW["a"], "userId": 101, "deviceModel": "Pixel Fake", "platform": "Android", "osVersion": "14",
             "createdAt": iso(NOW - 90 * DAY), "updatedAt": iso(NOW - 3600)},
            {"hwid": HW["b"], "userId": 101, "deviceModel": "PC Fake", "platform": "Windows", "osVersion": "11",
             "createdAt": iso(NOW - 20 * DAY), "updatedAt": iso(NOW - 2 * DAY)},
            {"hwid": HW["c"], "userId": 101, "deviceModel": "Old Fake", "platform": "iOS", "osVersion": "16",
             "createdAt": iso(NOW - 200 * DAY), "updatedAt": iso(NOW - 60 * DAY)},
            {"hwid": HW["d"], "userId": 101, "deviceModel": "Older<b>", "platform": "iOS", "osVersion": "15",
             "createdAt": iso(NOW - 300 * DAY), "updatedAt": iso(NOW - 120 * DAY)}]}
        self.calls = []
        self.fail_delete, self.fail_revoke, self.api = fail_delete, fail_revoke, api

    def ping(self):
        if not self.api:
            raise pa.Refuse("API не ответил: URLError")
        return True

    def user(self, uid):
        if self.fail_user_after_revoke and ("revoke", int(uid)) in self.calls:
            raise pa.Refuse("база панели не ответила")
        u = self.users.get(int(uid))
        if u is None:
            return None
        u = dict(u)
        u.setdefault("su", self.su.get(int(uid), "SUFAKE%d" % int(uid)))
        return u

    def any_user_id(self):
        return min(self.users) if self.users else None

    def devices(self, uid):
        return [dict(x) for x in self.devs.get(int(uid), [])]

    def delete(self, uid, hwid):
        if self.fail_delete:
            raise pa.Refuse("API POST hwid: HTTP 500")
        self.calls.append(("delete", uid, hwid))
        self.devs[int(uid)] = [x for x in self.devs[int(uid)] if x["hwid"] != hwid]

    def revoke(self, uid):
        if self.fail_revoke:
            raise pa.Refuse("API POST users: HTTP 500")
        self.calls.append(("revoke", uid))
        if self.change_su:
            self.su[int(uid)] = "SUCHANGED"


def many(n_active, n_old, limit, uid=101):
    """Панель с n_active активными и n_old неактивными устройствами."""
    devs = [{"hwid": "HWID-FAKE-ACT-%03d" % i, "userId": uid, "deviceModel": "Act%d" % i, "platform": "Android",
             "osVersion": "14", "createdAt": iso(NOW - 50 * DAY), "updatedAt": iso(NOW - 3600 * (i + 1))}
            for i in range(n_active)]
    devs += [{"hwid": "HWID-FAKE-OLD-%03d" % i, "userId": uid, "deviceModel": "Old%d" % i, "platform": "iOS",
              "osVersion": "15", "createdAt": iso(NOW - 300 * DAY), "updatedAt": iso(NOW - (40 + i) * DAY)}
             for i in range(n_old)]
    return FakePanel(devs={uid: devs}, limit=limit)


def mtag(i, kind="ACT"):
    return pa.dev_tag("HWID-FAKE-%s-%03d" % (kind, i))


SKIP = {"skip_users": ["watchdog"], "skip_prefixes": ["own_fake_"]}
T = {h: pa.dev_tag(v) for h, v in HW.items()}

# ---------- грамматика ----------
good = ["status", "list 101", "prune 101 30", "prune 101 365", "drop 101 " + T["a"]]
bad = ["", "status ", " status", "STATUS", "list", "list 0", "list 01", "list -1", "list 101 102", "list 1;id",
       "prune 101 29", "prune 101 366", "prune 101 1000", "prune 101", "drop 101 " + HW["a"], "drop 101 " + T["a"].upper(),
       "drop 101 " + T["a"] + "0", "drop  101 " + T["a"], "drop 101\t" + T["a"], "list 101\nstatus", "rm -rf /",
       "list 12345678901", "status && id", "list $(id)"]
for g in good:
    check("грамматика принимает: " + g, pa.parse(g) is not None and db.ARG.fullmatch(g) is not None)
for b in bad:
    check("грамматика отказывает: %r" % b, pa.parse(b) is None)
check("prune 30–365 — и в devicebot регулярка того же вида", db.ARG.pattern == pa.GRAMMAR.pattern)
check("разбор: drop -> метка", pa.parse("drop 101 " + T["a"]) == ("drop", ["101", T["a"]]))

# ---------- исполнитель ----------
with tempfile.TemporaryDirectory() as tmp:
    logp = os.path.join(tmp, "act.log")
    LOG = []

    def log(action, uid, tag, result, now):
        LOG.append((action, uid, tag, result))
        pa.audit(action, uid, tag, result, now, path=logp)

    CAPN = [0]

    def cap(n=10, dev_limit=pa.PRUNE_DAY_MAX):   # каждый раз свой счётчик
        CAPN[0] += 1
        return pa.Cap(os.path.join(tmp, "cap%d-%d-%d.json" % (n, dev_limit, CAPN[0])), n, log_path=None,
                      dev_limit=dev_limit)

    p = FakePanel()
    r = pa.act("status", p, SKIP, cap(), NOW, log)
    check("status: API, база, список устройств, свои — да; предел и счёт",
          r["ok"] and r["api"] and r["db"] and r["devices_api"] and r["skip"] and r["cap"] == 10 and r["used_today"] == 0)
    check("status: ссылки подписки в выдаче нет", "SUFAKE" not in json.dumps(r))
    r = pa.act("status", FakePanel(api=False), SKIP, cap(), NOW, log)
    check("status: API не отвечает — ok false", not r["ok"] and r["api"] is False)
    r = pa.act("status", p, {}, cap(), NOW, log)
    check("status: нет списка своих — ok false", not r["ok"] and r["skip"] is False)
    r = pa.act("rm -rf /", p, SKIP, cap(), NOW, log)
    check("чужая команда — точный отказ", r == {"ok": False, "error": "команда не разрешена"})

    r = pa.act("list 101", p, SKIP, cap(), NOW, log)
    out = json.dumps(r, ensure_ascii=False)
    check("list: 4 устройства, лимит 2, превышение, активных 2", r["ok"] and r["count"] == 4 and r["limit"] == 2
          and r["over"] and r["active"] == 2)
    check("list: полного HWID нет, есть метки, ссылки подписки нет",
          not any(v in out for v in HW.values()) and T["a"] in out and "SUFAKE" not in out)
    check("list: свежие первыми", r["devices"][0]["h"] == T["a"])
    check("list: модель очищена от разметки", r["devices"][-1]["model"] == "Olderb")
    check("list: ничего не удалено и не записано в журнал", not p.calls and not LOG)

    r = pa.act("prune 101 30", p, SKIP, cap(), NOW, log)
    check("prune: удалены только старше 30 дней", r["ok"] and r["deleted"] == 2 and r["left"] == 2 and r["more"] == 0
          and sorted(c[2] for c in p.calls) == sorted([HW["c"], HW["d"]]))
    check("prune: ключи не менялись", not any(c[0] == "revoke" for c in p.calls))
    check("prune: сначала строка «начинаю», потом по строке на устройство",
          [x[0] for x in LOG] == ["prune"] * 3 and LOG[0][3].startswith("начинаю") and all(len(x[2]) == 16 for x in LOG[1:]))
    text = open(logp, encoding="utf-8").read()
    check("журнал: ни полного HWID, ни 16-значной метки, ни токена",
          not any(v in text for v in HW.values()) and T["c"] not in text and T["c"][:8] in text and TOKEN not in text)
    r = pa.act("prune 101 30", p, SKIP, cap(), NOW, log)
    check("prune после: устройств 2 из 2 — уже не больше лимита, отказ", not r["ok"] and "не больше лимита" in r["error"])

    nodate = FakePanel().devs
    for x in nodate[101][2:]:
        x["updatedAt"] = None
    p = FakePanel(devs=nodate)
    r = pa.act("prune 101 30", p, SKIP, cap(), NOW, log)
    check("prune: устройства без даты не трогаются", r["ok"] and r["deleted"] == 0 and not p.calls)
    lst = pa.act("list 101", p, SKIP, cap(), NOW, log)
    act_, old_ = db.split(lst, NOW)
    check("кнопки: без даты — ни в «неактивные», ни в активные", len(old_) == 0 and len(act_) == 2)
    check("«активные» исполнителя и кнопок совпадают", lst["active"] == len(act_))

    p = FakePanel(limit=1)
    LOG.clear()
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("drop: удалено, ключи сменены, ссылка сверена — та же", r["ok"] and r["deleted"] and r["revoked"]
          and r["link_checked"] and r["link_changed"] is False and p.calls == [("delete", 101, HW["a"]), ("revoke", 101)])
    check("drop: «начинаю» в журнале до изменений, итог после", LOG[0][3].startswith("начинаю") and "ссылка прежняя" in LOG[-1][3])
    check("drop: выдача без HWID и без ссылки подписки", HW["a"] not in json.dumps(r) and "SUFAKE" not in json.dumps(r))
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("drop: повтор — устройства уже нет", not r["ok"] and "уже нет" in r["error"])
    r = pa.act("drop 101 " + "0" * 16, p, SKIP, cap(), NOW, log)
    check("drop: чужая метка — отказ, ничего не удалено", not r["ok"] and len(p.calls) == 2)

    p = FakePanel(fail_revoke=True, limit=1)
    r = pa.act("drop 101 " + T["b"], p, SKIP, cap(), NOW, log)
    check("drop: удалено, но смена ключей не вышла — так и сказано", not r["ok"] and r["deleted"] and not r["revoked"]
          and "ключи сменить не вышло" in r["error"])
    check("drop: частичный итог — в журнале", "ключи НЕ сменены" in LOG[-1][3])
    p = FakePanel(fail_delete=True, limit=1)
    r = pa.act("drop 101 " + T["b"], p, SKIP, cap(), NOW, log)
    check("drop: удаление не вышло — ключи не трогали", not r["ok"] and not r["deleted"] and not p.calls)

    # ссылка подписки после смены ключей
    p = FakePanel(change_su=True, limit=1)
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("drop: ссылка подписки сменилась — ok false, громко", not r["ok"] and r["link_changed"] and r["revoked"]
          and "ССЫЛКА ПОДПИСКИ СМЕНИЛАСЬ" in r["error"] and "ССЫЛКА ПОДПИСКИ СМЕНИЛАСЬ" in LOG[-1][3])
    check("drop: сами ссылки ни в выдаче, ни в журнале", "SUFAKE" not in json.dumps(r) and "SUCHANGED" not in json.dumps(r)
          and "SUFAKE" not in open(logp, encoding="utf-8").read() and "SUCHANGED" not in open(logp, encoding="utf-8").read())
    p = FakePanel(fail_user_after_revoke=True, limit=1)
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("drop: сверить ссылку не вышло — ok false, но сказано, что ключи сменены",
          not r["ok"] and r["revoked"] and r["link_checked"] is False and "сверить не вышло" in r["error"])
    p = FakePanel(users={101: {"id": 101, "username": "client_fake", "status": "ACTIVE", "limit": 1, "su": None}})
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("drop: ссылка подписки до смены не прочиталась — отказ, ничего не тронуто", not r["ok"] and not p.calls
          and "ссылка подписки" in r["error"])

    # drop только для активных и только если активных больше лимита
    p = FakePanel(limit=2)   # 2 активных, 2 неактивных, лимит 2
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("drop: активных не больше лимита (лишние неактивные) — отказ, хватит prune", not r["ok"] and not p.calls
          and "Убрать неактивные" in r["error"])
    p = FakePanel(limit=1)
    r = pa.act("drop 101 " + T["c"], p, SKIP, cap(), NOW, log)
    check("drop: неактивное устройство — отказ (для него prune)", not r["ok"] and not p.calls and "неактивно" in r["error"])

    # журнал: до действия — обязателен, после — итог не портит
    def log_fail_start(action, uid, tag, result, now):
        if result.startswith("начинаю"):
            raise OSError("диск")
    p = FakePanel(limit=1)
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log_fail_start)
    check("журнал не пишется до действия — отказ, панель не тронута", not r["ok"] and not p.calls and "журнал" in r["error"])
    p = FakePanel()
    r = pa.act("prune 101 30", p, SKIP, cap(), NOW, log_fail_start)
    check("prune: журнал не пишется — отказ, ничего не удалено", not r["ok"] and not p.calls)

    def log_fail_after(action, uid, tag, result, now):
        if not result.startswith("начинаю"):
            raise OSError("диск")
    p = FakePanel(limit=1)
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log_fail_after)
    check("журнал упал после действия — итог всё равно ok, log_ok false", r["ok"] and r["log_ok"] is False and r["revoked"])
    txt = db.result_text("y", r, {"label": "Pixel Fake · x"}, NOW)
    check("итог при сбое журнала: «отключено» и предупреждение про журнал", "отключено" in txt and "Журнал" in txt
          and "не отключено" not in txt)

    # нет ответа от API (время вышло) — итог неизвестен, а не «не сделано»
    class NoAnsPanel(FakePanel):
        def __init__(self, on, **kw):
            FakePanel.__init__(self, **kw)
            self.on = on

        def delete(self, uid, hwid):
            if self.on == "delete":
                raise pa.NoAnswer("API не ответил: timeout")
            FakePanel.delete(self, uid, hwid)

        def revoke(self, uid):
            if self.on == "revoke":
                self.calls.append(("revoke?", uid))
                raise pa.NoAnswer("API не ответил: timeout")
            FakePanel.revoke(self, uid)
    p = NoAnsPanel("revoke", limit=1)
    r = pa.act("drop 101 " + T["a"], p, SKIP, cap(), NOW, log)
    check("revoke без ответа — итог неизвестен, ссылка всё равно сверена", not r["ok"] and r["unknown"]
          and r["revoked"] is None and r["link_checked"] and "неизвестен" in r["error"])
    t_ = db.result_text("y", r, {"label": "Pixel Fake · x"}, NOW)
    check("revoke без ответа — в сообщении «итог неизвестен», не «сменить вручную»", "Итог неизвестен" in t_
          and "вручную" not in t_)
    p2 = NoAnsPanel("delete", limit=1)
    r = pa.act("drop 101 " + T["a"], p2, SKIP, cap(), NOW, log)
    check("delete без ответа — итог неизвестен, ключи не трогали", r["unknown"] and r["deleted"] is None
          and not any(c[0].startswith("revoke") for c in p2.calls))
    p3 = NoAnsPanel("delete", limit=1)
    r = pa.act("prune 101 30", p3, SKIP, cap(), NOW, log)
    check("prune: удаление без ответа — итог неизвестен", not r["ok"] and r["unknown"])

    class Boom:
        def __init__(self, exc):
            self.exc = exc

        def __call__(self, req, timeout=0):
            raise self.exc
    for name, exc, unknown_ in (("время вышло", TimeoutError("t"), True),
                                ("urllib: время вышло", urllib.error.URLError(TimeoutError("t")), True),
                                ("urllib: соединение отвергнуто", urllib.error.URLError(ConnectionRefusedError()), False),
                                ("обрыв", ConnectionResetError(), True)):
        pn = pa.Panel(os.path.join(tmp, "nope-token"), urlopen=Boom(exc), strict_perms=False)
        pn._base = "http://10.0.0.9:3000/api"
        pn._token = lambda: TOKEN
        try:
            pn.revoke(101)
            kind = None
        except pa.NoAnswer:
            kind = True
        except pa.Refuse:
            kind = False
        check("API: %s — %s" % (name, "итог неизвестен" if unknown_ else "точно не сделано"), kind is unknown_)

    # prune: неиспользованное возвращается в суточный предел устройств
    cg = cap(10, 10)
    tick2 = iter(range(0, 1000, 25))
    pa.act("prune 101 30", many(1, 8, 1), SKIP, cg, NOW, log, clock=lambda: next(tick2))
    check("prune: остановка по времени возвращает неиспользованное в предел", cg.take_prune(NOW, 10) == 8)

    # перепроверки
    def refused(users, devs=None, cmd="drop 101 " + T["a"], skip=SKIP):
        pp = FakePanel(users=users, devs=devs)
        rr = pa.act(cmd, pp, skip, cap(), NOW, log)
        return not rr["ok"] and not pp.calls, rr.get("error", "")
    U1 = {101: {"id": 101, "username": "client_fake", "status": "ACTIVE", "limit": 1}}
    check("нет пользователя — отказ", refused({})[0])
    check("не ACTIVE — отказ", refused({101: {"id": 101, "username": "x", "status": "DISABLED", "limit": 1}})[0])
    check("лимит 0 — отказ", refused({101: {"id": 101, "username": "x", "status": "ACTIVE", "limit": 0}})[0])
    check("лимит NULL (общий 999) — отказ", refused({101: {"id": 101, "username": "x", "status": "ACTIVE", "limit": None}})[0])
    check("лимит 999 — отказ", refused({101: {"id": 101, "username": "x", "status": "ACTIVE", "limit": 999}})[0])
    check("своё имя (skip_users) — отказ", refused({101: {"id": 101, "username": "watchdog", "status": "ACTIVE", "limit": 1}})[0])
    check("свой префикс — отказ", refused({101: {"id": 101, "username": "own_fake_1", "status": "ACTIVE", "limit": 1}})[0])
    check("list своей подписки — тоже отказ",
          refused({101: {"id": 101, "username": "watchdog", "status": "ACTIVE", "limit": 1}}, cmd="list 101")[0])
    for name, sk in (("нет файла", {}), ("пустой skip_users", {"skip_users": [], "skip_prefixes": []}),
                     ("skip_users не список", {"skip_users": "watchdog"}),
                     ("пустое имя в списке", {"skip_users": [""], "skip_prefixes": []}),
                     ("skip_prefixes не список", {"skip_users": ["watchdog"], "skip_prefixes": "own_"})):
        ok_, err_ = refused(U1, skip=sk)
        check("список своих: %s — drop отказ" % name, ok_ and "списка своих" in err_)
        check("список своих: %s — prune отказ" % name, refused(U1, cmd="prune 101 30", skip=sk)[0])
        check("список своих: %s — list отказ" % name, refused(U1, cmd="list 101", skip=sk)[0])
    check("список своих без skip_prefixes — годится", pa.skip_ok({"skip_users": ["watchdog"]}))
    alien = FakePanel().devs
    alien[101][0]["userId"] = 202
    check("API вернул чужое устройство — стоп", refused(U1, alien)[0])
    noowner = FakePanel().devs
    del noowner[101][0]["userId"]
    ok_, err_ = refused(U1, noowner)
    check("у устройства нет userId — стоп (а не «своё»)", ok_ and "без владельца" in err_)
    check("не больше лимита — drop отказ",
          refused({101: {"id": 101, "username": "x", "status": "ACTIVE", "limit": 4}})[1].startswith("устройств уже не больше"))

    # предел действий
    c2 = cap(2)
    p = many(5, 0, 1)
    r1 = pa.act("drop 101 " + mtag(0), p, SKIP, c2, NOW, log)
    r2 = pa.act("drop 101 " + mtag(1), p, SKIP, c2, NOW, log)
    r3 = pa.act("drop 101 " + mtag(2), p, SKIP, c2, NOW, log)
    check("предел 2 в сутки: третье действие — отказ", r1["ok"] and r2["ok"] and not r3["ok"] and "предел" in r3["error"])
    check("предел: третье ничего не удалило", len([c for c in p.calls if c[0] == "delete"]) == 2)
    check("предел: на следующие сутки снова можно", pa.act("drop 101 " + mtag(2), p, SKIP, c2, NOW + DAY, log)["ok"])
    check("status показывает счёт за сутки", pa.act("status", p, SKIP, c2, NOW + DAY, log)["used_today"] == 1)
    check("prune без старых устройств предел не тратит",
          pa.act("prune 101 365", FakePanel(), SKIP, cap(1), NOW, log)["deleted"] == 0)
    with open(os.path.join(tmp, "conf.json"), "w") as f:
        json.dump({"daily_cap": 500}, f)
    check("daily_cap больше 50 — режется до 50", pa.daily_cap(os.path.join(tmp, "conf.json")) == 50)
    check("нет config.json — 10", pa.daily_cap(os.path.join(tmp, "nope.json")) == 10)
    check("журнал только дописывается (строк больше 10)", len(open(logp, encoding="utf-8").read().splitlines()) > 10)

    # предел: испорченный счётчик — отказ; удалённый — сверка с журналом
    cpath = os.path.join(tmp, "capx.json")
    with open(cpath, "w") as f:
        f.write("{испорчен")
    p = many(3, 0, 1)
    r = pa.act("drop 101 " + mtag(0), p, SKIP, pa.Cap(cpath, 10, log_path=None), NOW, log)
    check("испорченный счётчик предела — отказ, ничего не тронуто", not r["ok"] and "испорчен" in r["error"] and not p.calls)
    check("status при испорченном счётчике — ok false", not pa.act("status", p, SKIP, pa.Cap(cpath, 10, log_path=None), NOW)["ok"])
    lp2 = os.path.join(tmp, "act2.log")
    cpath2 = os.path.join(tmp, "capy.json")

    def log2(action, uid, tag, result, now):
        pa.audit(action, uid, tag, result, now, path=lp2)
    p = many(6, 0, 1)
    for i in range(2):
        pa.act("drop 101 " + mtag(i), p, SKIP, pa.Cap(cpath2, 2, log_path=lp2), NOW, log2)
    os.remove(cpath2)
    r = pa.act("drop 101 " + mtag(2), p, SKIP, pa.Cap(cpath2, 2, log_path=lp2), NOW, log2)
    check("удалённый cap.json счёт не обнуляет (сверка с журналом)", not r["ok"] and "предел" in r["error"]
          and len([c for c in p.calls if c[0] == "delete"]) == 2)

    # prune: предел устройств в сутки и за одно нажатие, предел по времени
    p = many(1, 5, 1)
    cd = cap(10, 3)
    r = pa.act("prune 101 30", p, SKIP, cd, NOW, log)
    check("prune: за сутки не больше dev_limit устройств (3 из 5), остаток сказан", r["ok"] and r["deleted"] == 3
          and r["more"] == 2)
    r = pa.act("prune 101 30", p, SKIP, cd, NOW, log)
    check("prune: устройства на сутки кончились — отказ", not r["ok"] and "предел" in r["error"])
    p = many(1, 30, 1)
    r = pa.act("prune 101 30", p, SKIP, cap(10, 50), NOW, log)
    check("prune: за одно нажатие не больше PRUNE_MAX", r["deleted"] == pa.PRUNE_MAX and r["more"] == 30 - pa.PRUNE_MAX)
    tick = iter(range(0, 1000, 25))
    p = many(1, 5, 1)
    r = pa.act("prune 101 30", p, SKIP, cap(10, 49), NOW, log, clock=lambda: next(tick))
    check("prune: по времени новые удаления не начинаются, сказано", r["ok"] and 0 < r["deleted"] < 5 and "времени" in r["note"])
    check("prune: удалённые устройства по журналу считаются", pa.log_counts(dt.datetime.fromtimestamp(NOW, MSK)
                                                                             .strftime("%Y-%m-%d"), logp)[1] >= 5)

    # токен: только заголовком, ошибки без токена
    tf = os.path.join(tmp, "token")
    with open(tf, "w") as f:
        f.write(TOKEN + "\n")
    seen = {}

    def fake_urlopen(req, timeout=0):
        seen["auth"] = req.get_header("Authorization")
        seen["url"] = req.full_url
        raise urllib.error.HTTPError(req.full_url, 500, "x", {}, io.BytesIO(("echo " + TOKEN).encode()))
    pn = pa.Panel(tf, urlopen=fake_urlopen, strict_perms=False)
    pn._base = "http://10.0.0.9:3000/api"
    try:
        pn.revoke(101)
        err = ""
    except pa.Refuse as e:
        err = str(e)
    check("токен уходит только заголовком Bearer", seen["auth"] == "Bearer " + TOKEN and TOKEN not in seen["url"])
    check("ошибка API — без токена и тела ответа", err and TOKEN not in err and "HTTP 500" in err)
    check("путь смены ключей — /users/<id>/actions/revoke", seen["url"].endswith("/users/101/actions/revoke"))
    check("по умолчанию — свой открыватель без перенаправлений", pa.Panel(tf).urlopen == pa._OPENER.open
          and pa._NoRedirect().redirect_request(None, None, 302, "x", {}, "http://evil.example/") is None)
    try:
        pa.Panel(tf, strict_perms=True)._token()
        perm_err = ""
    except pa.Refuse as e:
        perm_err = str(e)
    check("строгая проверка: файл токена не root/600 — отказ, без значения", "600" in perm_err and TOKEN not in perm_err)

    # список устройств: total должен совпасть, иначе стоп
    class Resp:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps(self.body).encode()

    def opener_with(body):
        return lambda req, timeout=0: Resp(body)
    two = [{"hwid": HW["a"], "userId": 101}, {"hwid": HW["b"], "userId": 101}]
    for name, body, good_ in (("total = числу", {"response": {"total": 2, "devices": two}}, True),
                              ("total больше (страница)", {"response": {"total": 5, "devices": two}}, False),
                              ("нет total", {"response": {"devices": two}}, False),
                              ("devices не список", {"response": {"total": 0, "devices": None}}, False)):
        pn = pa.Panel(tf, urlopen=opener_with(body), strict_perms=False)
        pn._base = "http://10.0.0.9:3000/api"
        try:
            got = len(pn.devices(101))
        except pa.Refuse:
            got = None
        check("список устройств: %s — %s" % (name, "принят" if good_ else "стоп"), (got == 2) if good_ else got is None)
    with open(tf, "w") as f:
        f.write("")
    try:
        pa.Panel(tf, strict_perms=False)._token()
        check("пустой токен — отказ", False)
    except pa.Refuse as e:
        check("пустой токен — отказ без значения", "нет токена" in str(e))

src = open(os.path.join(HERE, "panel_devices_act.py"), encoding="utf-8").read()
check("исполнитель: токен не в argv (нет curl, docker без токена)", "curl" not in src and "token" not in
      "".join(re.findall(r"subprocess\.run\(\[[^\]]*\]", src)).lower())
check("исполнитель: без print(token)", not re.search(r"print\([^)]*token", src, re.I))
r = subprocess.run([sys.executable, os.path.join(HERE, "panel_devices_act.py"), "extra"], capture_output=True, text=True,
                   encoding="utf-8", env=dict(os.environ, PYTHONIOENCODING="utf-8"))
check("исполнитель с аргументом — отказ", r.returncode == 1 and "не принимаются" in r.stdout)
check("исполнитель: LF", b"\r\n" not in open(os.path.join(HERE, "panel_devices_act.py"), "rb").read())

# ---------- кнопки (devicebot + shieldbot) ----------
CHAT = "1000001"
LISTING = pa.act("list 101", FakePanel(limit=1), SKIP, None, NOW, lambda *a: None)          # 2 активных при лимите 1
LISTING_OLD = pa.act("list 101", FakePanel(limit=2), SKIP, None, NOW, lambda *a: None)      # лишние — только неактивные
X = {"username": "client_fake", "tg": "@fake_tg", "devices": 4, "limit": 1}


class TG:
    def __init__(self):
        self.calls = []
        self.mid = 500

    def __call__(self, method, payload, timeout=20):
        self.calls.append((method, payload))
        if method == "sendMessage":
            self.mid += 1
            return {"ok": True, "result": {"message_id": self.mid}}
        return {"ok": True}

    def last(self, method):
        return [p for m, p in self.calls if m == method][-1]


def tap(data, frm=CHAT, chat=CHAT, mid=501, **kw):
    return sb.handle({"callback_query": {"id": "q", "data": data, "from": {"id": int(frm)},
                                         "message": {"message_id": mid, "chat": {"id": int(chat)}}}}, CHAT, **kw)


def cbs(kb):
    return [b["callback_data"] for row in kb["inline_keyboard"] for b in row]


with tempfile.TemporaryDirectory() as tmp:
    op = os.path.join(tmp, "offers.json")
    snz = os.path.join(tmp, "snooze.json")
    db.SNOOZE_FILE = snz
    tg = TG()
    RUNS = []

    def run(cmd):
        RUNS.append(cmd)
        if cmd.startswith("prune"):
            return {"ok": True, "deleted": 2, "left": 2, "limit": 2}
        return {"ok": True, "deleted": True, "revoked": True, "left": 3, "limit": 2}

    oid = db.send_offer(101, X, LISTING, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    msg = tg.last("sendMessage")
    kb = msg["reply_markup"]
    check("предложение отправлено", oid and re.fullmatch(r"[0-9a-f]{10}", oid))
    check("кнопки: неактивные (2), два активных, не трогать", cbs(kb) == ["dv:%s:p" % oid, "dv:%s:d0" % oid,
                                                                          "dv:%s:d1" % oid, "dv:%s:s" % oid])
    check("подпись: «Убрать неактивные (2)»", "Убрать неактивные (2)" in kb["inline_keyboard"][0][0]["text"])
    check("подпись: «Отключить: Pixel Fake · …»", kb["inline_keyboard"][1][0]["text"].startswith("Отключить: Pixel Fake · "))
    check("callback_data ≤ 64 байт", all(len(c.encode()) <= 64 for c in cbs(kb)))
    check("в сообщении tg и имя, нет адресов и HWID", "@fake_tg" in msg["text"] and "client_fake" in msg["text"]
          and not IP_RE.search(msg["text"]) and not any(v in msg["text"] for v in HW.values()))
    with sb.Offers(op) as d:
        o = dict(d[oid])
    check("предложение хранит userId и метки на rf1", o["user"] == "101" and o["devs"][0]["h"] == T["a"]
          and o["kind"] == "devices" and o["message_id"] == 501)
    check("не превышает — предложения нет",
          db.send_offer(101, X, dict(LISTING, over=False), tg=tg, chat=CHAT, offers_path=op, now=NOW) is None)

    r = tap("dv:%s:d0" % oid, frm="999", tg=tg, offers_path=op, now=NOW + 60, dv_run=run)
    check("чужой отправитель — отказ, ничего не выполнено", "чужого" in r and not RUNS)
    r = tap("dv:%s:d0" % oid, chat="999", tg=tg, offers_path=op, now=NOW + 60, dv_run=run)
    check("чужой чат — отказ", "чужого" in r and not RUNS)
    r = tap("dv:%s:d9" % oid, tg=tg, offers_path=op, now=NOW + 60, dv_run=run)
    check("кнопки d9 в предложении нет — отказ", "не для этого" in r and not RUNS)
    r = tap("dv:%s:zz" % oid, tg=tg, offers_path=op, now=NOW + 60, dv_run=run)
    check("непонятная кнопка", "непонятная" in r)

    r = tap("dv:%s:d0" % oid, tg=tg, offers_path=op, now=NOW + 60, dv_run=run)
    ed = tg.last("editMessageText")
    check("первое нажатие «Отключить» — только подтверждение, ничего не выполнено", "подтверждение" in r and not RUNS)
    check("экран подтверждения: предупреждение о 5 часах", "до 5 часов" in ed["text"] and "Обновить" in ed["text"]
          and "Pixel Fake" in ed["text"] and ed["message_id"] == 501)
    ccb = cbs(ed["reply_markup"])
    cid = ccb[0].split(":")[1]
    check("подтверждение: «Да» и «Отмена», ≤ 64 байт", ccb == ["dv:%s:y" % cid, "dv:%s:n" % cid]
          and all(len(c.encode()) <= 64 for c in ccb))
    r = tap("dv:%s:d1" % oid, tg=tg, offers_path=op, now=NOW + 70, dv_run=run)
    check("исходные кнопки одноразовые: второе нажатие — «уже выполнено»", "уже выполнено" in r and not RUNS)

    r = tap("dv:%s:y" % cid, tg=tg, offers_path=op, now=NOW + 120, dv_run=run)
    check("«Да» — выполняется drop с меткой", RUNS == ["drop 101 " + T["a"]] and "ok" in r)
    ed = tg.last("editMessageText")
    check("итог правкой того же сообщения, кнопки убраны", ed["message_id"] == 501 and "ключи подписки сменены" in ed["text"]
          and ed["reply_markup"] == {"inline_keyboard": []})
    r = tap("dv:%s:y" % cid, tg=tg, offers_path=op, now=NOW + 130, dv_run=run)
    check("«Да» второй раз — уже выполнено, drop не повторён", "уже выполнено" in r and len(RUNS) == 1)

    # подтверждение просрочено
    oid2 = db.send_offer(101, X, LISTING, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    tap("dv:%s:d1" % oid2, tg=tg, offers_path=op, now=NOW + 60, dv_run=run, mid=502)
    cid2 = cbs(tg.last("editMessageText")["reply_markup"])[0].split(":")[1]
    r = tap("dv:%s:y" % cid2, tg=tg, offers_path=op, now=NOW + 60 + db.CONFIRM_TTL + 1, dv_run=run, mid=502)
    check("подтверждение старше 10 минут — устарело, не выполнено", "устарела" in r and len(RUNS) == 1)

    # отмена возвращает кнопки
    oid3 = db.send_offer(101, X, LISTING, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    tap("dv:%s:d0" % oid3, tg=tg, offers_path=op, now=NOW + 60, dv_run=run, mid=503)
    cid3 = cbs(tg.last("editMessageText")["reply_markup"])[0].split(":")[1]
    r = tap("dv:%s:n" % cid3, tg=tg, offers_path=op, now=NOW + 90, dv_run=run, mid=503)
    ed = tg.last("editMessageText")
    back = cbs(ed["reply_markup"])
    pid = back[0].split(":")[1]
    check("«Отмена» — снова исходные кнопки (новый id), ничего не выполнено",
          "отменено" in r and pid not in (oid3, cid3) and len(back) == 4 and len(RUNS) == 1)
    with sb.Offers(op) as d:
        check("после отмены срок кнопок прежний (не продлевается)", d[pid]["created"] == int(NOW))
    r = tap("dv:%s:p" % pid, tg=tg, offers_path=op, now=NOW + 100, dv_run=run, mid=503)
    check("«Убрать неактивные» — prune 30 сразу (без подтверждения)", RUNS[-1] == "prune 101 30" and "ok" in r)
    check("итог prune — в сообщении", "Убрано неактивных устройств: 2" in tg.last("editMessageText")["text"])

    # срок исходных кнопок
    oid4 = db.send_offer(101, X, LISTING, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    r = tap("dv:%s:p" % oid4, tg=tg, offers_path=op, now=NOW + sb.OFFER_TTL + 1, dv_run=run)
    check("кнопка старше 12 часов — устарела", "устарела" in r and RUNS[-1] == "prune 101 30" and len(RUNS) == 2)

    # «Не трогать»
    oid5 = db.send_offer(101, X, LISTING, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    r = tap("dv:%s:s" % oid5, tg=tg, offers_path=op, now=NOW + 10, dv_run=run)
    check("«Не трогать» — записано на 7 дней", db.snoozed(snz, NOW + 20).get("101") == int(NOW + 10 + 7 * DAY))
    check("«Не трогать» — через 8 дней снова можно", "101" not in db.snoozed(snz, NOW + 8 * DAY))

    # без неактивных — кнопки «Убрать» нет и нажать её нельзя
    only_active = dict(LISTING, devices=[x for x in LISTING["devices"] if x["seen"] > NOW - 30 * DAY] * 2)
    oid6 = db.send_offer(101, X, only_active, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    check("нет неактивных — нет кнопки «Убрать»", not any(c.endswith(":p") for c in cbs(tg.last("sendMessage")["reply_markup"])))
    r = tap("dv:%s:p" % oid6, tg=tg, offers_path=op, now=NOW + 10, dv_run=run)
    check("подделанная «p» без неактивных — отказ", "не для этого" in r)

    # лишние только неактивные — «Отключить» не предлагается
    oid7 = db.send_offer(101, X, LISTING_OLD, tg=tg, chat=CHAT, offers_path=op, now=NOW)
    m7 = tg.last("sendMessage")
    check("активных не больше лимита — только «Убрать неактивные» и «Не трогать»",
          cbs(m7["reply_markup"]) == ["dv:%s:p" % oid7, "dv:%s:s" % oid7] and "хватит «Убрать" in m7["text"])
    r = tap("dv:%s:d0" % oid7, tg=tg, offers_path=op, now=NOW + 10, dv_run=run)
    check("подделанная «Отключить» там, где её нет — отказ", "не для этого" in r)
    nothing = dict(LISTING_OLD, devices=[x for x in LISTING_OLD["devices"] if x["seen"] > NOW - 30 * DAY])
    check("нажимать нечего (активных не больше лимита, неактивных нет) — сообщения нет",
          db.send_offer(101, X, nothing, tg=tg, chat=CHAT, offers_path=op, now=NOW) is None)

    # итог: неизвестен / ссылка сменилась / не сверена / prune частично
    o_ = {"label": "Pixel Fake · 28.11"}
    t_ = db.result_text("y", {"ok": False, "unknown": True, "error": "панель не ответила: TimeoutExpired"}, o_, NOW)
    check("итог drop неизвестен — так и сказано, не «не отключено»", "Итог неизвестен" in t_ and "не отключено" not in t_
          and "журнал" in t_)
    t_ = db.result_text("p", {"ok": False, "unknown": True, "error": "x"}, o_, NOW)
    check("итог prune неизвестен — так и сказано", "Итог неизвестен" in t_ and "не убраны" not in t_)
    t_ = db.result_text("y", {"ok": False, "deleted": True, "revoked": True, "link_checked": True, "link_changed": True,
                              "error": "ССЫЛКА"}, o_, NOW)
    check("ссылка подписки сменилась — громко", "СМЕНИЛАСЬ ССЫЛКА ПОДПИСКИ" in t_ and "не отключено" not in t_)
    t_ = db.result_text("y", {"ok": False, "deleted": True, "revoked": True, "link_checked": False, "error": "x"}, o_, NOW)
    check("ссылку сверить не вышло — сказано, что ключи сменены", "ключи сменены" in t_ and "сверить не вышло" in t_)
    t_ = db.result_text("p", {"ok": False, "deleted": 2, "error": "API POST hwid: HTTP 500"}, o_, NOW)
    check("prune частично — сколько удалено и ошибка", "удалено 2" in t_)
    t_ = db.result_text("p", {"ok": True, "deleted": 20, "left": 12, "limit": 2, "more": 10}, o_, NOW)
    check("prune с остатком — сказано", "ещё неактивных: 10" in t_)
    t_ = db.result_text("p", {"ok": True, "deleted": "<b>", "left": "<i>", "limit": None}, o_, NOW)
    check("числа из ответа — только числа (без разметки)", "<b>" not in t_ and "<i>" not in t_)

    # кнопки щита работают по-прежнему
    sid = sb.new_offer("ru-x", "unblock", [], now=NOW, offers_path=op, extra={"message_id": 501})
    r = tap("sh:%s:no" % sid, tg=tg, offers_path=op, now=NOW + 5, run=lambda *a, **k: {"ok": True})
    check("щит: «sh:…» разбирается как раньше", r and "no" in r)
    r = tap("sh:%s:p" % oid5, tg=tg, offers_path=op, now=NOW + 5)
    check("щит: кнопка устройств через «sh:» — непонятная", "непонятная" in r)

# run_act: грамматика и одна строка команды
seen = {}


def fake_run(args, **kw):
    seen["args"] = args
    return subprocess.CompletedProcess(args, 0, stdout='{"ok": true, "action": "status"}\n', stderr="")


C = {"host": "10.0.0.2", "port": 22, "known_hosts": "/tmp/kh", "key": "/etc/channel-watch/panel_act_ed25519"}
check("run_act: команда не по грамматике — без ssh", db.run_act("list 1; id", C, fake_run)["ok"] is False and not seen)
check("run_act: status", db.run_act("status", C, fake_run)["ok"])
check("run_act: ключ act и команда одним последним словом",
      seen["args"][-1] == "status" and "/etc/channel-watch/panel_act_ed25519" in seen["args"]
      and "StrictHostKeyChecking=yes" in seen["args"] and "IdentitiesOnly=yes" in seen["args"])


def slow_run(args, **kw):
    seen["timeout"] = kw.get("timeout")
    raise subprocess.TimeoutExpired(args, kw.get("timeout"))


r = db.run_act("drop 101 " + T["a"], C, slow_run)
check("run_act: drop без ответа — итог неизвестен", r["unknown"] and not r["ok"])
check("run_act: drop ждёт дольше исполнителя", seen["timeout"] == db.ACT_TIMEOUT and db.ACT_TIMEOUT >= 150)
r = db.run_act("prune 101 30", C, slow_run)
check("run_act: prune без ответа — итог неизвестен", r["unknown"])
r = db.run_act("list 101", C, slow_run)
check("run_act: list — короткое ожидание, «неизвестен» не бывает", not r.get("unknown") and seen["timeout"] == db.LIST_TIMEOUT)
r = db.run_act("drop 101 " + T["a"], C, lambda a, **k: subprocess.CompletedProcess(a, 255, stdout="", stderr="x"))
check("run_act: drop, ssh оборвался без выдачи — итог неизвестен", r["unknown"])
# время исполнителя: худший случай меньше ожидания на rf1
worst = 10 + 12 + 20 + 3 * pa.API_TIMEOUT + 20   # docker inspect, проба роли, user, devices+delete+revoke, user после
check("исполнитель укладывается в ожидание rf1 (drop)", worst + 15 < db.ACT_TIMEOUT)
check("исполнитель укладывается в ожидание rf1 (prune)", 10 + 12 + 20 + pa.API_TIMEOUT + pa.PRUNE_BUDGET + pa.API_TIMEOUT
      + 15 < db.ACT_TIMEOUT)

# ---------- devicewatch: когда предлагать ----------
CC = dict(dw.DEFAULTS, host="10.0.0.1", max_offers_day=2)


def cur(*rows):
    return {"over": {u: {"username": "u" + u, "tg": None, "limit": 2, "devices": n, "active30": n, "last_seen": 0}
                     for u, n in rows}, "nohwid": {}, "other": {}}


MADE = []


def make(uid, x):
    MADE.append(uid)
    return "id" + uid


st = {}
check("ночью кнопок нет", dw.offers(st, cur(("1", 5)), CC, NIGHT, make) == 0 and not MADE)
check("днём — по превышению, больше всего лишних первыми, не больше max_offers_day",
      dw.offers(st, cur(("1", 3), ("2", 6), ("3", 4)), CC, NOW, make) == 2 and MADE == ["2", "3"])
check("тот же день — повторно не предлагать", dw.offers(st, cur(("1", 3), ("2", 6), ("3", 4)), CC, NOW + 3600, make) == 0)
st["offers"]["n"] = 0
MADE.clear()
check("устройств стало больше — снова (в пределах дня)",
      dw.offers(st, cur(("1", 3), ("2", 7), ("3", 4)), CC, NOW + 7200, make) == 2 and MADE == ["2", "1"])
MADE.clear()
st2 = {}
check("«Не трогать» — пропуск", dw.offers(st2, cur(("1", 5), ("2", 4)), CC, NOW, make, snoozed={"1": NOW + DAY}) == 1
      and MADE == ["2"])
MADE.clear()
check("назавтра — снова", dw.offers(st2, cur(("1", 5), ("2", 4)), CC, NOW + DAY, make) == 2)
check("buttons=false — выключено", dw.offers({}, cur(("1", 5)), dict(CC, buttons=False), NOW, make) == 0)


def boom(uid, x):
    raise RuntimeError("list не ответил")


LOGS = []
TRIES = []


def boom2(uid, x):
    TRIES.append(uid)
    raise RuntimeError("list не ответил")


st3 = {}
check("ошибка list не роняет проход", dw.offers(st3, cur(("1", 5)), CC, NOW, boom, log=LOGS.append) == 0
      and "ошибка" in LOGS[-1])
check("после ошибки подписка не считается предложенной (повтор через час)", "1" not in st3["offers"]["users"])
check("ошибка — дальше в этот проход не пробуем",
      dw.offers({}, cur(*[(str(i), 5) for i in range(20)]), CC, NOW, boom2) == 0 and len(TRIES) == 1)
NONE_TRIES = []
check("панель «не больше лимита» у всех — запросов не больше 2×max_offers_day",
      dw.offers({}, cur(*[(str(i), 5) for i in range(20)]), CC, NOW,
                lambda u, x: NONE_TRIES.append(u)) == 0 and len(NONE_TRIES) == 4)
SENT = []
TRIES.clear()
state = dw.run(["--summary"], CC, {}, {"over": [{"id": i, "username": "client_fake%d" % i, "limit": 2, "devices": 4,
                                                 "status": "ACTIVE"} for i in range(10)], "nohwid": []},
               NOW, lambda t: SENT.append(t) or "ok", make=boom2)
check("кнопки падают — сводка всё равно ушла, а list спрошен один раз",
      len(SENT) == 1 and "сводка" in SENT[0] and len(TRIES) == 1)
state = dw.run([], CC, {}, {"over": [{"id": 7, "username": "client_fake", "limit": 2, "devices": 4, "status": "ACTIVE"}],
                            "nohwid": []}, NOW, lambda t: "ok", make=make)
check("run: кнопки предлагаются из прохода", "7" in (state.get("offers") or {}).get("users", {}))
state = dw.run([], CC, {}, {"over": [{"id": 8, "username": "client_fake", "limit": 2, "devices": 4, "status": "ACTIVE"}],
                            "nohwid": []}, NOW, lambda t: "ok")
check("run без make — как раньше, без кнопок", "offers" not in state)

# время прохода кнопок и сохранение состояния по ходу
CLK = iter(range(0, 10000, 70))
SLOW = []


def slow_make(uid, x):
    SLOW.append(uid)
    return None   # «не больше лимита» на панели — следующую пробуем


n_ = dw.offers({}, cur(*[(str(i), 5) for i in range(20)]), CC, NOW, slow_make, clock=lambda: next(CLK))
check("кнопки: время прохода (offers_budget) вышло — дальше не пробуем", n_ == 0 and 0 < len(SLOW) < 4)
SAVES = []
st5 = {}
dw.offers(st5, cur(("1", 5), ("2", 6)), CC, NOW, make, checkpoint=lambda: SAVES.append(json.dumps(st5, sort_keys=True)))
check("кнопки: состояние сохраняется после каждой подписки", len(SAVES) == 2 and '"2"' in SAVES[0])
SAVES.clear()
st6 = {}
dw.run([], CC, st6, {"over": [{"id": 9, "username": "client_fake", "limit": 2, "devices": 4, "status": "ACTIVE"}],
                     "nohwid": []}, NOW, lambda t: "ok", make=make, checkpoint=lambda: SAVES.append(dict(st6)))
check("run: сводка отмечена и сохранена до кнопок", SAVES and SAVES[0].get("summary_day") == "2026-11-28"
      and len(SAVES) == 2)
check("devicewatch: offers_budget в настройках по умолчанию", dw.DEFAULTS.get("offers_budget") == 200)

for f in ("devicebot.py", "devicewatch.py", "shieldbot.py", "test_device_buttons.py"):
    check(f + ": LF", b"\r\n" not in open(os.path.join(HERE, f), "rb").read())

print("кнопки устройств: тестов пройдено", ok)
