"""channel-watch: кнопки к превышению лимита устройств (вид предложения «devices» в shieldbot).

Задание 29.11: по превышению — кнопки в Telegram, выполнение только по нажатию владельца. Предлагает devicewatch
(раз в час в рабочие часы), нажатия принимает shieldbot — единственный, кто опрашивает бота: те же проверки, что у щита
(чат и отправитель — владелец, кнопка одноразовая, живёт OFFER_TTL, предложение хранится на rf1 в shield_offers.json,
в callback_data только «dv:<id>:<кнопка>» — userId и метки устройств лежат в предложении). Выполняет на сервере панели
программа watch-devices-act (panel_devices_act.py) по отдельному ключу /etc/channel-watch/panel_act_ed25519, который
там умеет только её; она ещё раз всё перепроверяет и ведёт свой предел и журнал.
Кнопки одного сообщения:
  «Убрать неактивные (N)» — устройства, не появлявшиеся 30+ дней (ключи не меняются, клиент ничего не замечает);
  «Отключить: <модель> · <когда было>» — по каждому активному устройству; второй шаг — подтверждение с
      предупреждением: устройство удаляется и ключи подписки меняются (ссылка та же), остальные устройства клиента без
      связи до 5 часов, пока программа сама не обновит подписку (сразу — «Обновить» в программе). Подтверждение живёт
      CONFIRM_TTL; «Отмена» возвращает прежние кнопки;
  «Не трогать (7 дн.)» — по этой подписке неделю не предлагать (/var/lib/channel-watch/devices_snooze.json).
Удалить активное устройство без смены ключей бесполезно — такой кнопки нет. Итог — правкой того же сообщения.
«Отключить» показывается, только если АКТИВНЫХ (были за 30 дней) больше лимита: если лишние — одни неактивные, хватает
«Убрать неактивные» (то же условие перепроверяет исполнитель). Ответа на prune/drop нет (ssh оборвался, ждали ACT_TIMEOUT)
— «итог неизвестен, смотреть журнал на панели», а не «не сделано»: на панели действие могло пройти. Пока идёт prune/drop,
shieldbot ждёт ответа (до ACT_TIMEOUT = 150 с) и другие нажатия разбирает после.
"""
import datetime as dt
import html
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shieldbot  # noqa: E402  Offers, new_offer, tg_call, OFFER_TTL — общее хранилище и проверки щита

ETC = "/etc/channel-watch"
ACT_KEY = ETC + "/panel_act_ed25519"
SNOOZE_FILE = "/var/lib/channel-watch/devices_snooze.json"
CONFIRM_TTL = 600
LIST_TIMEOUT = 60
ACT_TIMEOUT = 150   # исполнитель укладывается в ~100 с (API по 10 с, prune — не дольше 60 с удалений)
SNOOZE_DAYS = 7
OLD_DAYS = 30
MAX_DEV_BUTTONS = 8
MSK = dt.timezone(dt.timedelta(hours=3))
ARG = re.compile(r"(status)|(list) ([1-9][0-9]{0,9})|(prune) ([1-9][0-9]{0,9}) ([1-9][0-9]{1,2})"
                 r"|(drop) ([1-9][0-9]{0,9}) ([0-9a-f]{16})")
WARN_5H = ("Это последнее средство: устройство удаляется из панели и ключи подписки меняются (ссылка подписки та же). "
           "Остальные устройства клиента могут быть без связи <b>до 5 часов</b>, пока программа сама не обновит "
           "подписку; сразу — если клиент нажмёт «Обновить» в программе.")


def _date(ts):
    try:
        return dt.datetime.fromtimestamp(int(ts), MSK).strftime("%d.%m %H:%M")
    except (TypeError, ValueError, OSError, OverflowError):
        return "—"


def panel_conf(etc=ETC):
    import devicewatch
    c = devicewatch.cfg(etc)
    return {"host": c.get("host"), "port": c.get("port", 22), "known_hosts": c.get("known_hosts"),
            "key": c.get("act_key") or ACT_KEY}


def run_act(cmd, c=None, run=subprocess.run, timeout=None):
    """watch-devices-act на панели. cmd — строка по той же грамматике (проверяется и здесь). -> dict.
    Ждём: list/status — LIST_TIMEOUT, prune/drop — ACT_TIMEOUT (больше, чем исполнитель может идти). Если у prune/drop
    ответа нет (ssh оборвался, время вышло) — итог НЕИЗВЕСТЕН (unknown: True): на панели действие могло пройти."""
    if not ARG.fullmatch(cmd or ""):
        return {"ok": False, "error": "команда не по грамматике"}
    writes = cmd.split()[0] in ("prune", "drop")
    timeout = timeout or (ACT_TIMEOUT if writes else LIST_TIMEOUT)
    c = c or panel_conf()
    if not c.get("host"):
        return {"ok": False, "error": "не знаю сервер панели"}
    args = ["ssh", "-4", "-T", "-i", c["key"], "-p", str(c["port"]), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + str(c["known_hosts"]), "root@" + c["host"], cmd]
    d = None
    try:
        r = run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        out = r.stdout.strip().splitlines()
        d = json.loads(out[-1]) if out else None
        err = "нет ответа от панели"
    except (subprocess.TimeoutExpired, ValueError, OSError) as e:
        err = "панель не ответила: %s" % type(e).__name__
    if isinstance(d, dict):
        return d
    return {"ok": False, "unknown": True, "error": err} if writes else {"ok": False, "error": err}


# ---------- «Не трогать» ----------
def snoozed(path=None, now=None):
    now = now or time.time()
    path = path or SNOOZE_FILE
    try:
        d = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in d.items() if isinstance(v, (int, float)) and v > now} if isinstance(d, dict) else {}


def snooze(uid, now, path=None, days=SNOOZE_DAYS):
    path = path or SNOOZE_FILE
    d = snoozed(path, now)
    d[str(uid)] = int(now + days * 86400)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(d, f)
    os.replace(path + ".tmp", path)
    return d[str(uid)]


# ---------- сообщение ----------
def split(listing, now):
    devs = [x for x in listing.get("devices") or [] if isinstance(x, dict) and re.fullmatch(r"[0-9a-f]{16}", str(x.get("h")))]
    active = [x for x in devs if int(x.get("seen") or 0) >= now - OLD_DAYS * 86400]
    old = [x for x in devs if 0 < int(x.get("seen") or 0) < now - OLD_DAYS * 86400]   # без даты — ни туда, ни сюда
    return active, old


def label(x):
    m = x.get("model") or x.get("platform") or "устройство"
    return "%s · %s" % (str(m)[:24], _date(x.get("seen")))


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def drop_allowed(listing, now):
    """Кнопки «Отключить» — только если АКТИВНЫХ больше лимита (то же условие проверяет исполнитель на панели)."""
    active, _ = split(listing, now)
    return len(active) > _int(listing.get("limit"))


def offer_text(x, listing, now):
    """x — запись превышения из devicewatch (username, tg); listing — ответ list."""
    active, old = split(listing, now)
    tg = (" · tg %s" % html.escape(str(x["tg"]))) if x.get("tg") else ""
    lines = ["📱 <b>Сторож · устройства: больше лимита</b>",
             "<b>%s</b>%s — %d из %d" % (html.escape(str(x.get("username") or listing.get("username") or "?")), tg,
                                         _int(listing.get("count")), _int(listing.get("limit")))]
    for d in active[:MAX_DEV_BUTTONS + 4]:
        lines.append("• %s%s" % (html.escape(label(d)), (" (%s)" % html.escape(d["os"])) if d.get("os") else ""))
    if old:
        lines.append("Неактивных (не было %d+ дней): %d" % (OLD_DAYS, len(old)))
    if drop_allowed(listing, now):
        lines.append("\n«Убрать неактивные» — ключи не меняются, клиент ничего не заметит. «Отключить» — последнее "
                     "средство, будет второй шаг с подтверждением.")
    else:
        lines.append("\nАктивных %d при лимите %d — лишние только неактивные, отключать никого не нужно: хватит «Убрать "
                     "неактивные» (ключи не меняются)." % (len(active), _int(listing.get("limit"))))
    return "\n".join(lines)


def keyboard(oid, labels, n_old):
    """labels — подписи активных устройств по порядку кнопок d0, d1, …"""
    rows = []
    if n_old:
        rows.append([{"text": "🧹 Убрать неактивные (%d)" % n_old, "callback_data": "dv:%s:p" % oid}])
    for i, lb in enumerate(labels[:MAX_DEV_BUTTONS]):
        rows.append([{"text": "Отключить: %s" % lb, "callback_data": "dv:%s:d%d" % (oid, i)}])
    rows.append([{"text": "Не трогать (7 дн.)", "callback_data": "dv:%s:s" % oid}])
    return {"inline_keyboard": rows}


def confirm_keyboard(cid):
    return {"inline_keyboard": [[{"text": "⚠️ Да, отключить и сменить ключи", "callback_data": "dv:%s:y" % cid}],
                                [{"text": "Отмена", "callback_data": "dv:%s:n" % cid}]]}


def send_offer(uid, x, listing, tg=None, chat=None, offers_path=shieldbot.OFFERS_FILE, now=None):
    """Предложение по одной подписке. -> id предложения или None (не больше лимита / не отправилось)."""
    now = now or time.time()
    tg = tg or shieldbot.tg_call
    if not listing.get("ok") or not listing.get("over"):
        return None
    active, old = split(listing, now)
    if not drop_allowed(listing, now):
        active = []   # лишние — только неактивные: «Отключить» не предлагаем (исполнитель всё равно откажет)
    if not active and not old:
        return None   # нажимать нечего — хватит сводки
    text = offer_text(x, listing, now)
    oid = shieldbot.new_offer("panel", "devices", [], now=now, offers_path=offers_path, extra={
        "user": str(uid), "username": str(x.get("username") or "")[:64], "text": text, "n_old": len(old),
        "devs": [{"h": d["h"], "label": label(d)} for d in active[:MAX_DEV_BUTTONS]]})
    r = tg("sendMessage", {"chat_id": chat or shieldbot.owner_chat(), "parse_mode": "HTML",
                           "disable_web_page_preview": True,
                           "text": text + "\n\n<i>Кнопки действуют 12 часов.</i>", "reply_markup": keyboard(oid, [label(d) for d in active], len(old))})
    if not (r or {}).get("ok"):
        with shieldbot.Offers(offers_path) as d:
            d.pop(oid, None)
        return None
    with shieldbot.Offers(offers_path) as d:
        if oid in d:
            d[oid]["message_id"] = r["result"]["message_id"]
    return oid


def result_text(kind, res, o, now):
    when = "(%s МСК)" % dt.datetime.fromtimestamp(now, MSK).strftime("%d.%m %H:%M")
    err = html.escape(str(res.get("error"))[:200])
    nolog = "" if res.get("log_ok", True) else " Журнал на панели НЕ записал итог — проверить диск панели."
    unknown = ("❓ Итог неизвестен: %s. На панели действие могло пройти — повторно не нажимать, смотреть журнал "
               "(bash devices_install.sh status). %s" % (err, when))
    if kind == "p":
        if res.get("unknown"):
            return unknown
        if res.get("ok"):
            more = _int(res.get("more"))
            return "✅ Убрано неактивных устройств: %d, теперь %d из %d%s%s %s" % (
                _int(res.get("deleted")), _int(res.get("left")), _int(res.get("limit")),
                (" (ещё неактивных: %d — следующим разом)" % more) if more else "", nolog, when)
        if _int(res.get("deleted")):
            return "⚠️ Неактивные убраны не все: удалено %d, дальше ошибка: %s.%s %s" % (
                _int(res.get("deleted")), err, nolog, when)
        return "⚠️ Неактивные не убраны: %s %s" % (err, when)
    if kind == "y":
        lb = html.escape(o.get("label") or "устройство")
        if res.get("unknown") and not res.get("link_changed"):
            return unknown
        if res.get("ok"):
            return ("✅ «%s» отключено: удалено из панели, ключи подписки сменены, ссылка подписки проверена — та же. "
                    "Остальные устройства клиента подхватят новые ключи при обновлении подписки — до 5 ч, сразу по "
                    "«Обновить». Теперь устройств %d из %d.%s %s" % (lb, _int(res.get("left")), _int(res.get("limit")),
                                                                     nolog, when))
        if res.get("link_changed"):
            return ("🚨 «%s» удалено и ключи сменены, но СМЕНИЛАСЬ ССЫЛКА ПОДПИСКИ — у клиента перестанет обновляться "
                    "подписка, ему нужна новая ссылка из панели. Кнопку «Отключить» больше не нажимать, пока не "
                    "разберёмся.%s %s" % (lb, nolog, when))
        if res.get("revoked"):
            return ("⚠️ «%s» удалено и ключи сменены, но ссылку подписки сверить не вышло — проверить в панели, что "
                    "ссылка клиента прежняя.%s %s" % (lb, nolog, when))
        if res.get("deleted"):
            return ("⚠️ «%s» удалено, но ключи сменить не вышло (%s) — устройство работает со старыми ключами. Сменить "
                    "ключи подписки в панели вручную — только пароли/ключи, ссылка подписки должна остаться прежней.%s %s"
                    % (lb, err, nolog, when))
        return "⚠️ «%s» не отключено: %s %s" % (lb, err, when)
    if kind == "s":
        return "Хорошо, по этой подписке не предлагаю до %s" % _date(res.get("until"))
    return "Оставлено как есть %s" % when


def _edit(tg, chat, mid, text, kb=None):
    if mid:
        tg("editMessageText", {"chat_id": chat, "message_id": mid, "parse_mode": "HTML", "disable_web_page_preview": True,
                               "text": text, "reply_markup": kb or {"inline_keyboard": []}})


def allowed(o, act):
    if o.get("kind") == "devices":
        if act in ("p",):
            return int(o.get("n_old") or 0) > 0
        if act == "s":
            return True
        m = re.fullmatch(r"d([0-9])", act)
        return bool(m) and int(m.group(1)) < len(o.get("devs") or [])
    if o.get("kind") == "devices_confirm":
        return act in ("y", "n")
    return False


def handle_cb(cq, parts, chat, tg=None, now=None, offers_path=shieldbot.OFFERS_FILE, run=None, snooze_path=None):
    """Нажатие «dv:<id>:<кнопка>». Чат и отправитель уже проверены в shieldbot.handle. -> строка для журнала."""
    tg = tg or shieldbot.tg_call
    run = run or run_act
    now = now or time.time()
    if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{10}", parts[1]) or not re.fullmatch(r"[a-z][0-9]?", parts[2]):
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Не понимаю кнопку"})
        return "устройства: непонятная кнопка"
    oid, act = parts[1], parts[2]
    with shieldbot.Offers(offers_path) as d:
        o = d.get(oid)
        ttl = CONFIRM_TTL if (o or {}).get("kind") == "devices_confirm" else shieldbot.OFFER_TTL
        bad = ("кнопка не найдена" if not o else
               "уже выполнено" if o.get("used") else
               "кнопка устарела" if now - o.get("created", 0) > ttl else
               "эта кнопка не для этого предложения" if not allowed(o, act) else "")
        if not bad:
            o["used"], o["act_done"], o["used_at"] = True, act, int(now)
            o = dict(o)
    mid = (cq.get("message") or {}).get("message_id")
    if bad:
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": bad, "show_alert": True})
        if mid:
            tg("editMessageReplyMarkup", {"chat_id": chat, "message_id": mid, "reply_markup": {"inline_keyboard": []}})
        return "устройства, кнопка %s: %s" % (act, bad)
    uid, text = o.get("user"), o.get("text") or ""
    if act.startswith("d"):
        dev = o["devs"][int(act[1:])]
        cid = shieldbot.new_offer("panel", "devices_confirm", [], now=now, offers_path=offers_path, extra={
            "user": uid, "h": dev["h"], "label": dev["label"], "text": text, "parent": {
                k: o.get(k) for k in ("user", "username", "text", "n_old", "devs", "created")}})
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Нужно подтверждение"})
        _edit(tg, chat, mid, text + "\n\n⚠️ <b>Отключить «%s»?</b>\n%s\n<i>Подтвердить — в течение 10 минут.</i>"
              % (html.escape(dev["label"]), WARN_5H), confirm_keyboard(cid))
        return "устройства %s: спросила подтверждение отключения" % uid
    if act == "n":
        p = o.get("parent") or {}
        pid = shieldbot.new_offer("panel", "devices", [], now=p.get("created") or now, offers_path=offers_path,
                                  extra={k: p.get(k) for k in ("user", "username", "text", "n_old", "devs")})
        with shieldbot.Offers(offers_path) as d:
            if pid in d:
                d[pid]["message_id"] = mid
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Отменено"})
        kb = keyboard(pid, [dv["label"] for dv in p.get("devs") or []], int(p.get("n_old") or 0))
        _edit(tg, chat, mid, text + "\n\n<i>Отключение отменено.</i>", kb)
        return "устройства %s: отключение отменено" % uid
    if act == "s":
        until = snooze(uid, now, snooze_path)
        tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Хорошо"})
        _edit(tg, chat, mid, text + "\n\n" + result_text("s", {"until": until}, o, now))
        return "устройства %s: не трогать до %s" % (uid, _date(until))
    tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Выполняю…"})
    if act == "p":
        res = run("prune %s %d" % (uid, OLD_DAYS))
    else:
        res = run("drop %s %s" % (uid, o.get("h")))
    _edit(tg, chat, mid, text + "\n\n" + result_text(act, res, o, now))
    return "устройства %s, %s: %s" % (uid, "убрать неактивные" if act == "p" else "отключить",
                                      "ok" if res.get("ok") else str(res.get("error"))[:120])
