"""Telegram report cards. No extra poller. The existing bot handles owner callbacks."""
from contextlib import contextmanager
import datetime as dt
import hashlib
import html
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

ROOT = Path("/var/lib/channel-watch/tg-reports")
TTL = 86400
MSK = dt.timezone(dt.timedelta(hours=3))


def stamp(now):
    return dt.datetime.fromtimestamp(now, MSK).strftime("%d.%m %H:%M МСК")


def size(text):
    return len(text.encode("utf-16-le")) // 2


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def episode(channel, state):
    return digest(json.dumps([channel, state["since"], state["status"]]))


def plain(text):
    return html.unescape(re.sub(r"</?(?:b|i|u|s|code|pre|strong|em)>", "", text))


def active_bot(now):
    # No optional installer, no fresh successful poll, or group chat: send full text.
    if not (Path(__file__).parent / "shieldbot.py").is_file():
        return None
    try:
        import shieldbot
        state = json.loads(Path(shieldbot.BOT_STATE).read_bytes())
        ts = state.get("reports_at")
        if type(ts) is int and 0 <= now - ts <= 180:
            return shieldbot
    except (ImportError, OSError, TypeError, ValueError, AttributeError):
        pass
    return None


@contextmanager
def database():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    file = ROOT / "cards.sqlite"
    for path in (ROOT, file):
        if path.is_symlink() or path.resolve() != path.absolute():
            raise PermissionError("Invalid card store path")
        if path.exists() and os.name == "posix":
            st = path.stat()
            if st.st_uid != os.geteuid() or st.st_mode & (0o077 if path == ROOT else 0o022):
                raise PermissionError("Unsafe card store permissions")
    con = sqlite3.connect(file, timeout=1.5)
    try:
        con.execute("CREATE TABLE IF NOT EXISTS reports("
                    "id TEXT PRIMARY KEY,owner INTEGER,mid INTEGER,at INTEGER,body TEXT,episode TEXT)")
        con.execute("CREATE TABLE IF NOT EXISTS quiet(id TEXT PRIMARY KEY,until INTEGER)")
        with con:
            yield con
    finally:
        con.close()


def muted(key, now):
    if not (ROOT / "cards.sqlite").is_file():
        return False
    try:
        with database() as db:
            return bool(db.execute("SELECT 1 FROM quiet WHERE id=? AND until>?", (key, now)).fetchone())
    except (OSError, sqlite3.Error):
        return False


def pages(text, limit=3650):
    while size(text) > limit:
        n = limit
        while size(text[:n]) > limit:
            n -= max(1, (size(text[:n]) - limit + 1) // 2)
        cut = text.rfind("\n", 0, n)
        if cut < n // 3:
            cut = n
        yield text[:cut]
        text = text[cut:].lstrip("\n")
    if text.strip():
        yield text


def view(token, data, n, key, silenced=False):
    def btn(title, index):
        return dict(text=title, callback_data=f"tz:{token}:{index}")

    body = data["pages"][n]
    total = len(data["pages"]) - 1
    if n:
        row = [btn("Кратко", 0)]
        if n > 1:
            row.append(btn("‹ Назад", n-1))
        if n < total:
            row.append(btn("Далее ›", n+1))
        rows = [row]
        body = f"Сторож · Подробности {n}/{total}\n\n" + body
    else:
        shortcuts = [btn(title, idx) for title, idx in data["links"]]
        rows = [shortcuts[i:i+2] for i in range(0, len(shortcuts), 2)]
    if key:
        rows.append([btn("Вернуть напоминания", "on") if silenced else btn("🔕 Напоминания на 12 ч", "off")])
    return dict(text=body, reply_markup={"inline_keyboard": rows}, disable_web_page_preview=True)


def callback(cq, chat, tg, now):
    def answer(note):
        tg("answerCallbackQuery", dict(callback_query_id=cq.get("id"), text=note))

    try:
        m = re.fullmatch(r"tz:([0-9a-f]{24}):(0|[1-9]\d{0,2}|off|on)", cq["data"])
        owner = int(chat)
        msg = cq["message"]
        mid = msg["message_id"]
        ids = (msg["chat"]["id"], cq["from"]["id"])
        if not (m and owner > 0 and msg["chat"]["type"] == "private" and type(mid) is int and mid > 0
                and all(type(i) is int and i == owner for i in ids)):
            raise ValueError()
        token, action = m.groups()
        with database() as db:
            row = db.execute("SELECT body,episode FROM reports WHERE id=? AND owner=? AND mid=? AND at>? AND at<=?",
                             (token, owner, mid, now-TTL, now)).fetchone()
            if not row:
                raise ValueError()
            data, key = json.loads(row[0]), row[1]
            note = ""
            if action in ("on", "off"):
                if not key:
                    raise ValueError()
                if action == "off":
                    db.execute("INSERT OR REPLACE INTO quiet VALUES(?,?)", (key, int(now)+43200))
                    note = "Пауза 12 ч. Изменения и восстановление придут сразу."
                else:
                    db.execute("DELETE FROM quiet WHERE id=?", (key,))
                    note = "Напоминания включены"
                n = 0
            else:
                n = int(action)
            silenced = key and db.execute("SELECT 1 FROM quiet WHERE id=? AND until>?", (key, now)).fetchone()
            payload = view(token, data, n, key, silenced)
    except (OSError, sqlite3.Error, KeyError, TypeError, ValueError, IndexError):
        answer("Кнопка устарела или недоступна")
        return "report unavailable"
    answer(note)
    resp = tg("editMessageText", dict(payload, chat_id=owner, message_id=mid))
    return "report updated" if (resp or {}).get("ok") else "report edit unconfirmed"


def card(api, brief, sections, bot, key=""):
    """None allows plain-text fallback. Never retry immediately after ambiguous delivery."""
    if not bot:
        return None
    try:
        owner = int(api.tg_env()[1])
        if owner <= 0 or str(owner) != bot.owner_chat() or not brief or size(brief) > 3800:
            return None
        data = {"pages": [brief], "links": []}
        for title, text in sections:
            if text.strip():
                data["links"].append((title, len(data["pages"])))
                data["pages"].extend(pages(text))
        if not data["links"] or len(data["pages"]) > 100 or len(data["links"]) > 16:
            return None
        token = secrets.token_hex(12)
        payload = view(token, data, 0, key)
        now = int(time.time())
        with database() as db:
            db.execute("DELETE FROM reports WHERE at<=?", (now-TTL,))
            db.execute("DELETE FROM quiet WHERE until<=?", (now,))
            db.execute("INSERT INTO reports VALUES(?,?,?,?,?,?)",
                       (token, owner, None, now, json.dumps(data, ensure_ascii=False), key))
    except Exception:
        return None
    try:
        response = bot.tg_call("sendMessage", dict(payload, chat_id=owner), timeout=7)
    except Exception:
        return "fail"
    if not isinstance(response, dict) or response.get("ok") is not True:
        return None if isinstance(response, dict) and response.get("error_code") == 400 else "fail"
    try:
        msg = response["result"]
        mid = msg["message_id"]
        if not (type(mid) is int and mid > 0 and msg["chat"]["type"] == "private" and msg["chat"]["id"] == owner):
            raise ValueError()
        with database() as db:
            db.execute("UPDATE reports SET mid=? WHERE id=? AND owner=?", (mid, token, owner))
    except Exception:
        api.log("Telegram: карточка доставлена, подробности не привязаны")
    return "ok"

def compact_name(api, name):
    return getattr(api, "compact", api.short)(name) or api.short(name)


def section_pages(clean):
    """Keep the original report intact, with links to the start of each section."""
    headings = {"📡 Каналы:": "Каналы", "🌐 Сервисы и сайты": "Сайты",
                "🖥 Серверы": "Серверы", "🚧 Блокировки": "Блокировки", "📅 Сроки": "Сроки"}
    sections = [("Замечания", [])]
    for line in clean.splitlines():
        title = next((title for marker, title in headings.items() if line.startswith(marker)), None)
        if title:
            sections.append((title, []))
        sections[-1][1].append(line)
    out = [(title, "\n".join(lines).strip()) for title, lines in sections]
    return [(title, value) for title, value in out if value]


def attention_rows(header):
    rows = []
    for line in header.splitlines():
        line = line.strip()
        if not line or line in ("⚠️ Требует внимания", "✅ Всё в порядке — проблем нет"):
            continue
        if line.startswith("• ❌ Каналы: не работают "):
            continue  # states and counts come from the same snapshot below
        if line.startswith("• ") or not rows:
            rows.append(line.removeprefix("• "))
        else:
            rows[-1] += "\n" + line
    return rows


def summary_text(api, st, now, header):
    by_state = {}
    for name, ch in st["channels"].items():
        by_state.setdefault(ch["status"], []).append(compact_name(api, name))
    active = sum(len(v) for k,v in by_state.items() if k not in ("skip","SKIP"))
    ok = len(by_state.get("OK", []))
    out = ["📊 Сторож · Сводка", stamp(now), "",
           f"VPN · в норме {ok} из {active}" if active else "VPN · нет проверяемых каналов"]
    labels = {"DOWN":"🔴 Нет связи", "FREEZE":"🟠 Нет передачи данных",
              "WRONG_EXIT":"🔀 Другой выход", "SLOW":"🐢 Медленно", "UNKNOWN":"❔ Нет данных"}
    for kind in list(labels) + [k for k in by_state if k not in labels and k not in ("OK", "skip", "SKIP")]:
        if kind in by_state:
            out.append(labels.get(kind,"❔ "+kind)+" · "+", ".join(by_state[kind]))
    rows, history, review, urgent = attention_rows(header), [], [], []
    for row in rows:
        first = row.splitlines()[0]
        if first.startswith("🌙 ") or first.startswith("🔴 Была атака:") or " — были сбои: " in first:
            history.append(row)
        elif first.startswith("Сайты:") and "❌" not in row:
            history.append(row)
        elif first.startswith("🔎 Список сканеров не приняли: "):
            count = len(first.split(": ",1)[1].split(", "))
            review.append("Список сканеров · без подтверждения — "+str(count))
        elif first.startswith("🔎 Список сканеров: ") and not any(i in row for i in ("🔴","❌")):
            review.append("Проверка IP · есть замечания")
        elif first.startswith("Блокировки: ⚠") and "❌" not in row:
            if "Блокировки · есть замечания" not in review:
                review.append("Блокировки · есть замечания")
        elif first.startswith("Серверы: ⚠️ ") and all(re.fullmatch(r".+ — не отдаёт состояние(?: \d+ мин)?", p) for p in first.split("; ")):
            review.append("Нет отчёта от нод · "+", ".join(
                p.split(" — ",1)[0] for p in first.removeprefix("Серверы: ⚠️ ").split("; ")))
        else:
            urgent.append(row)
    if urgent:
        out += ["", "Требует внимания", *("• "+s for s in urgent)]
    if review:
        out += ["", "Проверить · см. «Замечания»", *("• "+s for s in review)]
    if history:
        out += ["", "За период · записей в отчёте "+str(len(history))]
        night = [row.split(" — в ",1)[0].removeprefix("🌙 ") for row in history if row.startswith("🌙 ")]
        if night:
            out.append("Вне рабочих часов · "+", ".join(dict.fromkeys(night)))
        for row in history:
            if row.startswith("🔴 Была атака:"):
                out.append("• "+row.split(" — ",1)[0])
    return "\n".join(out)


def packets(alerts, meta):
    """Only combine adjacent related events. Expired TLS precedes expiring TLS."""
    def ordered(kind, packet):
        return sorted(packet, key=lambda a: not a.startswith("❌")) if kind=="tls_warning" else packet
    batch = []
    last = None
    for text in alerts:
        head = plain(text.partition("\n")[0])
        kind = None
        if text not in meta:
            for marker in ("✅ Снова работает:", "✅ Снова отвечает:", "✅ Диск в порядке:",
                           "⚠️ Заканчивается диск:", "❌ Заканчивается диск:", "🐢 Медленно:",
                           "🔀 Не тот выход:", "🔎 Снаружи изменилось:"):
                if head.startswith(marker):
                    kind = marker
                    break
            if head.startswith(("❌ Сертификат не в порядке:", "⚠️ Сертификат скоро истечёт:")):
                kind = "tls_warning"
            if head.startswith("✅ Сертификат в порядке:"):
                kind = "tls_ok"
        if batch and (not kind or kind != last or len(batch)==4):
            yield ordered(last,batch)
            batch = []
        last = kind
        batch.append(text)
    if batch:
        yield ordered(last,batch)


def metrics_layout(text):
    """Format the known server rows only, preserving HTML escaping and each timestamp."""
    head, sep, body = text.partition("\n\n")
    if not sep or not body.startswith("🖥 <b>Сервер:</b> "):
        return text
    titles = {
        "⚫️ Нет связи с мониторингом": "⚫️ <b>Нет свежих метрик</b>",
        "🟢 Связь с мониторингом восстановлена": "🟢 <b>Метрики снова поступают</b>",
        "🟢 Показатели вернулись в норму": "🟢 <b>Показатели в норме</b>",
        "🟡 Состояние сервера требует внимания": "🟡 <b>Проверить сервер</b>",
        "🟠 Высокая нагрузка без признаков DDoS": "🟠 <b>Высокая нагрузка</b> · без признаков DDoS",
        "💾 Бэкап не в порядке": "💾 <b>Ошибка резервного копирования</b>",
        "🟢 Бэкап снова в порядке": "🟢 <b>Резервное копирование восстановлено</b>",
        "🐳 Контейнеры: требуют внимания": "🐳 <b>Проверить контейнеры</b>",
        "🐳 Контейнер упал и поднялся сам": "🐳 <b>Контейнер перезапустился после сбоя</b>",
        "🟢 Контейнеры снова работают": "🟢 <b>Контейнеры снова работают</b>",
    }
    title = titles.get(plain(head))
    if not title:
        return text
    rows = []
    for block in body.split("\n\n🖥 <b>Сервер:</b> "):
        block = block.removeprefix("🖥 <b>Сервер:</b> ")
        m = re.fullmatch(r"([^\n]+?)(?:\n| · )🕒 (\d\d\.\d\d \d\d:\d\d(?::\d\d)? МСК)(.*)",block,re.S)
        if not m:
            return text
        server, at, rest = m.groups()
        name, _, note = server.partition(" · ")
        if not name or "<" in server:
            return text
        rest = rest.strip().replace("🧩 Причина: ", "Причина · ").replace("📌 <b>Сработало:</b> ", "Причина · ")
        rows.append("\n".join(filter(None,[f"<b>{name}</b> · {at}", note, rest])))
    if len(rows)>1:
        title += f" · записей {len(rows)}"
    if plain(head).startswith("⚫"):
        rows.append("Доступность VPN проверяется отдельно.")
    result = title+"\n\n"+"\n\n".join(rows)
    return result if size(result)<=3900 else text

def report(api, st, now, text, bot):
    if bot:
        try:
            clean = api.tg_plain(text)
            top = clean.split("\n📡 ", 1)[0].split("\n", 1)
            if len(top) == 2 and "\n📡 " in clean:
                brief = summary_text(api, st, now, top[1])
                result = card(api, brief, section_pages(clean), bot)
                if result is not None:
                    return result
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
    return api.tg_send(text)


def channel_history(api, meta):
    end = int(meta["at"]//3600)*3600
    data = api.load_history()["channels"].get(meta["channel"], [])
    hours = sorted((r for r in data if end-86400 <= r["h"] < end), key=lambda r: r["h"])
    if not hours:
        return ""
    checked = sum(int(r["checks"]) for r in hours)
    errors = sum(int(r["fails"]) for r in hours)
    incidents = sum(int(r["inc"]) for r in hours)
    lines = [compact_name(api, meta["channel"])+" · 24 завершённых часа", "До "+stamp(end),
             f"Часов с данными · {len(hours)} из 24", f"Проверок · {checked}, неуспешных · {errors}",
             f"Началось сбоев · {incidents}"]
    for row in [r for r in hours if r["fails"] or r["bad"]][-6:]:
        lines.append(f'{stamp(row["h"])} · ошибок {row["fails"]} из {row["checks"]}')
    return "\n".join(lines)


def incident(api, raw, meta, bot):
    if not bot:
        return None
    full = api.tg_plain(raw)
    if meta:
        name = compact_name(api, meta["channel"])
        if meta["status"] == "DOWN":
            title = f"🔴 {name} · Нет связи"
            impact = "Подключение через этот маршрут может не пройти."
        else:
            title = f"🟠 {name} · Нет передачи данных"
            impact = "Соединение есть, но загрузка останавливается."
        since, at = meta["since"], meta["at"]
        status = "Сбой продолжается · "+api.dur(at-since) if meta["repeat"] else "Сбой подтверждён"
        brief = "\n".join([title, status, "Начало · "+stamp(since), "", impact, "Основная точка · "+stamp(at)])
        try:
            history = channel_history(api, meta)
        except (OSError, KeyError, TypeError, ValueError, AttributeError):
            history = ""
        return card(api, brief, [("Диагностика", full), ("История", history)], bot, meta["key"])

    lines = full.splitlines()
    if (len(lines) < 4 or not lines[0].startswith(("🔴 Ошибка загрузки подписки", "🔴 Ошибка проверки ·",
                                                  "⏳ Ошибка загрузки подписки", "⏳ Ошибка проверки ·"))
            or not lines[1].startswith("Основная точка · ") or not lines[-1].startswith("Проверьте ")):
        return None
    # Hide successful checks only. Keep failures, stale inputs and the action visible.
    visible = [s for s in lines[2:-1] if not (s.startswith("Docker · срез ") or s.endswith(
        (" — проверка пройдена", " — HTTP 200", " — получен ожидаемый HTTP 401")))]
    brief = "\n".join([*lines[:2], "", *visible, lines[-1]])
    if len(brief) >= len(full):
        return None
    return card(api, brief, [("Подробнее", full)], bot)


def metric_messages(items, api):
    """Combine like changes within a sample only, never across a change of state."""
    batch = []
    title = ""
    for text in items:
        head, _, body = text.partition("\n\n")
        merge = body.startswith("🖥 <b>Сервер:</b> ") and head.startswith(("⚫", "🟢", "🟡", "🟠", "🐳", "💾"))
        if batch and (not merge or head != title or api.tg_len("\n\n".join(batch+[body])) > 3700):
            yield metrics_layout("\n\n".join(batch))
            batch = []
        if not merge:
            yield text
        else:
            title = head
            batch.append(body if batch else text)
    if batch:
        yield metrics_layout("\n\n".join(batch))
