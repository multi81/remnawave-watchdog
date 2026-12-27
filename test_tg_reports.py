"""Offline end-to-end rendering and callback checks for the MIT installation."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ddoswatch
import probe
import shieldbot
import tg_reports as cards


class TestReports(unittest.TestCase):
    at = 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for obj, key, value in (
            (cards, "ROOT", self.root / "private"),
            (shieldbot, "BOT_STATE", self.root / "state"),
            (cards.time, "time", lambda: self.at),
            (probe, "tg_env", lambda: ("fake", "17")),
            (probe, "load_history", lambda: {"channels": {}}),
            (probe, "tg_send", lambda body: self.full.append(body) or "ok"),
            (probe, "log", lambda body: None),
        ):
            ctx = patch.object(obj, key, value)
            ctx.start()
            self.addCleanup(ctx.stop)
        self.calls, self.full = [], []
        self.bot = SimpleNamespace(owner_chat=lambda: "17", tg_call=self.send)
        self.state = {"channels": {"A": {"status": "DOWN"}, "B": {"status": "OK"},
                                   "C": {"status": "FREEZE"}, "D": {"status": "skip"}}}
        self.meta = dict(channel="A", status="DOWN", key="test", since=self.at-120, at=self.at, repeat=False)
        self.report = ("Сводка\n\n⚠️ Требует внимания\n• 💾 Нет свежей копии\n"
                       "• 🌙 Бот — в 01:59 (вне рабочих часов, без сообщения): нагрузка\n\n"
                       "📡 Каналы: работают 1 из 3\n• A\n\n🌐 Сервисы и сайты\n• Страница\n\n"
                       "🖥 Серверы\n• B\n\n🚧 Блокировки\n• нет\n\n📅 Сроки\n• Домен")

    def send(self, method, params, **kwargs):
        self.calls.append((method, params))
        return {"ok": True, "result": {"message_id": 7, "chat": {"type": "private", "id": 17}}}

    def buttons(self):
        return {b["text"]: b["callback_data"]
                for row in self.calls[-1][1]["reply_markup"]["inline_keyboard"] for b in row}

    def click(self, data, uid=17, mid=7, kind="private", age=1):
        cq = dict(id="test", data=data, message=dict(message_id=mid, chat=dict(id=17, type=kind)))
        cq["from"] = dict(id=uid)
        return shieldbot.handle({"callback_query": cq}, "17", tg=self.send, now=self.at+age)

    def test_schedule_and_shortcuts(self):
        self.assertEqual(cards.report(probe, self.state, self.at, self.report, self.bot), "ok")
        brief = self.calls[-1][1]["text"]
        self.assertIn("в норме 1 из 3", brief)
        self.assertIn("Нет связи · A", brief)
        self.assertIn("Нет передачи данных · C", brief)
        self.assertIn("Нет свежей копии", brief)
        self.assertNotIn("01:59", brief)
        keys = self.buttons()
        self.assertEqual(len(keys), 6)
        for title, data in keys.items():
            self.assertLessEqual(len(data.encode()), 64)
            self.assertEqual(self.click(data), "report updated")
            self.assertIn("Подробности", self.calls[-1][1]["text"])
            self.click(self.buttons()["Кратко"])
            self.assertEqual(keys, self.buttons())
        with cards.database() as db:
            data = json.loads(db.execute("SELECT body FROM reports").fetchone()[0])
        self.assertEqual("\n\n".join(data["pages"][1:]), self.report)
        self.assertFalse(self.full)

    def test_history_and_scoped_pause(self):
        hour = self.at // 3600 * 3600
        with patch.object(probe, "load_history", return_value={"channels": {"A": [
                dict(h=hour-3600, checks=30, inc=1, fails=2, bad=60)]}}):
            self.assertEqual(cards.incident(probe, "Детали", self.meta, self.bot), "ok")
        self.click(self.buttons()["История"])
        self.assertIn("Проверок · 30", self.calls[-1][1]["text"])
        self.click(self.buttons()["Кратко"])
        off = self.buttons()["🔕 Напоминания на 12 ч"]
        for opts in (dict(uid=18), dict(mid=1), dict(kind="group"), dict(age=-2), dict(age=86400)):
            before = len(self.calls)
            self.click(off, **opts)
            self.assertEqual([x[0] for x in self.calls[before:]], ["answerCallbackQuery"])
            self.assertFalse(cards.muted("test", self.at+60))
        self.click(off)
        self.assertTrue(cards.muted("test", self.at+60))
        self.assertFalse(cards.muted("test", self.at+43201))
        self.click(self.buttons()["Вернуть напоминания"])
        self.assertFalse(cards.muted("test", self.at+2))
        key = cards.episode("A", self.meta)
        for change in (dict(status="FREEZE"), dict(since=self.at)):
            self.assertNotEqual(key, cards.episode("A", dict(self.meta, **change)))

    def test_fallback(self):
        self.assertIsNone(cards.active_bot(self.at))
        for delta in (-181, 1, 0):
            shieldbot.BOT_STATE.write_text(json.dumps({"reports_at": self.at+delta}))
            self.assertIs(cards.active_bot(self.at), shieldbot if delta == 0 else None)
        for bot in (None, SimpleNamespace(owner_chat=lambda: "19")):
            self.assertEqual(cards.report(probe, self.state, self.at, self.report, bot), "ok")
        self.assertEqual(self.full, [self.report]*2)
        for response, outcome in ((None, "fail"), ({"error_code": 429}, "fail"), ({"error_code": 400}, "ok")):
            self.bot.tg_call = lambda *a, **k: response
            self.assertEqual(cards.report(probe, self.state, self.at, self.report, self.bot), outcome)
        self.assertEqual(len(self.full), 3)

    def test_502(self):
        sample = dict(code="502", since=self.at-120, ts=self.at, status="DOWN")
        with patch.object(probe, "site_context", return_value=["Docker · срез 12:00 МСК",
                "Страница — проверка пройдена", "API — проверка не пройдена", "Панель — нет свежего результата"]):
            raw = probe.site_alert(probe.SUB_NAME, sample, 0, None)
        self.assertEqual(cards.incident(probe, raw, None, self.bot), "ok")
        brief = self.calls[-1][1]["text"]
        for phrase in ("HTTP 502", "API — проверка не пройдена", "нет свежего результата", "Проверьте"):
            self.assertIn(phrase, brief)
        self.assertNotIn("Страница", brief)
        self.click(self.buttons()["Подробнее"])
        self.assertIn(probe.tg_plain(raw), self.calls[-1][1]["text"])

    def test_packets_and_metrics(self):
        alerts = ["🔴 VPN", "✅ Снова отвечает: сайт", "❌ Заканчивается диск: Б", "❌ Заканчивается диск: В"]
        self.assertEqual(list(cards.packets(alerts, {alerts[0]: self.meta})), [[alerts[0]], [alerts[1]], alerts[2:]])
        messages = [ddoswatch.text_change(n, "stable", dict(state="offline"), None, self.at) for n in ("A&B", "B<C")]
        back = ddoswatch.text_change("A", "offline", dict(state="stable"), None, self.at)
        out = list(cards.metric_messages(messages+[back], probe))
        self.assertEqual(len(out), 2)
        for phrase in ("A&amp;B", "B&lt;C", "VPN проверяется отдельно"):
            self.assertIn(phrase, out[0])
        self.assertIn("снова поступают", out[1])
        chunks = list(cards.pages("😀"*8000))
        self.assertEqual("".join(chunks), "😀"*8000)
        self.assertTrue(all(cards.size(x) <= 3650 for x in chunks))


if __name__ == "__main__":
    unittest.main()
