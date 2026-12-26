"""Offline checks for site notifications, using the public collector's file format."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

with tempfile.TemporaryDirectory() as env:
    with patch.dict(os.environ, CHANNEL_WATCH_SITE=str(Path(env) / "missing")):
        import probe
        import ddoswatch


class SiteDiagnostics(unittest.TestCase):
    now = 1800000000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "metrics.json"
        self.cfg = {"подписка": {"host": "web", "app": "demo-sub"},
                    "кабинет": {"host": "web", "frontend": "demo-ui", "api": "demo-api", "bot_api": True}}
        for obj, attr, value in [(probe, "SITE_METRICS", str(self.file)),
                                 (probe, "SITE_CFG", {"site_diagnostics": self.cfg}),
                                 (probe.time, "time", lambda: self.now)]:
            p = patch.object(obj, attr, value)
            p.start()
            self.addCleanup(p.stop)
        self.rows = [{"n": "demo-sub", "s": "running", "h": "healthy"},
                     {"n": "demo-ui", "s": "running", "h": "healthy"},
                     {"n": "demo-api", "s": "running", "h": "unhealthy"}]
        self.sample = {"ts": self.now - 30, "containers": self.rows, "docker_ok": True,
                       "egress": {"ts": self.now - 40, "api": "ok"}}
        self.entry = {"last_m": self.sample, "last_ts": self.sample["ts"], "verdict": "stable"}
        self.sites = {"панель": {"ts": self.now - 390, "code": "200"}}
        self.v = {"code": "502", "status": "DOWN", "ts": self.now, "since": self.now - 120}
        self.save()

    def save(self):
        self.file.write_text(json.dumps({"hosts": {"web": self.entry}}), encoding="utf-8")

    def alert(self, name="подписка", code="502", cross=None):
        msg = probe.site_alert(name, dict(self.v, code=code), self.now - 900, cross, self.sites)
        self.assertLess(probe.tg_len(msg), 1000)
        return msg

    def test_subscription_and_reminder(self):
        for msg in (self.alert(), probe.site_remind("подписка", self.v, None, self.now, self.sites)):
            self.assertIn("HTTP 502", msg)
            self.assertIn("Приложение — проверка пройдена", msg)
            self.assertIn("HTTP 200", msg)
            self.assertNotIn("демо", msg)
            self.assertNotIn("Бот →", msg)
            self.assertNotIn("demo-sub", msg)
        self.assertIn("Снова отвечает", probe.site_alert("подписка", dict(self.v, status="OK"), 1, None))

    def test_cabinet_components_and_route(self):
        msg = self.alert("кабинет", "504")
        self.assertIn("Страница кабинета — проверка пройдена", msg)
        self.assertIn("API кабинета — проверка не пройдена", msg)
        self.assertIn("ожидаемый HTTP 401", msg)
        self.sample["egress"]["ts"] = self.now - 121
        self.save()
        self.assertNotIn("401", self.alert("кабинет"))
        self.sample["egress"] = {"ts": self.now, "api": "mapping"}
        self.save()
        self.assertIn("расхождение адресов", self.alert("кабинет"))

    def test_no_diagnostics_or_nonstandard_names(self):
        self.cfg.clear()
        with patch.object(probe, "site_sample", side_effect=AssertionError) as get:
            self.assertNotIn("Docker", self.alert())
            get.assert_not_called()
        self.assertIn("&lt;test&gt;", self.alert("<test>"))
        with patch.object(probe, "SITES", (("custom", "unused"),)), patch.dict(probe.SITE_KEYS, custom="panel"):
            self.sites = {"custom": self.sites["панель"]}
            self.assertIn("HTTP 200", self.alert())
            self.sites["custom"]["ts"] = self.now - 721
            self.assertNotIn("HTTP 200", self.alert())

    def test_stale_mismatched_and_offline(self):
        for age in (121, -5):
            self.entry["last_ts"] = self.sample["ts"] = self.now - age
            self.save()
            self.assertIn("Нет свежих метрик", self.alert())
        self.entry["last_ts"] = self.now
        self.sample["ts"] = self.now - 3
        self.save()
        self.assertIn("Нет свежих метрик", self.alert())
        self.entry["last_ts"] = self.sample["ts"]
        for field in ("cand", "verdict"):
            self.entry[field] = "offline"
            self.save()
            self.assertIn("Нет свежих метрик", self.alert())
            del self.entry[field]

    def test_failure_does_not_hide_primary_alert(self):
        self.file.unlink()
        self.assertIn("HTTP 502", self.alert())
        for data in (b"[]", b"{", b"[" * 4000, b"x" * (4 * 1024 * 1024 + 1)):
            self.file.write_bytes(data)
            self.assertIn("Нет свежих метрик", self.alert())
        with patch.object(probe, "site_components", side_effect=RuntimeError("private")):
            msg = self.alert()
            self.assertIn("HTTP 502", msg)
            self.assertNotIn("private", msg)

    def test_no_false_health_or_raw_data(self):
        for state, health, want in (("exited", "healthy", "остановка"), ("running", "", "нет проверки Docker"),
                                    ("running", "<private>", "нет данных"), ("restarting", "", "перезапуск")):
            self.rows[0].update(s=state, h=health)
            self.save()
            msg = self.alert()
            self.assertIn(want, msg)
            self.assertNotIn("private", msg)
        self.rows.append(dict(self.rows[0]))
        self.save()
        self.assertIn("Приложение — нет данных", self.alert())
        self.sample["docker_ok"] = False
        self.save()
        self.assertNotIn("Приложение —", self.alert())

    def test_cross_scope_and_format(self):
        msg = self.alert(code="000", cross=("private", "502"))
        for expected in ("нет HTTP-ответа", "корень сайта без подписки", "HTTP 502"):
            self.assertIn(expected, msg)
        self.assertNotIn("блокиров", msg)
        self.assertNotIn("private", msg)
        self.assertIn("формат подписки", self.alert(code=probe.BAD_FORMAT))
        self.assertIn("права доступа", self.alert(code="403"))

    def test_real_collector_and_docker_hint(self):
        state = {}
        cfg = {"hosts": [{"name": "web"}], "work_from": 0, "work_to": 24}
        with patch.object(ddoswatch, "load_overrides", return_value={}):
            ddoswatch.process(state, {"web": {"samples": [self.sample]}}, cfg, self.now)
        self.file.write_text(json.dumps(state), encoding="utf-8")
        self.assertIn("Приложение — проверка пройдена", self.alert())
        self.assertIn("вход", ddoswatch.docker_text("demo", "test", [("remnawave_bot", "test")], self.now, True))


if __name__ == "__main__":
    unittest.main()
