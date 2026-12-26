"""Local read-only diagnosis. No network checks, service changes or server credentials."""
import argparse
import collections
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import time

import inventory as inv
import security_audit as audit

ETC = Path("/etc/channel-watch")
VAR = Path("/var/lib/channel-watch")
PATHS = {
    "inventory.json": Path("/etc/storozh-ip/inventory.json"),
    "policy.json": Path("/etc/storozh-ip/policy.json"),
    "ip-state.json": Path("/var/lib/storozh-ip/state.json"),
    "trust.json": Path("/var/lib/storozh-trust/trust.json"),
    "state.json": VAR / "state.json",
    "ddos_state.json": VAR / "ddos_state.json",
    "torrent_labels.jsonl": VAR / "torrent_labels.jsonl",
    "identity.pem": Path("/etc/storozh-proof/identity.pem"),
    "identity.key": Path("/etc/storozh-proof/identity.key"),
    "guard.env": Path("/etc/bridge-watch/guard.env"),
}
LEVELS = ("ok", "warning", "error")
TEXT = {
    "inventory": "Сверка с реестром",
    "registry": "Эталонный реестр",
    "services": "Состояние служб",
    "channels": "Доступность каналов",
    "quality": "Качество каналов",
    "probe_age": "Свежесть проверки каналов",
    "beacons": "Свежесть маячков",
    "metrics": "Свежесть метрик серверов",
    "scan_count": "Сканеры в режиме наблюдения",
    "sub_age": "Последняя загрузка подписки",
    "sub_drift": "Различия подписки и мониторинга",
    "channel_set": "Список каналов в последнем замере",
    "telegram": "Очередь сообщений Telegram",
    "permissions": "Права локальных файлов",
    "certificates": "Сроки сертификатов mTLS",
    "dns": "Состояние контроля DNS",
    "sites": "Сайты с результатами проверок",
}


TEXT.update(audit.LABELS)


def fresh(ts, now, limit):
    return type(ts) in (float, int) and 0 <= now - ts <= limit


def expected(sub):
    # Mirror build_channels.channel_key and its direct proxy selection, without exporting credentials.
    seen, channels, tiles = set(), [], []
    for cfg in inv.rows(sub):
        name = inv.label(cfg.get("remarks") or "?")
        tiles.append(name)
        outs = inv.rows(cfg["outbounds"])
        proxy = next((o for o in outs if o.get("tag") == "proxy"), None)
        if not proxy or proxy.get("protocol") != "vless":
            continue
        endpoint = proxy["settings"]["vnext"][0]
        stream = proxy.get("streamSettings", {})
        tls = stream.get("realitySettings") or stream.get("tlsSettings") or {}
        key = (endpoint["address"], endpoint["port"], stream.get("network"),
               tls.get("serverName"), tls.get("publicKey"))
        if key not in seen:
            seen.add(key)
            channels.append((name, key[0], key[1], key[3], stream.get("security")))
    inv.require(channels, "empty_subscription")
    return tiles, channels


def drift(sub, old_tiles, old_channels):
    """Distinguish a withdrawn tile from an unchanged name with a new endpoint."""
    tiles, wanted = expected(sub)
    inv.require(isinstance(old_tiles, list) and all(isinstance(t, str) for t in old_tiles))
    previous = [(r["name"], r["entry"], r["entry_port"], r.get("sni"), r.get("security"))
                for r in inv.rows(old_channels["channels"])]
    old = collections.Counter(old_tiles)
    new = collections.Counter(tiles)
    before = {r[0]: r[1:] for r in previous}
    after = {r[0]: r[1:] for r in wanted}
    inv.require(len(before) == len(previous) and len(after) == len(wanted), "ambiguous_channel")
    return dict(removed=sum((old - new).values()), added=sum((new - old).values()),
                obsolete=len(before.keys() - after.keys()), missing=len(after.keys() - before.keys()),
                changed=sum(before[k] != after[k] for k in before.keys() & after.keys()))


class Doctor:
    def __init__(self, root, registry=None, now=None):
        self.root = root
        self.registry = registry
        self.now = int(time.time()) if now is None else now
        self.results = []
        self.data = {}
        self.book = None

    def path(self, name):
        if self.root is None and name == "policy.json" and not os.path.lexists(PATHS[name]):
            legacy = Path("/opt/storozh-ip/policy.json")
            if legacy.exists():
                return legacy
        return self.root / name if self.root is not None else PATHS.get(name, ETC / name)

    def exists(self, name):
        try:
            self.path(name).lstat()
            return True
        except FileNotFoundError:
            return False

    def add(self, code, level="ok", **details):
        self.results.append(dict(code=code, status=level, **details))

    def ratio(self, code, values, failure="error"):
        items = list(values)
        passed = sum(bool(x) for x in items)
        level = "warning" if not items else ("ok" if passed == len(items) else failure)
        self.add(code, level, passed=passed, total=len(items))

    def attempt(self, code, fn):
        try:
            fn()
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
                OverflowError, subprocess.SubprocessError) as exc:
            self.add(code, "error", reason="missing" if isinstance(exc, FileNotFoundError) else "invalid")

    def config(self):
        for name in inv.SOURCES:
            if name == "ddos.json" or self.exists(name):
                self.data[name] = inv.read(self.path(name))
        if self.registry is not None:
            self.book = inv.read(self.registry)
            inv.validate(self.book)
        else:
            self.add("registry", "warning", reason="not_compared")
        comparison = self.data
        if "inventory.json" not in self.data and "policy.json" in self.data:
            hosts = {inv.key(x["name"]): x["host"] for x in self.data["ddos.json"]["hosts"]}
            notify, others = [], {}
            for domain, row in inv.domains(self.data["policy.json"]).items():
                inv.require(isinstance(row, dict))
                if row.get("mode") == "notify" and "tag" not in row and "port" not in row:
                    notify.append(inv.address(row["base"], ip_only=True) == hosts.get(inv.key(row["name"])))
                else:
                    others[domain] = row
            if notify:
                self.ratio("notify_only", notify, "warning")
                comparison = {**self.data, "policy.json": others}
        result = inv.compare(comparison, self.book)
        self.add("inventory", "warning" if result["issues"] else "ok",
                 servers=result["count"], issues=result["issues"])
        if "policy.json" in self.data:
            self.add("dns", "warning" if "ip-state.json" not in self.data or any(
                x["code"].startswith(("dns_", "poll_", "route_", "policy_", "trust_"))
                for x in result["issues"]) else "ok")

    def services(self):
        units = ["channel-watch.timer", "channel-watch-build.timer", "channel-watch-xray.service",
                 "channel-watch-ddos.timer"]
        for file, unit in (("policy.json", "storozh-ip.timer"), ("trust.json", "storozh-trust.timer"),
                           ("identity.pem", "storozh-proof-server.service"), ("torrent.key", "channel-watch-torrent.timer")):
            if self.exists(file):
                if file == "identity.pem" and self.root is None and not Path("/etc/systemd/system", unit).exists():
                    if Path("/etc/systemd/system/storozh-proof.service").exists():
                        unit = "storozh-proof.service"
                    elif not self.exists("policy.json") and Path("/etc/systemd/system/storozh-proof.timer").exists():
                        unit = "storozh-proof.timer"
                units.append(unit)
        if self.root is None:
            states = {}
            for unit in units:
                p = subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", unit],
                                   capture_output=True, timeout=5)
                states[unit] = "active" if p.returncode == 0 else "inactive"
        else:
            states = inv.read(self.path("services.json"))
        bad = [u for u in units if states.get(u) != "active"]
        self.add("services", "error" if bad else "ok", passed=len(units)-len(bad), total=len(units), failed=bad)

    def metrics(self):
        hosts = inv.read(self.path("ddos_state.json"))["hosts"]
        names = [h["name"] for h in self.data["ddos.json"]["hosts"]]
        self.ratio("metrics", (fresh(hosts.get(n, {}).get("last_ts"), self.now, 120) for n in names))
        self.ratio("scan_count", (hosts.get(n, {}).get("shield", {}).get("scan", {}).get("mode") == "count"
                                  for n in names), "warning")

    def channels(self):
        state = inv.read(self.path("state.json"))
        self.add("probe_age", "ok" if fresh(state["last_run"], self.now, 600) else "error")
        self.add("telegram", "warning" if state.get("unsent") else "ok", queued=len(state.get("unsent", [])))
        channels = state["channels"]
        inv.require(isinstance(channels, dict) and channels)
        self.ratio("channels", (v.get("status") == "OK" for v in channels.values()))
        self.ratio("quality", (v.get("quality") == "OK" for v in channels.values()), "warning")
        if state.get("sites"):
            tested = [v for v in state["sites"].values() if v.get("ts") or v.get("n")]
            self.ratio("sites", (v.get("status") == "OK" for v in tested))
        if "nodes.json" in self.data:
            self.ratio("beacons", (fresh(state.get("nodes", {}).get(n["name"], {}).get("ok_ts"),
                                         self.now, 1800) for n in self.data["nodes.json"]))
        rows = inv.rows(inv.read(self.path("channels.json"))["channels"])
        wanted = [r["name"] for r in rows]
        same = len(set(wanted)) == len(wanted) and set(wanted) == set(channels)
        self.add("channel_set", "ok" if same else "warning")

    def sub_status(self):
        status = inv.read(self.path("sub_status.json"))
        # Longest normal interval is twelve hours. Allow an extra fifteen minutes.
        ok = status.get("ok") is True and fresh(status.get("ts"), self.now, 12 * 3600 + 900)
        self.add("sub_age", "ok" if ok else "error")

    def compare_subscription(self):
        if self.root is None or not self.exists("subscription.json"):
            self.add("sub_drift", "warning", reason="no_snapshot")
            return
        delta = drift(*(inv.read(self.path(name)) for name in ("subscription.json", "tiles.json", "channels.json")))
        self.add("sub_drift", "warning" if any(delta.values()) else "ok", **delta)

    def permissions(self):
        if os.name != "posix":
            self.add("permissions", "warning", reason="posix_only")
            return
        checks = []
        for name in ("sub.url", "guard.env", "ddos_ed25519", "shield_ed25519", "torrent.key",
                     "torrent_labels.jsonl", "identity.key", "xray.json", "subscription.json"):
            if not self.exists(name):
                if name in ("sub.url", "guard.env", "xray.json") or (name == "identity.key" and self.exists("identity.pem")):
                    checks.append(False)
                continue
            info = self.path(name).lstat()
            checks.append(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o077
                          and info.st_uid == (0 if self.root is None else os.geteuid()))
        if self.registry is not None:
            info = self.registry.lstat()
            checks.append(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077
                          and info.st_uid == os.geteuid())
        self.ratio("permissions", checks)

    def certificates(self):
        peers = self.path("identity.pem").parent / "peers"
        paths = []
        if self.exists("identity.pem") or self.exists("identity.key"):
            paths.append(self.path("identity.pem"))
        if peers.is_symlink():
            raise ValueError
        if peers.is_dir():
            paths.extend(peers.glob("*.pem"))
        auto = [p["tag"] for p in self.data.get("policy.json", {}).values() if p.get("mode") == "auto"]
        for t in auto:
            inv.tag(t)
        missing = len(set(auto) - {p.stem for p in paths if p.parent == peers})
        if auto and not self.exists("identity.pem"):
            missing += 1
        if not paths:
            self.add("certificates", "error" if missing or self.exists("identity.key") else "warning", reason="no_certificate", missing=missing)
            return
        bad, soon = 0, 0
        for p in paths:
            try:
                info = p.lstat()
                inv.require(stat.S_ISREG(info.st_mode) and info.st_size < 65536)
                cert = ssl._ssl._test_decode_cert(str(p))
                start, end = [ssl.cert_time_to_seconds(cert[k]) for k in ("notBefore", "notAfter")]
                if not start <= self.now < end:
                    bad += 1
                elif end - self.now <= 30 * 86400:
                    soon += 1
            except (ValueError, KeyError, OSError, ssl.SSLError):
                bad += 1
        self.add("certificates", "error" if bad or missing else ("warning" if soon else "ok"),
                 total=len(paths), invalid=bad, expiring=soon, missing=missing)

    def host_audit(self):
        if self.root is None:
            data = audit.collect()
        elif self.exists("security.json"):
            data = inv.read(self.path("security.json"))
        else:
            self.add("host_audit", "warning", reason="unknown")
            return
        for code, level, details in audit.diagnose(data, self.now):
            self.add(code, level, **details)

    def run(self, sections):
        self.attempt("inventory", self.config)
        if "network" in sections:
            for code, fn in (("services", self.services), ("channels", self.channels), ("metrics", self.metrics),
                             ("sub_age", self.sub_status), ("sub_drift", self.compare_subscription)):
                self.attempt(code, fn)
        if "security" in sections:
            self.attempt("host_audit", self.host_audit)
            self.attempt("permissions", self.permissions)
            self.attempt("certificates", self.certificates)
        level = max(LEVELS.index(r["status"]) for r in self.results)
        return dict(schema_version=1, mode="snapshot" if self.root is not None else "local",
                    status=LEVELS[level], checks=self.results)


def describe(item):
    reason = {"unknown": "нет данных", "missing": "нет файла", "invalid": "не удалось проверить данные",
              "posix_only": "проверяется на Linux", "no_snapshot": "нет копии подписки для сравнения",
              "not_compared": "эталон не указан", "no_certificate": "нет сертификатов для проверки"}
    labels = {"servers": "серверов", "queued": "в очереди", "removed": "убрано плиток",
              "added": "добавлено плиток", "obsolete": "лишних каналов", "missing": "отсутствует",
              "changed": "изменено подключений", "invalid": "недействительных",
              "expiring": "истекают за 30 дней", "total": "всего"}
    values = []
    if "passed" in item:
        values.append(f'{item["passed"]} из {item["total"]}')
    elif "reason" in item:
        values.append(reason[item["reason"]])
    if "value" in item:
        v = item["value"]
        values.append(("да" if v else "нет") if type(v) is bool else str(v))
    for name in labels:
        if name in item and not (name == "total" and "passed" in item):
            values.append(f"{labels[name]} {item[name]}")
    if item.get("issues"):
        values.extend(sorted({x["code"] for x in item["issues"]}))
    values.extend(item.get("failed", []))
    status = {"ok": "Норма", "warning": "Внимание", "error": "Ошибка"}[item["status"]]
    return "  ·  ".join([status, TEXT[item["code"]], *values])


def main(argv=None):
    args_in = sys.argv[1:] if argv is None else argv
    if args_in[:1] == ["dns"]:
        import dns_watch
        return dns_watch.main(args_in[1:])
    parser = argparse.ArgumentParser(description="Сторож • диагностика без изменений")
    parser.add_argument("command", choices=["doctor"])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sources", type=Path)
    source.add_argument("--local", action="store_true")
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--json", action="store_true")
    sections = parser.add_mutually_exclusive_group()
    for name in ("config", "network", "security"):
        sections.add_argument("--" + name, dest="section", action="store_const", const=name)
    args = parser.parse_args(argv)
    if args.local and not sys.platform.startswith("linux"):
        parser.error("--local доступен только на Linux")
    report = Doctor(args.sources, args.registry).run([args.section] if args.section else ["network", "security"])
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        for item in report["checks"]:
            print(describe(item))
    return LEVELS.index(report["status"])


if __name__ == "__main__":
    sys.exit(main())
