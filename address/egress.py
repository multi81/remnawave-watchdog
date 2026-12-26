#!/usr/bin/env python3
"""Read-only IPv4 route and management health. No trust or routing actions."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ETC = Path("/etc/storozh-egress/config.json")
SAMPLE = Path("/run/storozh-egress/sample.json")
STATE = Path("/var/lib/storozh-egress/state.json")
METRICS = Path("/var/lib/channel-watch/ddos_state.json")
QUERY = """SELECT count(*), count(*) FILTER (WHERE is_connected IS TRUE),
count(*) FILTER (WHERE is_connected IS NOT TRUE AND last_status_message::text ILIKE '%timeout%')
FROM nodes WHERE is_disabled IS FALSE"""


def save(path, data):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def ip(value):
    if not isinstance(value, str):
        raise ValueError("IPv4 string required")
    addr = ipaddress.IPv4Address(value)
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
        raise ValueError("invalid source")
    return str(addr)


def run(*args):
    return subprocess.check_output(args, timeout=6, text=True, stderr=subprocess.DEVNULL).strip()


def links():
    line = run("/usr/bin/docker", "exec", "remnawave-db", "psql", "-X", "-w",
               "-U", "watch_ro", "-d", "postgres", "-At", "-v", "ON_ERROR_STOP=1",
               "-c", QUERY)
    return list(map(int, line.split("|")))


def bot_api(cfg):
    # No credentials. Check the same hosts override, transport and TLS name as the bot.
    host = cfg["api_host"]
    path = Path(run("/usr/bin/docker", "inspect", "--format", "{{.HostsPath}}", "remnawave_bot"))
    if path.name != "hosts" or not path.resolve().is_relative_to("/var/lib/docker/containers"):
        raise ValueError("unknown hosts path")
    hosts = [s.partition("#")[0].split() for s in path.read_text().splitlines()]
    targets = [row[0] for row in hosts if host in row[1:]]
    target = ip(cfg["targets"]["api"])
    if targets != [target]:
        return "mapping"
    code = run("/usr/bin/curl", "-q", "--noproxy", "*", "--max-time", "4", "-s",
               "--resolve", f"{host}:443:{target}", "-o", "/dev/null", "-w", "%{http_code}",
               "https://" + host + "/api/system/stats")
    return "ok" if code == "401" else "unexpected"


def sample(cfg):
    data = {"ts": int(time.time()), "routes": {}}
    for key, dst in cfg["targets"].items():
        try:
            row = json.loads(run("/usr/sbin/ip", "-j", "-4", "route", "get", ip(dst)))[0]
            data["routes"][key] = ip(row["prefsrc"])
        except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError):
            data["routes"][key] = None
    try:
        if cfg["role"] == "panel":
            data["nodes"] = links()
        elif cfg["role"] == "bot":
            data["api"] = bot_api(cfg)
    except (ValueError, OSError, subprocess.SubprocessError):
        data["error"] = True
    return data


def assess(cfg, metrics, now):
    findings, status, stamps = {}, [], {}
    for role, name in (("panel", "Панель"), ("bot", "Бот")):
        policy = cfg[role]
        raw = metrics.get(policy["host"], {})
        try:
            data = raw["last_m"]["egress"]
            ts = data["ts"]
            if type(ts) is not int or not 0 <= now - ts <= 210:
                raise ValueError("stale")
            routes = data["routes"]
            if not isinstance(routes, dict):
                raise TypeError("routes")
        except (KeyError, ValueError, TypeError):
            findings[role + ".missing"] = f"{name} · нет свежих данных"
            status.append(findings[role + ".missing"])
            continue
        stamps[role] = ts
        groups = {}
        for tag, expected in policy["routes"].items():
            try:
                cur = ip(routes.get(tag))
            except ValueError:
                cur = "нет данных"
            if cur != ip(expected):
                groups.setdefault((expected, cur), []).append(tag)
        for (old, cur), tags in groups.items():
            dest = ", ".join(sorted(tags))
            findings[role + ".ip." + dest] = f"{name} · {dest} · {old} → {cur}"
        status.append(f"{name} · маршруты {len(routes)}")
        if role == "bot":
            if data.get("api") != "ok":
                why = "изменена привязка адреса" if data.get("api") == "mapping" else "нет ожидаемого ответа HTTPS"
                findings["bot.api"] = "Бот → API · " + why
            else:
                status.append("Бот → API · HTTPS доступен")
        else:
            expected = cfg["expected_nodes"]
            try:
                total, up, timed = data["nodes"]
                if any(type(n) is not int for n in (total, up, timed)) or not 0 <= timed <= total - up <= total <= 10000:
                    raise ValueError("invalid counts")
            except (ValueError, TypeError, KeyError):
                findings["panel.db"] = "Панель · нет данных о подключении нод"
                continue
            status.append(f"Ноды на связи {up}/{total}, тайм-аутов {timed}")
            if up != total or total != expected:
                findings["panel.nodes"] = status[-1] + f", ожидается {expected}"
    return findings, status, stamps


def advance(prev, findings, stamps):
    # Coalesce simultaneous failures. Never learn a new baseline from a sample.
    old = prev.get("sent", {})
    pending = prev.get("pending", {})
    active, wait = {}, {}
    for key, text in findings.items():
        role = key.split(".")[0]
        if key == "panel.nodes":
            # Any lost node is visible immediately. Changing counts do not repeat the alert.
            active[key] = text
        elif key in ("bot.api", "panel.db"):
            since = pending.get(key)
            if key in old or (since is not None and stamps[role] > since):
                active[key] = text
            else:
                wait[key] = stamps[role]
        else:
            active[key] = text
    # Loss of visibility is not recovery of a previously reported incident.
    for key, text in old.items():
        if key.split(".")[0] + ".missing" in findings or (key == "panel.nodes" and "panel.db" in findings):
            active.setdefault(key, text)
    if old and wait and not active:
        return None, {"sent": old, "pending": wait}
    change = None
    nodes = "panel.nodes"
    changed = {k: v for k, v in active.items() if k != nodes} != {k: v for k, v in old.items() if k != nodes}
    escalation = (nodes in active and nodes in old and "связи 0/" in active[nodes] and "связи 0/" not in old[nodes])
    if changed or (nodes in old) != (nodes in active) or escalation:
        if active:
            change = "⚠️ Сторож · исходящий IP и связь\n" + "\n".join(active.values())
            change += "\nПроверьте адрес у провайдера и доступы. Правила не менялись."
        elif old:
            change = "✅ Сторож · исходящие адреса совпадают, связь восстановлена."
    return change, {"sent": active, "pending": wait}


def deliver(text):
    import html
    sys.path.insert(0, "/opt/channel-watch")
    import probe
    return probe.tg_send(html.escape(text)) == "ok"


def evaluate(cfg, mode):
    now = int(time.time())
    try:
        metrics = json.loads(METRICS.read_bytes())["hosts"]
        if not isinstance(metrics, dict):
            raise TypeError("hosts")
    except (OSError, KeyError, ValueError, TypeError):
        metrics = {}
    findings, status, stamps = assess(cfg, metrics, now)
    print(" | ".join(status + list(findings.values())))
    if mode == "report":
        return int(bool(findings))
    if mode == "test-message":
        if findings:
            return 1
        return int(not deliver("✅ Сторож · контроль исходящего IP включён\n" +
                               "\n".join(status) + "\nТолько наблюдение."))
    prev = json.loads(STATE.read_bytes()) if STATE.exists() else {}
    msg, new = advance(prev, findings, stamps)
    if msg and not deliver(msg):
        return 2
    new["checked"] = now
    save(STATE, new)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["sample", "preview", "report", "check", "test-message"])
    mode = parser.parse_args().mode
    config = json.loads(ETC.read_bytes())
    if mode in ("sample", "preview"):
        record = sample(config)
        if mode == "preview":
            print(json.dumps(record))
        else:
            save(SAMPLE, record)
    else:
        sys.exit(evaluate(config, mode))
