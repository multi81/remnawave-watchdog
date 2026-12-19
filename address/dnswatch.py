"""DNS change detector. No ability to write firewall or channel-watch configuration."""

import collections
import concurrent.futures
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOME = Path("/etc/storozh-ip")
ETC = Path("/etc/channel-watch")
DATA = Path("/var/lib/storozh-ip")
WATCH = "/opt/channel-watch"
sys.path.insert(0, WATCH)


def valid_tag(tag):
    return bool(
        isinstance(tag, str)
        and tag != "monitor"
        and re.fullmatch("[a-z][a-z0-9_-]{0,40}", tag)
    )


RESOLVERS = ("1.1.1.1", "8.8.8.8")


def read(p):
    return json.loads(p.read_bytes())


def save(p, obj):
    data = json.dumps(obj, ensure_ascii=False, indent=2).encode() + b"\n"
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as t:
        t.write(data)
        t.flush()
        os.fsync(t.fileno())
    os.replace(t.name, p)


def public(ip):
    try:
        x = ipaddress.IPv4Address(ip)
        return str(x) == ip and x.is_global and not x.is_multicast and not x.is_reserved
    except ValueError:
        return False


def inventory():
    rows = read(ETC / "ddos.json")["hosts"]
    hosts = {h["name"]: h for h in rows}
    if len(hosts) != len(rows):
        raise ValueError("duplicate host name")
    return hosts


def init():
    """Import already verified host keys. Never learn them from DNS."""
    if any((HOME / f).exists() for f in ("policy.json", "pins")):
        raise ValueError("existing pins or policy: review before replacing")
    hosts = inventory()
    policy = {}
    pins = []
    keys = set()
    seen = set()
    for entry in read(HOME / "inventory.json"):
        tag = entry["tag"]
        name = entry["name"]
        domain = entry["domain"].lower().rstrip(".")
        mode = entry.get("mode", "notify")
        if (
            not valid_tag(tag)
            or tag in seen
            or domain in policy
            or mode not in ("notify", "auto")
        ):
            raise ValueError("duplicate label or invalid mode")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", domain):
            raise ValueError("invalid domain")
        seen.add(tag)
        h = hosts[name]
        ip, port = h["host"], int(h.get("port", 22))
        if not public(ip) or not 1 <= port <= 65535:
            raise ValueError("public IPv4 and port required")
        if mode == "auto":
            alias = ip if port == 22 else "[%s]:%d" % (ip, port)
            match = []
            for kind in ("ddos", "shield"):
                lines = (ETC / (kind + "_known_hosts")).read_text().splitlines()
                found = [l.split()[1:3] for l in lines if l.startswith(alias + " ")]
                if (
                    len(found) != 1
                    or len(found[0]) != 2
                    or found[0][0] != "ssh-ed25519"
                ):
                    raise ValueError("missing or ambiguous host key: " + tag)
                match.append(found[0][1])
            if match[0] != match[1] or match[0] in keys:
                raise ValueError("mismatched or reused host key: " + tag)
            keys.add(match[0])
            pins.append("node-" + tag + " ssh-ed25519 " + match[0])
        policy[domain] = dict(name=name, tag=tag, base=ip, port=port, mode=mode)
    if not policy:
        raise ValueError("empty inventory")
    (HOME / "pins").write_text("\n".join(pins) + "\n")
    save(HOME / "policy.json", policy)


def query(domain, resolver):
    try:
        r = subprocess.run(
            [
                "/usr/bin/dig",
                "-r",
                "@" + resolver,
                "+time=3",
                "+tries=1",
                "+short",
                domain + ".",
                "A",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        a = r.stdout.split()
        if len(a) == 1 and public(a[0]):
            return a[0]
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def lookup(domain):
    answers = [query(domain, r) for r in RESOLVERS]
    return answers[0] if answers[0] == answers[1] else None


def check(p, ip, key):
    if not public(ip) or not valid_tag(p.get("tag")):
        return None
    opts = [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "GlobalKnownHostsFile=/dev/null",
        "UserKnownHostsFile=" + str(HOME / "pins"),
        "HostKeyAlias=node-" + p["tag"],
        "HostKeyAlgorithms=ssh-ed25519",
        "VerifyHostKeyDNS=no",
        "ConnectTimeout=6",
        "ConnectionAttempts=1",
        "PasswordAuthentication=no",
    ]
    cmd = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", key, "-p", str(p["port"])]
    for o in opts:
        cmd.extend(["-o", o])
    try:
        r = subprocess.run(
            cmd + ["root@" + ip, "state"], capture_output=True, timeout=14, check=True
        )
        d = json.loads(r.stdout)
        if (
            isinstance(d["samples"], list)
            and abs(time.time() - float(d["samples"][-1]["ts"])) < 150
        ):
            return d
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        subprocess.SubprocessError,
    ):
        pass
    return None


def eligible(p, h):
    return (
        valid_tag(p.get("tag"))
        and p["mode"] == "auto"
        and h["host"] == p["base"]
        and h.get("port", 22) == p["port"]
    )


def decide(policy, hosts, state, answers, now, verify):
    routes = state.setdefault("routes", {})
    pending = state.setdefault("pending", {})
    warnings = {}
    active = {}
    for domain, p in policy.items():
        h = hosts.get(p["name"])
        if not h:
            warnings[domain] = "Нет сервера в инвентаре"
            continue
        if domain in routes and not eligible(p, h):
            del routes[domain]
        active[domain] = routes.get(domain, h["host"])
    used = {h["host"] for h in hosts.values()} | set(active.values())
    counts = collections.Counter(answers.values())
    changed = {d: a for d, a in answers.items() if d in active and a and a != active[d]}
    if len({policy[d]["name"] for d in changed}) >= 3:
        state["locked"] = True
    if state.get("locked"):
        warnings["STOP"] = (
            "Массовая смена IP. Автопереходы остановлены до проверки владельцем."
        )
    events = []
    for d, old in active.items():
        ip = answers.get(d)
        p = policy[d]
        if d not in changed:
            pending.pop(d, None)
            if not ip:
                warnings[d] = "Нет согласованного публичного IPv4 от двух DNS"
            continue
        msg = f"{d} {old} → {ip}"
        if not eligible(p, hosts[p["name"]]) or state.get("locked"):
            pending.pop(d, None)
            warnings[d] = msg + " • только уведомление"
            continue
        if not public(ip) or counts[ip] != 1 or (ip in used and ip != p["base"]):
            pending.pop(d, None)
            warnings[d] = msg + " • адрес занят или недопустим"
            continue
        prev = pending.get(d, {})
        age = now - prev.get("since", 0)
        if prev.get("ip") != ip or age > 900 or age < 0:
            pending[d] = {"ip": ip, "since": now}
            continue
        if age < 150:
            continue
        if not verify(p, ip):
            warnings[d] = (
                msg
                + " • SSH-ключ или свежие метрики не подтверждены. Возможна подмена. Переход запрещён."
            )
            continue
        routes[d] = ip
        pending.pop(d, None)
        events.append(
            msg
            + " • статистика подтверждена. Проверить старый IP и права Shield вручную."
        )
    for d in list(routes):
        if d not in active:
            routes.pop(d)
    for d in list(pending):
        if d not in changed or state.get("locked"):
            pending.pop(d)
    return events, warnings


def scan(audit=False):
    import ddoswatch as w

    policy = read(HOME / "policy.json")
    hosts = inventory()
    key = w.cfg()["key"]
    path = DATA / "state.json"
    state = read(path) if path.exists() else {}
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        answers = dict(zip(policy, pool.map(lookup, policy)))
    if audit:

        def test(item):
            domain, p = item
            ip = answers[domain]
            if ip != hosts[p["name"]]["host"]:
                return False
            return p["mode"] == "notify" or bool(check(p, ip, key))

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            result = dict(zip(policy, pool.map(test, policy.items())))
        print(result, flush=True)
        return int(not all(result.values()))
    now = int(time.time())
    events, warnings = decide(
        policy, hosts, state, answers, now, lambda p, a: check(p, a, key)
    )
    failures = state.setdefault("dns_fail", {})
    for d, ip in answers.items():
        failures[d] = 0 if ip else failures.get(d, 0) + 1
        if not ip and failures[d] < 3:
            warnings.pop(d, None)
    previous = state.get("warnings", {})
    state["warnings"] = warnings
    notes = state.setdefault("messages", [])
    for d, v in warnings.items():
        if previous.get(d) != v:
            events.append(v if d in v else d + " • " + v)
    if events:
        print(*events, sep="\n", flush=True)
        notes.append("Сторож • контроль IP\n" + "\n".join(events))
    state["last_run"] = now
    state["answers"] = answers
    if path.exists() and read(path).get("routes") != state["routes"]:
        save(DATA / "previous.json", read(path))
    save(path, state)
    if notes:
        import probe

        if probe.tg_send(notes[0]) == "ok":
            notes.pop(0)
            save(path, state)
    print(
        "DNS",
        sum(bool(a) for a in answers.values()),
        "routes",
        len(state["routes"]),
        "alerts",
        len(warnings),
    )
    return 0


def collect():
    import ddoswatch as w

    original = w.fetch
    mapping = {}
    try:
        pol = read(HOME / "policy.json")
        for d, ip in read(DATA / "state.json")["routes"].items():
            p = pol[d]
            if public(ip):
                mapping[p["name"]] = (p, ip)
    except Exception:
        print("IP override unavailable; original collector", file=sys.stderr)
        mapping = {}

    def fetch(c, h):
        pair = mapping.get(h["name"])
        if pair and eligible(pair[0], h):
            return check(pair[0], pair[1], c["key"])
        return original(c, h)

    w.fetch = fetch
    return w.main([])


if __name__ == "__main__":
    mode = sys.argv[1]
    os.umask(0o077)
    if mode == "init":
        init()
    elif mode == "collect":
        sys.exit(collect())
    elif mode == "audit":
        sys.exit(scan(True))
    elif mode == "scan":
        import fcntl

        with (DATA / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sys.exit(scan())
    else:
        sys.exit(2)
