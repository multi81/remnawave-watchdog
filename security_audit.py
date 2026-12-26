"""Read-only local checks for Linux. No remote probes or changes."""
from pathlib import Path
import ipaddress
import os
import re
import subprocess
import time

import inventory as inv

FIELDS = ("firewall", "ssh_scoped", "ssh_key", "root_password", "docker_ports",
          "trust_files", "failed_units", "reboot", "disk_free", "edge_rules", "redundancy")
COUNT = {"docker_ports", "failed_units", "disk_free", "edge_rules", "redundancy"}
LABELS = {
    "host_audit": "Снимок безопасности",
    "notify_only": "Адреса для уведомлений",
    "audit_age": "Свежесть аудита",
    "firewall": "UFW и запрет входящих по умолчанию",
    "ssh_scoped": "Ограничения SSH в UFW",
    "ssh_key": "SSH по ключу",
    "root_password": "Допускается вход root по паролю",
    "docker_ports": "Публикации служебных портов Docker на всех интерфейсах",
    "trust_files": "Согласованность файлов доверия Shield",
    "failed_units": "Службы в состоянии failed",
    "reboot": "Система запрашивает перезагрузку",
    "disk_free": "Свободно на корневой ФС, %",
    "edge_rules": "Расхождения с разрешёнными источниками",
    "redundancy": "Минимум независимых входов в группе",
}


def run(*args):
    return subprocess.run(args, timeout=8, check=True, capture_output=True, text=True,
                          env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout


def ssh_fields(text):
    pairs = [line.split(None, 1) for line in text.splitlines() if len(line.split(None, 1)) == 2]
    opts = dict(pairs)
    ports = {inv.port(int(v)) for k, v in pairs if k == "port"}
    inv.require(ports)
    return (ports, opts["pubkeyauthentication"] == "yes",
            opts["permitrootlogin"] == "yes" and opts["passwordauthentication"] == "yes"
            and any(rule in ("any", "password") for rule in opts["authenticationmethods"].split()))


def firewall(text, ports):
    """Review simple UFW rules only. A complex rule is not evidence that access is restricted."""
    on = "Status: active" in text
    deny = bool(re.search(r"Default: (deny|reject) \(incoming\)", text))
    seen, broad, complex_rule = set(), False, False
    for line in text.splitlines():
        m = re.search(r"^(.+?)\s+(?:ALLOW|LIMIT) IN\s+(\S+)", line)
        if not m:
            continue
        service, src = m.groups()
        if src in ("Anywhere", "0.0.0.0/0", "::/0") and service.startswith(("Anywhere", "OpenSSH")):
            broad = True
        match = re.fullmatch(r"(\d+)(?:/tcp)?(?: \(v6\))?", service.strip())
        if not match:
            complex_rule = True
            continue
        port = int(match.group(1))
        if port not in ports:
            continue
        seen.add(port)
        if src != "Anywhere":
            try:
                complex_rule |= ipaddress.ip_network(src).num_addresses != 1
            except ValueError:
                complex_rule = True
        if src in ("Anywhere", "0.0.0.0/0", "::/0"):
            broad = True
    return on and deny, False if broad else (True if on and deny and not complex_rule and ports and seen == ports else None)


def edge_conflicts(text, policy):
    """Compare exact TCP source networks with an explicit operator-provided policy."""
    count = 0
    inv.require(isinstance(policy, dict) and policy)
    for service, entries in policy.items():
        inv.require(service.isdecimal() and str(inv.port(int(service))) == service and isinstance(entries, list))
        inv.require(all(isinstance(v, str) for v in entries))
        expected = {ipaddress.ip_network(v, strict=True) for v in entries}
        observed = set()
        for line in text.splitlines():
            if re.search(r" (?:ALLOW|LIMIT) IN ", line):
                inv.require(re.match(r"^\d+(?:/(?:tcp|udp))?(?: \(v6\))?\s+(?:ALLOW|LIMIT) IN", line))
            match = re.search(r"^" + service + r"(?:/tcp)?(?: \(v6\))?\s+(?:ALLOW|LIMIT) IN\s+(\S+)", line)
            if match:
                value = match.group(1)
                if value == "Anywhere":
                    value = "::/0" if "(v6)" in line else "0.0.0.0/0"
                observed.add(ipaddress.ip_network(value, strict=True))
        count += len(expected ^ observed)
    return count


def docker_count(text):
    return len(re.findall(r"(?:0\.0\.0\.0:|:::|\[::\]:)\d+->(?:2375|2376|5432|6379|3306|27017|9200|11211|9000|9090)/tcp", text))


def trust_consistent(reg, config, sync, pending):
    nodes = set(reg["nodes"].values())
    fixed = set(reg["fixedShield"])
    inv.require(all(ipaddress.IPv4Address(x) for x in nodes | fixed))
    return bool(nodes and fixed and not pending and not nodes & fixed and len(nodes) == len(reg["nodes"])
                and fixed == set(config["allow"]) and set(sync.split()) == {v + "/32" for v in nodes})


def docker_publications():
    # Avoid starting a stopped daemon via systemd socket activation.
    run("/usr/bin/systemctl", "is-active", "--quiet", "docker.service")
    return docker_count(run("/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
                            "ps", "--format", "{{.Ports}}"))


def collect():
    data = {"ts": int(time.time())}
    def read(fn):
        try:
            return fn()
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            return None

    ssh = read(lambda: ssh_fields(run("/usr/sbin/sshd", "-T")))
    ports, data["ssh_key"], data["root_password"] = ssh or (set(), None, None)
    rules = read(lambda: run("/usr/sbin/ufw", "status", "verbose"))
    if rules:
        data["firewall"], data["ssh_scoped"] = firewall(rules, ports)
        expected = Path("/etc/channel-watch/edge-policy.json")
        if expected.exists() and data["firewall"]:
            data["edge_rules"] = read(lambda: edge_conflicts(rules, inv.read(expected)))
    data["docker_ports"] = read(docker_publications)
    data["trust_files"] = read(lambda: trust_consistent(
        inv.read(Path("/var/lib/storozh-trust/trust.json")), inv.read(Path("/etc/storozh-shield/config.json")),
        Path("/etc/storozh-shield/allow-sync.txt").read_text(),
        Path("/var/lib/storozh-trust/pending.json").exists()))
    data["failed_units"] = read(lambda: len(run("/usr/bin/systemctl", "list-units", "--state=failed",
                                               "--no-legend", "--plain", "--no-pager").strip().splitlines()))
    data["reboot"] = Path("/var/run/reboot-required").exists()
    info = os.statvfs("/")
    data["disk_free"] = int(100 * info.f_bavail / max(1, info.f_blocks))
    return data


def diagnose(data, now):
    inv.require(isinstance(data, dict))
    ts = data.get("ts")
    yield "audit_age", "ok" if type(ts) in (int, float) and 0 <= now-ts <= 900 else "warning", {}
    for code in FIELDS:
        value = data.get(code)
        if code in COUNT:
            valid = type(value) is int and 0 <= value <= (100 if code == "disk_free" else 10**6)
        else:
            valid = type(value) is bool
        if not valid:
            yield code, "warning", {"reason": "unknown"}
            continue
        if code == "disk_free":
            level = "error" if value < 10 else "warning" if value < 20 else "ok"
        elif code == "redundancy":
            level = "error" if not value else "warning" if value == 1 else "ok"
        elif code in ("firewall", "ssh_scoped", "ssh_key", "trust_files"):
            level = "ok" if value else "error"
        else:
            level = "warning" if value else "ok"
        yield code, level, {"value": value}
