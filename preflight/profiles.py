"""Read-only role recommendations. No writes or application of sysctl values."""
from pathlib import Path
import shutil
import json

ROLES = ("base", "vpn", "vpn-small", "vpn-standard", "vpn-high-load",
         "relay", "managed", "infrastructure")
CHECKS = {
    "base": ["identify_role"],
    "relay": ["preserve_relay_and_mounts", "check_active_route_with_client", "keep_disabled_routes_off"],
    "managed": ["maintenance_window", "route_check", "service_health", "client_check"],
    "infrastructure": ["keep_network_policy", "service_window", "check_api_and_dependencies"],
    "vpn-high-load": ["measure_p95_and_peaks", "check_drops_and_memory_pressure", "manual_sizing"],
}
KNOBS = ("net.ipv4.tcp_congestion_control", "net.mptcp.enabled", "net.core.rmem_max",
         "net.core.wmem_max", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
         "net.netfilter.nf_conntrack_max", "net.netfilter.nf_conntrack_buckets")


def number(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.isdecimal():
        return int(value)
    return None


def assess(role, raw):
    if role not in ROLES:
        raise ValueError("unknown role")
    ram = number(raw["ram"]["MemTotal"])
    total, _, free = raw["disk"]
    if not ram or not number(total) or number(free) is None or free > total:
        raise ValueError("incomplete capacity data")
    issues = []
    if free < 2048 or free * 5 < total:
        issues.append("low_disk_reserve")
    if ram < 768:
        issues.append("memory_below_small")
    size = "vpn-small" if ram < 1536 else "vpn-standard"
    selected = size if role == "vpn" else role
    result = dict(profile=selected, read_only=True, ram_MiB=ram, free_MiB=free,
                  checks=["backup_and_restore", "ssh_and_console", "journal_and_qga",
                          "docker_rotation", "firewall_and_dns", "monitoring"] + CHECKS.get(selected, []),
                  review=issues)
    if selected not in ("base", "infrastructure"):
        result["checks"] += ["vpn_client_and_ru_routing", "panel_link", "mptcp_sockets"]
        if selected == "vpn-standard" and size != selected:
            issues.append("insufficient_ram_for_standard")
        plan = selected if selected in ("vpn-small", "vpn-standard") else size
        if selected in ("relay", "managed", "vpn-high-load") or ram < 768 or issues:
            target = None
        else:
            target = 16 if plan == "vpn-small" else 64
        result["new_node_buffer_MiB"] = target
        k = raw.get("knobs", {})
        if k.get(KNOBS[0]) != "bbr":
            issues.append("check_bbr")
        if number(k.get(KNOBS[1])) != 0:
            issues.append("check_mptcp")
        if not raw.get("qdisc") or set(raw["qdisc"]) - {"fq", "cake"}:
            issues.append("check_active_queue")
        current, buckets = (number(k.get(x)) for x in KNOBS[-2:])
        result["conntrack_floor"] = max(100000, current, buckets) if current and buckets else None
        if not current or not buckets or current < max(100000, buckets):
            issues.append("check_conntrack")
        limits = []
        for key in KNOBS[2:6]:
            parts = str(k.get(key, "")).split()
            limits.append(number(parts[-1]) if parts else None)
        result["buffer_limits_bytes"] = limits
        if None in limits or len(set(limits)) != 1 or not limits[0]:
            issues.append("check_buffer_limits")
        elif target and limits[0] != target * 1024**2:
            issues.append("verify_existing_buffer_override")
    result["decision"] = "REVIEW" if issues or selected in CHECKS else "CANDIDATE"
    return result


def collect(read):
    mem = Path("/proc/meminfo").read_text().splitlines()
    ram = next((int(s.split()[1]) // 1024 for s in mem if s.startswith("MemTotal:")), 0)
    disk = shutil.disk_usage("/")
    knobs = {}
    for key in KNOBS:
        path = Path("/proc/sys") / key.replace(".", "/")
        if path.is_file():
            knobs[key] = path.read_text().strip()
    queues = []
    routes = json.loads(read("ip", "-j", "route", "show", "default"))
    devices = {r.get("dev") for r in routes}
    if len(devices) == 1 and None not in devices:
        rows = json.loads(read("tc", "-j", "qdisc", "show", "dev", devices.pop()))
        roots = [r.get("kind") for r in rows if r.get("root")]
        if roots == ["mq"]:
            queues = sorted({r["kind"] for r in rows if r.get("parent")
                             and r["kind"] not in ("ingress", "clsact")})
        else:
            queues = roots
    return dict(ram={"MemTotal": ram}, disk=[v // 1024**2 for v in disk],
                knobs=knobs, qdisc=queues)
