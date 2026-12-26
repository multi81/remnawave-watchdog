"""Passive Xray routing review. No sockets, SSH, credentials, or rule changes."""
import ipaddress

import inventory as inv

MODES = ("AsIs", "IPIfNonMatch", "IPOnDemand")
LABELS = {
    "declared": "Есть явное правило запрета",
    "review": "Нужна проверка условий и порядка правил",
    "missing": "Общий запрет частных IP не найден",
    "unknown": "Не удалось оценить профиль",
}


def classify(config):
    """Report declarations only. Never infer actual reachability from a profile."""
    inv.require(isinstance(config, dict))
    routing = config.get("routing", {})
    inv.require(isinstance(routing, dict))
    rules = inv.rows(routing.get("rules", []))
    out = inv.rows(config["outbounds"])
    inv.require(0 < len(out) <= 1024 and len(rules) <= 4096)
    tags = {}
    for item in out:
        tag = item.get("tag")
        if tag is not None:
            inv.require(isinstance(tag, str) and tag and tag not in tags)
            tags[tag] = item["protocol"]
    mode = routing.get("domainStrategy", "AsIs")
    inv.require(mode in MODES)
    earlier = bool(routing.get("script"))
    status = "missing"
    for r in rules:
        addresses = r.get("ip", [])
        inv.require(isinstance(addresses, list) and all(isinstance(s, str) for s in addresses))
        blocked = tags.get(r.get("outboundTag")) == "blackhole" and "balancerTag" not in r
        if not blocked:
            earlier = True
            continue
        if "geoip:private" in addresses:
            conditional = bool(set(r) - {"type", "ip", "outboundTag", "ruleTag"}) or r.get("type", "field") != "field"
            if not conditional:
                status = "review" if earlier else "declared"
                break
            status = "review"
    return dict(private=status, domain=mode, prior_route=earlier, domain_rules=any(
        bool(r.get("domain")) and tags.get(r.get("outboundTag")) == "blackhole" for r in rules))


def exact_services(config, services):
    """Count explicitly covered destination/port pairs. GeoIP sets are not expanded."""
    tags = {o.get("tag") for o in config["outbounds"] if o.get("protocol") == "blackhole" and o.get("tag")}
    pairs = {(net, port) for net, ports in services for port in ports}
    covered = set()
    for rule in config.get("routing", {}).get("rules", []):
        if rule.get("outboundTag") not in tags or rule.get("type", "field") != "field":
            continue
        if set(rule) - {"type", "ip", "port", "outboundTag", "ruleTag"}:
            continue
        raw = rule.get("port")
        if raw is not None and type(raw) not in (int, str):
            continue
        ranges = []
        if raw is not None:
            for token in str(raw).split(","):
                left, sep, right = token.strip().partition("-")
                if left.isdecimal() and (not sep or right.isdecimal()):
                    lo, hi = int(left), int(right) if sep else int(left)
                    if 1 <= lo <= hi <= 65535:
                        ranges.append((lo, hi))
        if not ranges and raw is not None:
            continue
        if not rule.get("ip") and not ranges:
            continue
        nets = []
        for s in rule.get("ip", []):
            try:
                nets.append(ipaddress.ip_network(s, strict=True))
            except ValueError:
                continue
        inv.require(len(nets) <= 2048 and len(ranges) <= 256)
        for net, port in pairs - covered:
            if ranges and not any(lo <= port <= hi for lo, hi in ranges):
                continue
            if not rule.get("ip") or any(n.version == net.version and net.subnet_of(n) for n in nets):
                covered.add((net, port))
    return dict(pairs=len(pairs), mentioned=len(covered))


def review(path, services):
    if not path.exists() and not path.is_symlink():
        return None
    profiles = inv.rows(inv.read(path)["profiles"])
    inv.require(0 < len(profiles) <= 128)
    result = []
    for i, config in enumerate(profiles, 1):
        try:
            status = classify(config)
            status.update(exact_services(config, services))
        except (ValueError, KeyError, TypeError, AttributeError):
            status = {"private": "unknown"}
        result.append(dict(number=i, **status))
    return result


def display(items):
    yield "Изоляция · проверка деклараций в конфигурации, без подключений"
    for x in items:
        line = f'Профиль {x["number"]} · {LABELS[x["private"]]}'
        if x["private"] != "unknown":
            line += f' · DNS {x["domain"]}'
            if x["pairs"]:
                line += f' · служебных пар сеть/порт в явных правилах запрета {x["mentioned"]} из {x["pairs"]}'
            else:
                line += " · служебные сети не заданы"
        yield line
    yield "Порядок, возможные исключения и фактическую доступность служб проверяют отдельно"
