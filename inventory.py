"""Read-only inventory reconciliation. Only 'init' creates a new, private reference file."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import unicodedata
import uuid

SCHEMA = 1
SOURCES = ("ddos.json", "nodes.json", "inventory.json", "policy.json", "ip-state.json", "trust.json")
ROLES = {"vpn", "panel", "subscription", "bot", "monitor", "vantage", "database", "server", "gateway"}
FIELDS = {"name", "host", "ssh_port", "beacon_host", "tag", "domain", "mode", "modules"}
LIMIT = 8 * 1024 * 1024


class Invalid(ValueError):
    """Only fixed messages, never raw config values."""


def require(ok, message="invalid_schema"):
    if not ok:
        raise Invalid(message)


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def read(path):
    try:
        require(stat.S_ISREG(path.lstat().st_mode), "unsafe_file")
        with path.open("rb") as f:
            data = f.read(LIMIT + 1)
        require(len(data) <= LIMIT, "file_too_large")
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_pairs,
                          parse_constant=lambda _: require(False, "invalid_number"))
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid("invalid_json") from None


def load_sources(root):
    data = {}
    for name in SOURCES:
        try:
            data[name] = read(root / name)
        except FileNotFoundError:
            require(name != "ddos.json", "missing_ddos")
        except Invalid as exc:
            raise Invalid(name + "/" + str(exc)) from None
    return data


def label(value):
    require(isinstance(value, str) and 1 <= len(value) <= 128 and value == value.strip()
            and value.isprintable(), "invalid_label")
    return value


def key(value):
    return unicodedata.normalize("NFC", label(value)).casefold()


def tag(value):
    require(isinstance(value, str) and re.fullmatch("[a-z][a-z0-9_-]{0,40}", value)
            and value != "monitor", "invalid_tag")
    return value


def address(value, ip_only=False, domain_only=False):
    require(isinstance(value, str) and "%" not in value, "invalid_address")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        name = value.lower().removesuffix(".")
        require(not ip_only and len(name) <= 253 and not re.fullmatch(r"[0-9.]+", name)
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                        for part in name.split(".")), "invalid_address")
        return name
    require(not domain_only and not ip.is_unspecified and not ip.is_multicast, "invalid_address")
    return str(ip)


def port(value):
    require(type(value) is int and 1 <= value <= 65535, "invalid_ssh_port")
    return value


def rows(items):
    require(isinstance(items, list) and all(isinstance(x, dict) for x in items))
    return items


def domains(data):
    require(isinstance(data, dict))
    result = {}
    for raw, item in data.items():
        name = address(raw, domain_only=True)
        require(name not in result, "duplicate_domain")
        result[name] = item
    return result


def new_row(name):
    return dict(name=label(name), host=None, ssh_port=None, beacon_host=None,
                tag=None, domain=None, mode=None, modules=[])


def observe(data):
    """Read allowlisted fields only. Runtime routes and trust never become inventory hosts."""
    servers, tags, by_domain, policy = {}, {}, {}, {}
    issues = []

    def issue(code, name=None):
        issues.append((code, name))

    ddos = data.get("ddos.json")
    require(isinstance(ddos, dict) and rows(ddos.get("hosts")), "empty_ddos")
    for item in ddos["hosts"]:
        name = key(item.get("name"))
        require(name not in servers, "duplicate_host")
        rec = servers[name] = new_row(item["name"])
        rec.update(host=address(item.get("host")), ssh_port=port(item.get("port", 22)), modules=["metrics"])

    def identity(item, domain, source):
        require(isinstance(item, dict))
        name = key(item.get("name"))
        t = tag(item.get("tag"))
        mode = item.get("mode", "notify")
        require(mode in ("auto", "notify"), "invalid_mode")
        require(t not in servers or t == name, "ambiguous_tag")
        require(tags.setdefault(t, name) == name and by_domain.setdefault(domain, name) == name,
                "duplicate_identity")
        if name not in servers:
            issue("orphan_" + source)
            return
        rec = servers[name]
        require(source not in rec["modules"], "duplicate_binding")
        if rec["name"] != item["name"]:
            issue("name_spelling", name)
        if rec["tag"] and (rec["tag"], rec["domain"], rec["mode"]) != (t, domain, mode):
            issue("policy_identity_mismatch", name)
        else:
            rec.update(tag=t, domain=domain, mode=mode)
        rec["modules"].append(source)
        if source == "policy":
            base = address(item.get("base"), ip_only=True)
            ssh = port(item.get("port"))
            if (base, ssh) != (rec["host"], rec["ssh_port"]):
                issue("policy_base_mismatch", name)
            policy[domain] = (name, mode)

    for item in rows(data.get("inventory.json", [])):
        identity(item, address(item.get("domain"), domain_only=True), "inventory")
    for domain, item in domains(data.get("policy.json", {})).items():
        identity(item, domain, "policy")
    if "inventory.json" in data and "policy.json" in data:
        for name, rec in servers.items():
            if ("inventory" in rec["modules"]) != ("policy" in rec["modules"]):
                issue("binding_missing", name)

    if "nodes.json" in data and not rows(data["nodes.json"]):
        issue("empty_beacon_list")
    for item in rows(data.get("nodes.json", [])):
        raw = key(item.get("name"))
        name = tags.get(raw, raw)
        if name not in servers:
            issue("unmapped_beacon")
            continue
        rec = servers[name]
        require("beacon" not in rec["modules"], "duplicate_beacon")
        rec["modules"].append("beacon")
        rec["beacon_host"] = address(item.get("host"))
        if rec["beacon_host"] not in (rec["host"], rec["domain"]):
            issue("beacon_address_mismatch", name)

    seen, effective = {}, {}
    for name, rec in servers.items():
        endpoint = rec["host"], rec["ssh_port"]
        if endpoint in seen:
            issue("shared_endpoint", name)
            issue("shared_endpoint", seen[endpoint])
        seen[endpoint] = name
        effective[name] = rec["host"]
    if "ip-state.json" in data:
        state = data["ip-state.json"]
        require(isinstance(state, dict) and "routes" in state, "invalid_state")
        if "last_run" in state:
            ts = state["last_run"]
            require(type(ts) in (int, float), "invalid_timestamp")
            if not 0 <= time.time() - ts < 720:
                issue("dns_state_stale")
        else:
            issue("dns_state_undated")
        require(isinstance(state.get("dns_fail", {}), dict), "invalid_dns_status")
        if state.get("warnings") or any(state.get("dns_fail", {}).values()):
            issue("dns_warning")
        if state.get("locked"):
            issue("dns_locked")
        if state.get("pending"):
            issue("dns_pending")
        for domain, value in domains(state["routes"]).items():
            ip = address(value, ip_only=True)
            if domain not in policy:
                issue("unknown_route")
                continue
            name, mode = policy[domain]
            if mode != "auto" or any(n == name for _, n in issues):
                issue("route_requires_review", name)
                continue
            if effective[name] != ip:
                issue("poll_address_changed", name)
            effective[name] = ip
    if "trust.json" in data:
        conf = data["trust.json"]
        require(isinstance(conf, dict) and isinstance(conf.get("nodes"), dict), "invalid_trust")
        if "ip-state.json" not in data and policy:
            issue("poll_state_unavailable")
        trusted = set()
        for raw, value in conf["nodes"].items():
            t = tag(key(raw))
            require(t not in trusted, "duplicate_trust_tag")
            trusted.add(t)
            ip = address(value, ip_only=True)
            name = tags.get(t, t)
            if name not in servers:
                issue("unmapped_trust")
            elif effective[name] != ip:
                issue("trust_address_mismatch", name)
        for name, rec in servers.items():
            if rec["mode"] == "auto" and rec["tag"] not in trusted:
                issue("trust_entry_missing", name)
    owners = {}
    for name, ip in effective.items():
        if ip in owners and (ip != servers[name]["host"] or ip != servers[owners[ip]]["host"]):
            issue("poll_address_collision", name)
            issue("poll_address_collision", owners[ip])
        owners[ip] = name
    return servers, issues


def validate(book):
    require(isinstance(book, dict) and set(book) == {"schema_version", "sources", "servers"}
            and type(book["schema_version"]) is int and book["schema_version"] == SCHEMA, "registry_schema")
    sources = book["sources"]
    require(isinstance(sources, list) and "ddos.json" in sources
            and all(s in SOURCES for s in sources) and len(set(sources)) == len(sources))
    ids, names, aliases, used_domains = set(), {}, {}, set()
    require(rows(book["servers"]), "empty_registry")
    for rec in book["servers"]:
        require(set(rec) == FIELDS | {"id", "roles", "groups", "components"}, "registry_fields")
        uid = rec["id"]
        require(isinstance(uid, str) and re.fullmatch(
            "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", uid)
            and uid not in ids, "invalid_or_duplicate_id")
        ids.add(uid)
        name = key(rec["name"])
        require(name not in names, "duplicate_name")
        names[name] = rec
        address(rec["host"])
        port(rec["ssh_port"])
        for field in ("modules", "roles", "groups"):
            vals = rec[field]
            require(isinstance(vals, list) and len({key(v) for v in vals}) == len(vals), "invalid_metadata")
        require(rec["roles"] and set(rec["roles"]) <= ROLES, "invalid_roles")
        require(isinstance(rec["components"], dict), "invalid_components")
        for component, version in rec["components"].items():
            require(re.fullmatch(r"[a-z][a-z0-9_-]{0,40}", component)
                    and isinstance(version, str) and re.fullmatch(r"[a-zA-Z0-9.+_-]{1,48}", version),
                    "invalid_component_version")
        modules = set(rec["modules"])
        require("metrics" in modules and modules <= {"metrics", "beacon", "inventory", "policy"})
        if "beacon" in modules:
            address(rec["beacon_host"])
        else:
            require(rec["beacon_host"] is None)
        if modules & {"policy", "inventory"}:
            t = tag(rec["tag"])
            require(t not in aliases and rec["mode"] in ("notify", "auto"))
            aliases[t] = name
            d = address(rec["domain"], domain_only=True)
            require(d not in used_domains, "duplicate_domain")
            used_domains.add(d)
        else:
            require(rec["tag"] is rec["domain"] is rec["mode"] is None)
    require(all(t not in names or t == n for t, n in aliases.items()), "ambiguous_tag")
    return names


def snapshot(data, servers):
    book = dict(schema_version=SCHEMA, sources=sorted(data), servers=[
        dict(rec, id=str(uuid.uuid4()), roles=["server"], groups=[], components={})
        for _, rec in sorted(servers.items())])
    validate(book)
    return book


def revision(data, book):
    """Build a proposal for a previously registered fleet. Never infer additions or renames."""
    expected = validate(book)
    observed, issues = observe(data)
    require(not issues and set(book["sources"]) == set(data), "review_sources")
    require(set(expected) == set(observed), "review_server_set")
    updated = []
    for name, old in expected.items():
        rec = observed[name]
        for field in ("name", "tag", "domain", "mode", "modules", "ssh_port"):
            require(old[field] == rec[field], "review_identity")
        updated.append({**old, **rec})
    proposal = {**book, "servers": updated}
    validate(proposal)
    return proposal


def save_new(path, book):
    """Publish a complete file exclusively, never replacing an existing entry."""
    validate(book)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".inventory-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            json.dump(book, out, ensure_ascii=False, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.link(tmp, path)
    finally:
        os.unlink(tmp)


def compare(data, book=None):
    observed, issues = observe(data)
    expected = validate(book) if book is not None else {}
    if book is not None:
        for source in sorted(set(book["sources"]) ^ set(data)):
            issues.append(("source_removed" if source not in data else "source_added", None, source))
        for name in sorted(set(expected) | set(observed)):
            if name not in observed:
                issues.append(("server_missing", name))
            elif name not in expected:
                issues.append(("new_server", name))
            else:
                for field in sorted(FIELDS):
                    if expected[name][field] != observed[name][field]:
                        issues.append(("field_changed", name, field))
    report = []
    positions = {name: i for i, name in enumerate(observed, 1)}
    for code, name, *field in issues:
        row = dict(code=code, id=expected.get(name, {}).get("id"))
        if field:
            row["field"] = field[0]
        if name in observed:
            row["row"] = positions[name]
        report.append(row)
    return dict(schema_version=SCHEMA, count=len(observed), sources=sorted(data),
                compared=book is not None, issues=report)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Сверка локальных копий настроек без сети")
    parser.add_argument("command", choices=["plan", "init", "check", "propose"])
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if (args.command == "propose") != bool(args.output):
        parser.error("--output нужен только для propose")
    if (args.command != "plan") != bool(args.registry):
        parser.error("--registry нужен для init, check и propose")
    try:
        data = load_sources(args.sources)
        book = read(args.registry) if args.command in ("check", "propose") else None
        if args.command in ("check", "propose"):
            require(book is not None, "registry_schema")
        result = compare(data, book)
        if args.command == "propose" or (args.command == "init" and not result["issues"]):
            target = args.output or args.registry
            require(not target.is_symlink() and target.absolute() not in
                    {(args.sources / f).absolute() for f in SOURCES}
                    and target.resolve() not in {(args.sources / f).resolve() for f in SOURCES},
                    "source_destination_collision")
            updated = revision(data, book) if args.output else snapshot(data, observe(data)[0])
            save_new(target, updated)
            result["created"] = True
    except (OSError, Invalid) as e:
        error = str(e) if isinstance(e, Invalid) else type(e).__name__
        print(json.dumps({"error": error}) if args.json else "Ошибка проверки: " + error)
        return 2
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("Серверов: %d. Источников: %d. Расхождений: %d." %
              (result["count"], len(data), len(result["issues"])))
        for item in result["issues"]:
            print(item["code"], item.get("id") or ("строка %s" % item.get("row", "—")), item.get("field", ""))
        if result.get("created"):
            print("Создан новый локальный реестр.")
    return int(bool(result["issues"]) and not result.get("created"))


if __name__ == "__main__":
    sys.exit(main())
