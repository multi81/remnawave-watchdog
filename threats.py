"""Offline observation only. No account actions, network calls or persistent state."""
import argparse
from collections import Counter
import ipaddress
import json
from pathlib import Path
import stat
import time

import inventory as inv
import scanlists
import internal_activity as internal
import isolation

SOURCES = {**scanlists.LISTS, **scanlists.LOCAL_NAMES}
LEVEL = ("информация", "наблюдение", "подозрительно", "высокая опасность", "критично")
PROFILES = {"corporate": "корпоративный", "trial": "пробный", "paid": "платный", "unknown": "неизвестный"}
TYPES = ("TCP SYN-флуд", "conntrack-исчерпание", "TCP-флуд (переполнение очереди)",
         "ICMP-флуд", "пакетный флуд", "объёмный флуд", "UDP-флуд")
CONF = ("низкая", "средняя", "высокая")


def fresh(ts, now, limit):
    return type(ts) in (float, int) and 0 < ts <= now and now - ts <= limit


class Lists:
    """Load each local source once. Lookups are bounded by the number of prefix lengths."""
    def __init__(self, folder, now):
        self.index, self.status = {}, {}
        inv.require(not folder.is_symlink())
        for name in SOURCES:
            path = folder / (name + ".list")
            try:
                info = path.lstat()
                inv.require(stat.S_ISREG(info.st_mode) and info.st_size <= inv.LIMIT)
                nets, bad = scanlists.parse(path.read_text(encoding="utf-8-sig"))
                inv.require(nets or (name == scanlists.BEHAVIOR and not bad))
                inv.require(bad <= 5 and bad * 100 <= len(nets))
                if not fresh(info.st_mtime, now, 48 * 3600):
                    self.status[name] = "stale"
                    continue
                for n in nets:
                    key = (n.version, n.max_prefixlen - n.prefixlen)
                    bucket = self.index.setdefault(key, {})
                    bucket.setdefault(int(n.network_address) >> key[1], set()).add(name)
                self.status[name] = "partial" if bad else "ok"
            except FileNotFoundError:
                self.status[name] = "missing"
            except (OSError, ValueError):
                self.status[name] = "invalid"

    @property
    def coverage(self):
        values = set(self.status.values())
        return "full" if values == {"ok"} else "partial" if values & {"ok","partial"} else "unavailable"

    def lookup(self, raw):
        if raw is None:
            return dict(coverage="no_ip", matches=[])
        try:
            inv.require(isinstance(raw, str) and "%" not in raw)
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return dict(coverage="invalid_ip", matches=[])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        hits = set()
        for (ver, shift), bucket in self.index.items():
            if ver == addr.version:
                hits.update(bucket.get(int(addr) >> shift, ()))
        return dict(coverage=self.coverage, matches=sorted(hits))


def finding(label, risk, confidence, *why):
    return dict(label=label, risk=risk, confidence=CONF[confidence], reasons=list(why))


def host(row, now):
    if not fresh(row.get("last_ts"), now, 120):
        return [finding("Нет свежей телеметрии", 1, 0)], []
    state = row.get("verdict")
    events = []
    if state == "attack":
        attack = row.get("attack") or {}
        kind = attack.get("type")
        title = kind if kind in TYPES else "неуточнённая перегрузка"
        risk = {"medium": 2, "high": 3, "critical": 4}.get(attack.get("severity"), 2)
        events.append(finding("Возможная атака — " + title, risk, 1, "DDoS-модуль подтвердил превышение порогов"))
    elif state in ("health", "load", "offline"):
        events.append(finding({"health": "Проблема сервера", "load": "Повышенная нагрузка",
                               "offline": "Нет связи с сервером"}[state], 2 if state == "offline" else 1, 1))
    elif state != "stable":
        events.append(finding("Недостаточно данных", 1, 0))
    shield = (row.get("last_m") or {}).get("shield") or {}
    suspects = shield.get("suspects") or [] if shield.get("loaded") else []
    if suspects:
        events.append(finding("Всплеск новых соединений", 1, 0, "Превышен порог Shield", "Возможен общий адрес NAT"))
    return events or [finding("Штатная нагрузка", 0, 1)], suspects


def activity(signal, history, now):
    # History belongs to the same local account key only. Never join by address.
    flags = set()
    if signal and fresh(signal.get("ts"), now, 600):
        flags = signal.get("flags", [])
        inv.require(isinstance(flags, list) and all(x in (
            "closed_ports", "service_denied", "repeated", "concurrent_excess",
            "profile_shift", "auth_anomaly", "fanout", "game") for x in flags))
        flags = set(flags)
    scans, p2p = set(), set()
    for entry in history:
        ts, score, _, scan, _slow = entry
        inv.require(type(score) is int and 0 <= score <= 100 and type(scan) is int and scan in (0, 1))
        if fresh(ts, now, 1800):
            if scan:
                scans.add(ts)
            if score >= 70 and not scan:
                p2p.add(ts)
    events = []
    if "closed_ports" in flags:
        events.append(finding("Возможное внешнее сканирование", 1, 1, "Обращения к закрытым портам"))
    if "service_denied" in flags:
        repeated = "repeated" in flags
        events.append(finding("Доступ к служебной сети отклонён", 2 if repeated else 1, 1,
                              "Повторные отказы" if repeated else "Возможна ошибка настройки"))
    if scans:
        repeated = max(scans) - min(scans) >= 300
        events.append(finding("Возможное сканирование через VPN", 2 if repeated else 1, int(repeated),
                              "Повторные отметки ловца" if repeated else "Единичный признак ловца"))
    if p2p:
        events.append(finding("Возможный P2P", 1, 1, "Высокий балл ловца торрентов"))
    if "concurrent_excess" in flags:
        events.append(finding("Возможное превышение лимита подписки", 1, 0, "Проверить тариф и число сессий"))
    if "auth_anomaly" in flags:
        changed = "profile_shift" in flags
        events.append(finding("Возможная компрометация доступа", 2 if changed else 1, int(changed),
                              "Аномалия входа и смена профиля" if changed else "Аномалия входа"))
    if not events and flags & {"profile_shift", "fanout"}:
        events.append(finding("Необычная активность", 0 if "game" in flags else 1, 0,
                              "Возможна игра или обновление" if "game" in flags else "Недостаточно признаков"))
    return events


def bulk(folder, lists, now):
    """Separate client addresses, prefiltered client matches and external observations."""
    result = {}
    paths = (("clients", folder / "clients.json", "clients"),
             ("summary", folder / "scanners" / "summary.json", "clients"),
             ("external", folder / "behavior.json", "ips"))
    for scope, path, field in paths:
        if not (path.exists() or path.is_symlink()):
            continue
        data = inv.read(path)
        records = data[field]
        inv.require(isinstance(records, dict))
        ts = data.get("ts", path.stat().st_mtime) if scope == "clients" else data.get("ts")
        age_ok = fresh(ts, now, 600 if scope == "clients" else 36 * 3600)
        counts = Counter()
        total = hits = outside = invalid = shared = 0
        if age_ok:
            for ip, record in records.items():
                last = record[0] if scope == "clients" else record.get("last")
                if not (type(last) in (float, int) and 0 < last <= min(now, ts + 300) and ts-last <= 86400):
                    outside += 1
                    continue
                match = lists.lookup(ip)
                if match["coverage"] == "invalid_ip":
                    invalid += 1
                    continue
                total += 1
                hits += bool(match["matches"])
                counts.update(match["matches"])
                if scope == "external" and ":" in ip:
                    shared += 1
        status = "stale" if not age_ok else "invalid" if invalid else lists.coverage
        entry = dict(coverage=status, checked=total, matches=hits, sources=dict(counts),
                     outside_window=outside, invalid=invalid, ipv6_groups=shared)
        if scope == "summary":
            checks = data.get("client_checks", {})
            entry["checked_hosts"] = sum(x == "ok" for x in checks.values()) if checks else None
            entry["hosts"] = len(data.get("hosts", {}))
            counts_by_host = data.get("client_counts", {})
            verified = [counts_by_host[h] for h, s in checks.items() if s == "ok" and h in counts_by_host]
            inv.require(all(type(v) is int and 0 <= v <= 10**7 for v in verified))
            entry["address_records"] = sum(verified) if verified else None
            entry["reported_matches"] = len(records)
            entry["statuses"] = dict(Counter(x if x in ("ok", "legacy", "stale", "unavailable", "no_lists")
                                             else "unknown" for x in checks.values()))
        result[scope] = entry
    return result


def bulk_lines(groups):
    for scope, title in (("clients", "Адреса клиентов на узле"),
                         ("summary", "Уже отобранные совпадения Shield"),
                         ("external", "Внешние обращения к закрытым портам")):
        if scope not in groups:
            yield title + " · нет снимка"
            continue
        group = groups[scope]
        coverage = {"full": "все базы", "partial": "часть баз", "unavailable": "нет баз",
                    "stale": "устаревший снимок", "invalid": "есть ошибки адресов"}[group["coverage"]]
        yield f'{title} · {coverage}'
        if scope == "summary":
            n = group["checked_hosts"]
            if group["coverage"] != "stale":
                yield f'  В итоговом списке Shield по сводке · {group["reported_matches"]}'
            if group["address_records"] is not None:
                yield f'  Записей адресов по узлам · {group["address_records"]}'
            if group["statuses"]:
                yield "  " + ", ".join(f"{k} {v}" for k, v in group["statuses"].items())
            yield "  Охват проверки клиентов " + ("неизвестен" if n is None else f'{n} из {group["hosts"]}')
        if group["coverage"] in ("stale", "unavailable"):
            continue
        yield f'  Сверено {group["checked"]} · совпало {group["matches"]}'
        for key, n in group["sources"].items():
            yield f'  {SOURCES[key]} · {n}'
        if group["ipv6_groups"]:
            yield f'  Включая группировки IPv6 /64 · {group["ipv6_groups"]}'
    yield "Совпадение сети не определяет владельца устройства и не повышает уровень опасности."


def report(folder, now, access_log=None, *, refs=None, local_window=None, local_host=None, feeds=None):
    lists = Lists(feeds if feeds is not None else folder / "scanners", now)
    rows, inputs = [], {}
    for file, field in (("ddos_state.json", "hosts"), ("torrent_state.json", "hist"), ("signals.json", "signals"),
                        ("session_metrics.json", "sessions")):
        path = folder / file
        if path.exists() or path.is_symlink():
            obj = inv.read(path)[field]
            inv.require(isinstance(obj, dict))
            inputs[field] = obj
    windows, stats = {}, None
    if local_host is not None:
        inv.require("hosts" not in inputs)
        inputs["hosts"] = {"pilot": local_host}
    if local_window is not None:
        inv.require(access_log is None and "signals" not in inputs)
        windows, stats, signals = local_window
        inputs.update(access=windows, signals=signals)
    profiles_path = folder / "routing-profiles.json"
    services = internal.policy(folder / "service-policy.json") if (
        access_log is not None or profiles_path.exists() or profiles_path.is_symlink()) else []
    routing = isolation.review(profiles_path, services)
    if access_log is not None:
        windows, stats = internal.read_log(access_log, now, services)
        inputs["access"] = windows
    groups = bulk(folder, lists, now)
    inv.require((inputs or groups or routing) and sum(map(len, inputs.values())) <= 50000)

    def add(scope, profile, events, ip):
        comparison = lists.lookup(ip)
        rows.append(dict(number=len(rows)+1, scope=scope, profile=profile,
                         risk=max((e["risk"] for e in events), default=0), events=events, **comparison))

    for server_key, row in inputs.get("hosts", {}).items():
        events, suspects = host(row, now)
        server = len(rows)+1
        add("server", "unknown", events, None)
        if refs is not None:
            refs[server] = server_key
        for source, _count in suspects:
            add("source", "unknown", [], source)
            rows[-1]["server"] = server
    profiles = Counter()
    signals, hist = inputs.get("signals", {}), inputs.get("hist", {})
    sessions = inputs.get("sessions", {})
    for key in sorted(signals.keys() | hist.keys() | windows.keys() | sessions.keys()):
        signal = signals.get(key, {})
        valid = fresh(signal.get("ts"), now, 600)
        profile = signal.get("profile", "unknown") if valid else "unknown"
        inv.require(profile in PROFILES)
        profiles[profile] += 1
        events = activity(signal, hist.get(key, []), now)
        window = windows.get(key)
        if window:
            events.extend(window.evaluate(finding))
        if key in sessions:
            events.extend(internal.metrics(sessions[key], now, finding))
        if not events:
            events.append(finding("Нет независимых признаков угрозы" if valid or window or key in sessions
                                  else "Нет свежих данных по активности", 0, 0))
        events.sort(key=lambda x: -x["risk"])
        add("activity", profile, events, signal.get("source_ip") if valid and not window else None)
        if refs is not None:
            refs[rows[-1]["number"]] = key
        if window:
            sources = [lists.lookup(addr) for addr in window.sources]
            row = rows[-1]
            row.update(coverage=lists.coverage, matches=sorted({m for x in sources for m in x["matches"]}),
                       source_count=len(sources), matched_sources=sum(bool(x["matches"]) for x in sources),
                       requests=window.count,
                       timeline=[dict(minute_utc=k, **v) for k, v in sorted(window.timeline.items())])
    if routing:
        inputs["routing"] = {}
    return dict(mode="observe", isolation=routing, access=stats, inputs=list(groups)+list(inputs), groups=groups, lists=lists.status, profiles=dict(profiles),
                rows=sorted(rows, key=lambda x: -x["risk"]))


def render(data):
    yield "Сторож М3.2.1 · Только наблюдение · Правила не меняются"
    yield "Источники данных — " + ", ".join(data["inputs"])
    yield "Списки — " + ", ".join(k + " " + v for k, v in data["lists"].items())
    if data["isolation"]:
        yield from isolation.display(data["isolation"])
    if data["inputs"] == ["routing"]:
        return
    yield from bulk_lines(data["groups"])
    if data["access"] is not None:
        a = data["access"]
        yield (f'Внутри VPN за 5 минут · записей {a["accepted"]} · учётных записей {a["accounts"]} · '
               f'назначений по имени {a["names"]} · пропущено строк {a["ignored"]} · вне окна {a["outside"]}')
        if a["truncated"] or a["limited"]:
            yield "Неполное окно журнала · сработал лимит чтения или обработки"
        if a["names"]:
            yield "Имена назначений не разрешаются · анализ адресов ограничен"
        if not a["accepted"]:
            yield "Нет свежих записей после авторизации"
    if "sessions" not in data["inputs"]:
        yield "Нет отдельных счётчиков ошибок соединений, одновременных сессий и исходящих пакетов"
    else:
        yield "Счётчики учитываются только для переданных профилей и показателей"
    yield "Профили — " + (", ".join(f"{PROFILES[k]} {v}" for k, v in data["profiles"].items()) or "нет данных")
    if not data["rows"] and not data["groups"]:
        yield "Нет измерений"
    for r in data["rows"]:
        label = "Сервер" if r["scope"] == "server" else "Активность · профиль " + PROFILES[r["profile"]]
        if r["scope"] == "source":
            label = f'Источник Shield · сервер #{r["server"]}'
        yield f'#{r["number"]} {label} · {LEVEL[r["risk"]]}'
        for event in r["events"]:
            yield "  " + " · ".join([event["label"], "уверенность " + event["confidence"], *event["reasons"]])
        if r["scope"] == "server":
            continue
        if "requests" in r:
            yield f'  Запросов {r["requests"]} · входных адресов {r["source_count"]} · совпадений {r["matched_sources"]}'
            for minute in r["timeline"]:
                if minute.get("internal") or minute["policy_denied"] or minute["p2p"]:
                    stamp = time.strftime("%H:%M", time.gmtime(minute["minute_utc"] * 60))
                    yield (f'    {stamp} UTC · локальные {minute.get("internal", 0)} · служебные {minute.get("service", 0)}'
                           f' · метки запрета {minute["policy_denied"]} · P2P {minute["p2p"]}')
        if r["matches"]:
            yield "  Справочно · " + ", ".join(SOURCES[k] for k in r["matches"]) + " · принадлежность не установлена"
        if r["coverage"] != "full":
            yield "  " + {"invalid_ip": "Некорректный адрес", "partial": "Сверка неполная", "no_ip": "Нет адреса источника",
                           "unavailable": "Нет актуальных списков"}[r["coverage"]]
        elif not r["matches"]:
            yield "  Совпадений в списках нет"


def main(argv=None):
    p = argparse.ArgumentParser(description="Сторож · анализ локального снимка")
    p.add_argument("--sources", type=Path, required=True)
    p.add_argument("--access-log", type=Path, help="Локальный журнал Xray, время UTC")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        data = report(args.sources, time.time(), args.access_log)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
        p.exit(2, "Не удалось проверить снимок. Проверьте формат и права доступа.\n")
    print(json.dumps(data, ensure_ascii=False) if args.json else "\n".join(render(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
