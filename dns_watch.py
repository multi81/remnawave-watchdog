"""Read-only loopback DNS probes. No access to client queries."""
import argparse
import concurrent.futures
import ipaddress
import json
import re
from pathlib import Path
import subprocess
import time

RU = ("ya.ru", "vk.com", "gosuslugi.ru", "mts.ru", "www.nalog.gov.ru",
      "max.ru", "sberbank.ru", "ozon.ru", "tbank.ru", "www.wildberries.ru",
      "yandex.ru", "ok.ru", "mail.ru", "web.max.ru", "avito.ru", "rutube.ru", "dzen.ru")
SIGNED = "cloudflare.com"
BOGUS = "dnssec-failed.org"
FOREIGN = (SIGNED, "example.org", "youtube.com", "chatgpt.com")
COUNTERS = ("total.num.queries", "total.num.cachehits", "total.requestlist.current.all",
            "total.requestlist.exceeded", "num.answer.rcode.SERVFAIL", "total.num.cachemiss")


def classify(name, output, validate):
    status = re.search(r"status: (\w+)", output)
    if not status:
        return "timeout" if "timed out" in output else "no_reply"
    code = status[1]
    if name == BOGUS:
        return "ok" if code == "SERVFAIL" else "bogus_accepted" if code == "NOERROR" else "bogus_inconclusive"
    if code != "NOERROR":
        return code
    answers = re.findall(r"(?m)^\S+\s+\d+\s+IN\s+A\s+(\S+)", output)
    if not answers:
        return "empty"
    try:
        for value in answers:
            ip = ipaddress.IPv4Address(value)
            if not ip.is_global or ip.is_multicast or ip.is_reserved:
                return "unexpected_address"
    except ValueError:
        return "invalid_address"
    if validate and name == SIGNED and not re.search(r"flags:[^;]*\bad\b", output):
        return "ad_missing"
    return "ok"


def probe(name, target, port, validate):
    start = time.monotonic()
    try:
        result = subprocess.run(["dig", "-r", "@"+target, "-p", str(port),
                                 "+time=3", "+tries=1", "+noall", "+comments", "+answer",
                                 "+dnssec", name+".", "A"], capture_output=True, text=True, timeout=5)
        code = classify(name, result.stdout, validate)
    except subprocess.TimeoutExpired:
        code = "timeout"
    except OSError:
        code = "tool_error"
    return {"code": code, "ms": round((time.monotonic()-start)*1000)}


def counters():
    try:
        process = subprocess.run(["unbound-control", "stats_noreset"],
                                 capture_output=True, text=True, timeout=3)
        if process.returncode:
            return {}
        return {k: int(v) for k, _, v in (s.partition("=") for s in process.stdout.splitlines())
                if k in COUNTERS and v.isdigit() and len(v) < 20}
    except (OSError, subprocess.TimeoutExpired):
        return {}


def summarize(data, now):
    if not 0 <= now-data["at"] <= 900:
        return ["stale"]
    issues = []
    for name in RU + FOREIGN + ((BOGUS,) if data["validate"] else ()):
        check = data["checks"].get(name, {})
        if check.get("code") != "ok":
            issues.append(name+"/"+check.get("code", "missing"))
        elif check["ms"] > 1500:
            issues.append(name+"/slow")
    if data["stats_requested"]:
        stats = data["stats"]
        if not all(k in stats for k in COUNTERS[:4]):
            issues.append("stats_incomplete")
        elif stats[COUNTERS[2]] > 100:
            issues.append("queue_high")
    return issues


def collect(target, port, validate, stats=False):
    names = RU + FOREIGN + ((BOGUS,) if validate else ())
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        checks = dict(zip(names, pool.map(lambda n: probe(n, target, port, validate), names)))
    if validate and checks[BOGUS]["code"] == "ok" and checks[SIGNED]["code"] != "ok":
        checks[BOGUS]["code"] = "bogus_inconclusive"
    data = dict(at=int(time.time()), validate=validate, checks=checks, stats_requested=stats,
                stats=counters() if stats else {})
    data["issues"] = summarize(data, int(time.time()))
    return data


def compare(data, previous):
    if (previous.get("target") != data["target"] or type(previous.get("at")) is not int
            or not 0 < data["at"] - previous["at"] <= 900):
        data["issues"].append("stale_or_mismatched")
        return
    if not data["stats_requested"]:
        return
    old = previous.get("stats")
    if not isinstance(old, dict) or any(type(old.get(k)) is not int for k in COUNTERS[:4]):
        data["issues"].append("previous_stats_missing")
        return
    delta = {k: v-old[k] for k, v in data["stats"].items()
             if k != COUNTERS[2] and type(old.get(k)) is int}
    if any(v < 0 for v in delta.values()):
        data["issues"].append("counter_reset")
        return
    data["delta"] = delta
    if delta.get(COUNTERS[3]):
        data["issues"].append("queue_overflow")
    if delta.get(COUNTERS[0]):
        data["qps"] = round(delta[COUNTERS[0]]/(data["at"]-previous["at"]), 2)
        if COUNTERS[1] in delta:
            data["cache_pct"] = round(100*delta[COUNTERS[1]]/delta[COUNTERS[0]], 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Сторож • локальная проверка DNS")
    parser.add_argument("--target", choices=["stub", "pilot", "unbound"], required=True)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.stats and args.target != "unbound":
        parser.error("--stats requires --target unbound")
    # These are DNS endpoints for dig, independent of the proxy settings.
    host = "127.0.0.53" if args.target == "stub" else "127.0.0.1"
    port = 15535 if args.target == "pilot" else 53
    data = collect(host, port, args.target != "stub", args.stats)
    data["target"] = args.target
    if args.previous:
        try:
            if not args.previous.is_file() or args.previous.stat().st_size > 65536:
                raise ValueError
            old = json.loads(args.previous.read_text(encoding="utf-8-sig"))
            if not isinstance(old, dict):
                raise ValueError
            compare(data, old)
        except (ValueError, OSError, RecursionError):
            data["issues"].append("previous_unavailable")
    if args.json:
        print(json.dumps(data))
    else:
        for name, result in data["checks"].items():
            print(name, result["code"], result["ms"], "ms")
        print(data["stats"], data.get("delta", {}), data["issues"])
    return int(bool(data["issues"]))


if __name__ == "__main__":
    raise SystemExit(main())
