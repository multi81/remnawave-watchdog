"""Local trust transactions. No network calls, DNS or distributed write credentials."""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path as P

HOME = P("/etc/storozh-trust")
D = P("/var/lib/storozh-trust")
PEND = D / "pending.json"
CTL = P("/usr/local/sbin/shield-ctl")
CONF = P("/etc/storozh-shield/config.json")
SYNC = CONF.with_name("allow-sync.txt")
REG = D / "trust.json"
BOOT = P("/proc/sys/kernel/random/boot_id")
LOCK = P("/var/lib/storozh-shield/shield-ctl.lock")


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def enc(o):
    return (json.dumps(o, ensure_ascii=False, indent=2) + "\n").encode()


def read(p):
    return json.loads(p.read_bytes())


def syncdir(d):
    fd = os.open(str(d), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(p, b, mode=None):
    if mode is None:
        mode = stat.S_IMODE(p.stat().st_mode) if p.exists() else 0o600
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as t:
        os.fchmod(t.fileno(), mode)
        t.write(b)
        t.flush()
        os.fsync(t.fileno())
    os.replace(t.name, p)
    syncdir(p.parent)


def cmd(*args, inp=None):
    return subprocess.run(
        args, input=inp, stdout=subprocess.PIPE, timeout=12, check=True
    ).stdout


def seconds():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def expired(t):
    return t["boot"] != BOOT.read_text() or seconds() >= t["until"]


def check_policy(policy, baseline):
    need(set(policy) == set(baseline), "schema")
    for k in baseline:
        if k != "nodes":
            need(policy[k] == baseline[k], "protected role " + k)
    nodes = policy["nodes"]
    need(set(nodes) == set(baseline["nodes"]), "node set")
    values = set(nodes.values())
    need(len(values) == len(nodes), "duplicate")
    for a in values:
        ip = ipaddress.IPv4Address(a)
        need(ip.is_global and not ip.is_multicast and str(ip) == a, "address")
    fixed = policy["fixedShield"]
    need(
        bool(fixed) and bool(nodes) and len(set(fixed)) == len(fixed),
        "empty or duplicate role",
    )
    for addr in fixed:
        need(str(ipaddress.IPv4Address(addr)) == addr, "fixed IPv4 required")
    need(not values.intersection(fixed), "protected address")
    return values


def live(k):
    return cmd("nft", "list", "set", "inet", "storozh_shield", k)


def kernel():
    return {k: sha(live(k)) for k in ["allow4", "allow6", "gate4", "gate6"]}


def real_ips():
    return {
        x
        for x in re.findall(
            r"(?<![.0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]+)?",
            live("allow4").decode(),
        )
        if "/" not in x
    }


def check_files(policy):
    nodes = check_policy(policy, read(HOME / "baseline.json"))
    need(set(read(CONF)["allow"]) == set(policy["fixedShield"]), "static mismatch")
    need(
        set(SYNC.read_text().split()) == {a + "/32" for a in nodes}, "dynamic mismatch"
    )
    need(read(CONF).get("split_trust") is True, "missing sync guard")
    need(real_ips() == nodes | set(policy["fixedShield"]), "kernel mismatch")


def log(text):
    with (D / "history.log").open("a") as f:
        f.write(str(int(time.time())) + " " + text + "\n")
        f.flush()
        os.fsync(f.fileno())


def finish(t, msg):
    log(msg + " " + t["id"])
    PEND.unlink()
    syncdir(D)


def restore(t):
    folder = D / t["id"]
    need(set(t["files"]) == {str(p) for p in (CONF, SYNC, REG)}, "unexpected targets")
    for path, info in t["files"].items():
        if info["before"] is not None:
            need(
                sha((folder / P(path).name).read_bytes()) == info["before"],
                "backup integrity",
            )
    for path, info in t["files"].items():
        p = P(path)
        if info["before"] is None:
            need(p == REG, "unexpected file")
            if p.exists():
                p.unlink()
                syncdir(D)
            continue
        data = (folder / p.name).read_bytes()
        need(sha(data) == info["before"], "backup integrity")
        if not p.exists() or p.read_bytes() != data:
            put(p, data, info["mode"])
    finish(t, "rolled-back")
    print("restored", t["id"])


def verify(t):
    for path, m in t["files"].items():
        need(sha(P(path).read_bytes()) == m["after"], "changed " + path)
    check_files(read(REG))
    need(kernel() == t["kernel"], "kernel changed")


def stage():
    need(not PEND.exists(), "already pending")
    need(not REG.exists(), "already separated")
    need(
        cmd("systemctl", "is-active", "storozh-trust.timer").strip() == b"active",
        "no timer",
    )
    need(
        cmd("systemctl", "is-enabled", "storozh-trust.service").strip() == b"enabled",
        "boot recovery",
    )
    policy = read(HOME / "baseline.json")
    nodes = check_policy(policy, policy)
    fixed = set(policy["fixedShield"])
    conf = read(CONF)
    need(set(conf["allow"]) <= nodes | fixed, "unexpected static address")
    need(
        set(SYNC.read_text().split()) == {a + "/32" for a in nodes | fixed},
        "unexpected sync contents",
    )
    need(real_ips() == nodes | fixed, "unexpected kernel contents")
    need(b"split_trust" in CTL.read_bytes(), "install current shield_ctl.py first")
    need(not conf.get("split_trust"), "already managed")
    conf["allow"] = sorted(fixed)
    conf["split_trust"] = True
    parts = {
        CONF: enc(conf),
        SYNC: "".join(a + "/32\n" for a in sorted(nodes)).encode(),
        REG: enc(policy),
    }
    return arm(parts)


def root_owned(path):
    return path.stat().st_uid == 0


def arm(parts):
    need(not PEND.exists(), "already pending")
    name = "txn-" + str(int(time.time())) + "-" + secrets.token_hex(4)
    folder = D / name
    folder.mkdir(mode=0o700)
    syncdir(D)
    t = {"id": name, "files": {}, "kernel": kernel(), "boot": BOOT.read_text()}
    for p, b in parts.items():
        m = {"before": None, "after": sha(b)}
        if p.exists():
            need(p.is_file() and not p.is_symlink() and root_owned(p), "file")
            data = p.read_bytes()
            put(folder / p.name, data, 0o600)
            m.update(before=sha(data), mode=stat.S_IMODE(p.stat().st_mode))
            need(sha((folder / p.name).read_bytes()) == m["before"], "copy")
        t["files"][str(p)] = m
    for k in t["kernel"]:
        put(folder / k, live(k))
    t["until"] = seconds() + 180
    put(folder / "manifest.json", enc(t))
    put(PEND, enc(t))
    try:
        log("armed " + name)
        for p, b in parts.items():
            put(p, b)
        verify(t)
    except BaseException:
        restore(t)
        raise
    print(name)


def main(args):
    import fcntl

    os.umask(0o077)
    with LOCK.open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        op = args[0]
        if op == "stage":
            return stage()
        if op == "revert":
            need(
                not PEND.exists() and re.fullmatch(r"txn-[0-9]+-[a-f0-9]{8}", args[1]),
                "bad transaction",
            )
            t = read(D / args[1] / "manifest.json")
            need(t["id"] == args[1], "manifest")
            verify(t)
            put(PEND, enc(dict(t, until=0)))
            return restore(t)
        if op == "status":
            if REG.exists():
                check_files(read(REG))
            print(
                "split" if REG.exists() else "legacy",
                read(PEND)["id"] if PEND.exists() else "idle",
            )
            return
        if not PEND.exists():
            need(op == "expire", "nothing pending")
            return
        t = read(PEND)
        if op == "expire":
            if expired(t):
                restore(t)
            return
        need(len(args) == 2 and t["id"] == args[1], "transaction mismatch")
        if op == "undo":
            return restore(t)
        need(op == "confirm", "command")
        if expired(t):
            restore(t)
            raise RuntimeError("expired")
        verify(t)
        need(not expired(t), "expired")
        finish(t, "confirmed")
        print("confirmed", t["id"])


if __name__ == "__main__":
    main(sys.argv[1:])
