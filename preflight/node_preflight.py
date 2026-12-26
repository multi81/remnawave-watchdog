"""Read-only assessment for new Ubuntu nodes. No installation or service changes."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
QGA = "/usr/sbin/qemu-ga"
UNIT = "qemu-guest-agent.service"
MIB = 1024**2
RULES = ("guest-exec", "guest-exec-status", "guest-file-open", "guest-file-close",
         "guest-file-read", "guest-file-write", "guest-file-seek", "guest-file-flush",
         "guest-ssh-get-authorized-keys", "guest-ssh-add-authorized-keys",
         "guest-ssh-remove-authorized-keys")
FLAG = "--block-rpcs=" + ",".join(RULES)
DISK = re.compile(r"\b(?:df|lsblk|blkid|iostat|findmnt|smartctl|fdisk|statvfs)\b|/dev/disk/|/proc/diskstats", re.I)


def check_templates():
    expected = {"10-block-rpcs.conf": "[Service]\nExecStart=\nExecStart=-" + QGA + " " + FLAG,
                "99-storozh-retention.conf": "[Journal]\nSystemMaxUse=320M"}
    for filename, body in expected.items():
        if (HERE / filename).read_bytes() != (body + "\n").encode():
            raise ValueError("Шаблон изменён или содержит CRLF: " + filename)


def journal_plan(total, free, used, limit, fresh):
    if limit == "320M":
        return "ALREADY_320"
    if limit != "200M" and not (fresh and limit is None and used <= 200):
        return "KEEP_CURRENT"
    # Keep both the absolute and percentage reserves after growth plus 40 MiB.
    reserve = max(160, 320 - used + 40)
    remaining = free - reserve
    if remaining < 2048 or remaining * 5 < total:
        return "KEEP_LOW_SPACE"
    return "PROPOSE_320"


def agent_plan(state, compatible, history_hits, dependency):
    if state == "absent":
        return "NOT_INSTALLED"
    if state == "restricted":
        return "CHECK_DEPENDENCY" if dependency == "yes" else "ALREADY_RESTRICTED"
    if history_hits or dependency == "yes":
        return "KEEP_DIAGNOSTICS"
    if state != "stock" or not compatible:
        return "REVIEW_CONFIGURATION"
    if dependency != "no":
        return "CHECK_DEPENDENCY"
    return "PROPOSE_11"


def read(*args):
    return subprocess.run(args, timeout=30, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, errors="replace",
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).stdout.strip()


def inspect_journal(fresh):
    folder = Path("/var/log/journal")
    if not folder.is_dir():
        return {"decision": "REVIEW_STORAGE"}
    cfg = read("systemd-analyze", "cat-config", "systemd/journald.conf")
    values = {}
    for line in cfg.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in ("SystemMaxUse", "Storage", "MaxRetentionSec"):
            values[key.strip()] = value.strip()
    if values.get("Storage", "auto") not in ("auto", "persistent"):
        return {"decision": "REVIEW_STORAGE"}
    disk = shutil.disk_usage(folder)
    total = (disk.total + MIB - 1) // MIB
    free = disk.free // MIB
    used = int(read("du", "-sm", str(folder)).split()[0])
    limit = values.get("SystemMaxUse")
    return {"decision": journal_plan(total, free, used, limit, fresh),
            "free_MiB": free, "total_MiB": total, "used_MiB": used, "settings": values}


def inspect_agent(dependency):
    def prop(key):
        return read("systemctl", "show", UNIT, "-p", key, "--value")
    if prop("LoadState") == "not-found" and not Path(QGA).exists():
        return {"decision": "NOT_INSTALLED"}
    if prop("ActiveState") != "active" or not Path(QGA).is_file():
        return {"decision": "REVIEW_CONFIGURATION"}
    pid = int(prop("MainPID"))
    proc = Path("/proc") / str(pid)
    if pid < 2 or not (proc / "exe").samefile(QGA):
        return {"decision": "REVIEW_CONFIGURATION"}
    args = (proc / "cmdline").read_bytes().rstrip(b"\0").decode().split("\0")
    state = "custom"
    expected = "/etc/systemd/system/" + UNIT + ".d/10-block-rpcs.conf"
    if args == [QGA, FLAG] and prop("DropInPaths") == expected:
        if Path(expected).read_bytes() == (HERE / "10-block-rpcs.conf").read_bytes():
            state = "restricted"
    elif args == [QGA] and not prop("DropInPaths"):
        starts = [s for s in read("systemctl", "cat", UNIT).splitlines() if s.startswith("ExecStart=")]
        if starts == ["ExecStart=-" + QGA] and not Path("/etc/qemu/qemu-ga.conf").exists():
            state = "stock"
    # Do not execute the agent or shell commands found in its journal.
    recent = read("journalctl", "--no-pager", "-q", "--all", "-t", "qemu-ga",
                  "-o", "json", "--output-fields=MESSAGE", "-n", "2000")
    calls = hits = 0
    for line in recent.splitlines():
        msg = json.loads(line).get("MESSAGE", "")
        if isinstance(msg, list):
            msg = bytes(msg).decode("utf-8", "replace")
        if isinstance(msg, str) and "guest-exec called" in msg:
            calls += 1
            hits += int(bool(DISK.search(msg)))
    if int(prop("MainPID")) != pid:
        raise ValueError("Agent changed during inspection")
    return {"decision": agent_plan(state, state == "stock", hits, dependency),
            "profile": state, "exec_count": calls, "disk_candidates": hits}


def main():
    parser = argparse.ArgumentParser(description="Аудит новой ноды, только чтение")
    parser.add_argument("--fresh", action="store_true", help="Новая машина без настроенного лимита")
    parser.add_argument("--exec-required", choices=["unknown", "yes", "no"], default="unknown",
                        help="Зависят ли нужные функции провайдера от guest-exec")
    if (HERE / "profiles.py").is_file():
        sys.path.insert(0, str(HERE))
        import profiles
        parser.add_argument("--profile", choices=profiles.ROLES,
                            help="Роль сервера для подбора профиля без установки")
    args = parser.parse_args()
    check_templates()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("Нужен Linux и root для чтения полных журналов")
    report = {}
    for name, fn, value in (("journal", inspect_journal, args.fresh),
                            ("qga", inspect_agent, args.exec_required)):
        try:
            report[name] = fn(value)
        except (OSError, ValueError, subprocess.SubprocessError, IndexError, TypeError):
            report[name] = {"decision": "READ_ERROR"}
    if getattr(args, "profile", None):
        try:
            report["profile"] = profiles.assess(args.profile, profiles.collect(read))
        except (OSError, ValueError, subprocess.SubprocessError, IndexError, TypeError, KeyError):
            report["profile"] = {"decision": "READ_ERROR"}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 2 if any(v["decision"] == "READ_ERROR" for v in report.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
