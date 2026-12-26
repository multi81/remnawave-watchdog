"""Local and CI checks. No deployment, network credentials or changes to the checkout."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SECRET = re.compile(
    rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----"
    rb"|(?:gh[pousr]_|github_pat_)[a-zA-Z0-9_]{28,}"
    rb"|\b[0-9]{8,12}:[a-zA-Z0-9_-]{33,}"
    rb"|(?:ssh-ed25519|ssh-rsa) AAAA[A-Za-z0-9+/]{50,}"
    rb"|https?://[^/\s:@]+:[^/\s@]+@"
)
PRIVATE = re.compile(
    r"(?i)(?:^|/)(?:events\.sqlite-(?:wal|shm|journal)|scanners/(?:summary\.json|[^/]+\.list)|\.env(?:\..*)?|id_(?:rsa|ed25519)|[^/]*\.(?:key|pem|p12|pfx|sqlite3?|db|jsonl|zip|log|before)"
    r"|(?:registry[^/]*|ddos|nodes|inventory|policy|ip-state|trust|subscription|channels|tiles|xray|services|sub_status|security|edge-policy|signals|clients|behavior|service-policy|session_metrics|routing-profiles)\.json"
    r"|[^/]*\.pending\.json|[^/]*_state\.json|state\.json|sub\.url|tg\.env|[^/]*_ed25519)$"
)


def prepare(dest):
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT
    ).decode("utf-8").split("\0")
    for name in filter(None, files):
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or ROOT not in path.resolve().parents:
            raise SystemExit("Missing or unsafe file: " + name)
        data = path.read_bytes()
        if (b'"outbounds"' in data and b'"vnext"' in data and data.lstrip().startswith((b"{", b"["))):
            raise SystemExit("Review possible subscription in " + name)
        if PRIVATE.search(name) or SECRET.search(data) or (
            b'"schema_version"' in data and b'"servers"' in data and b'"beacon_host"' in data
            and data.lstrip().startswith(b"{")
        ):
            raise SystemExit("Review possible private material in " + name)
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix in {".py", ".sh", ".sql", ".service", ".timer", ".conf", ".yml"}:
            if os.name == "posix" and b"\r\n" in data:
                raise SystemExit("Expected LF: " + name)
            data = data.replace(b"\r\n", b"\n")
        target.write_bytes(data)
        target.chmod(path.stat().st_mode & 0o777)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        prepare(dest)
        tests = sorted(dest.glob("test_*.py")) + sorted((dest/"preflight").glob("test_*.py"))
        if not tests:
            raise SystemExit("No tests found")
        for file in sorted(dest.rglob("*.sh")):
            subprocess.run(["bash", "-n", file.relative_to(dest).as_posix()], cwd=dest, check=True)
        print("Release file checks and bash syntax OK", flush=True)
        if sys.argv[1:] == ["--files-only"]:
            return
        if sys.argv[1:]:
            raise SystemExit("Only --files-only is supported")
        failures = []
        for test in tests:
            print("Running", test.relative_to(dest), flush=True)
            try:
                result = subprocess.run([sys.executable, "-B", str(test.relative_to(dest))], cwd=dest, timeout=600,
                                        env=dict(os.environ, PYTHONUTF8="1"), capture_output=True)
            except subprocess.TimeoutExpired:
                failures.append(test.name + " (timeout)")
                continue
            if result.returncode:
                failures.append(test.name)
                tail = (result.stdout + result.stderr).decode("utf-8", "replace")[-1200:]
                for line in tail.splitlines():
                    print("  |", line)
        if failures:
            raise SystemExit("Failed: " + ", ".join(failures))
        print("Passed test files:", len(tests))


if __name__ == "__main__":
    main()
