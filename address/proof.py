"""Direct outbound node identity check. Observation only."""

import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

BASE = Path("/etc/storozh-proof")


def endpoint():
    cfg = json.loads((BASE / "endpoint.json").read_text())
    return str(ipaddress.IPv4Address(cfg["address"])), int(cfg["port"])


def valid_tag(tag):
    return (
        isinstance(tag, str)
        and tag != "monitor"
        and re.fullmatch("[a-z][a-z0-9_-]{0,40}", tag)
    )


def check(ok):
    if not ok:
        raise ValueError("invalid proof")


def cert_id(cert):
    return hashlib.sha256(cert).hexdigest()


def pin(path):
    return cert_id(ssl.PEM_cert_to_DER_cert(path.read_text()))


def ctx(server, cert, key, trust):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.verify_mode = ssl.CERT_REQUIRED
    c.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    if server:
        c.num_tickets = 0
    c.load_cert_chain(cert, key)
    if trust:
        c.load_verify_locations(cadata="\n".join(x.read_text() for x in trust))
    return c


def credentials():
    return BASE / "identity.pem", Path(
        os.environ["CREDENTIALS_DIRECTORY"]
    ) / "identity.key"


def exact(s, n):
    data = b""
    while len(data) < n:
        b = s.recv(n - len(data))
        check(b)
        data += b
    return data


def client(c, fp, target, port):
    with socket.create_connection((target, port), timeout=7) as sock:
        with c.wrap_socket(sock, server_hostname="monitor.storozh.invalid") as tls:
            check(cert_id(tls.getpeercert(binary_form=True)) == fp)
            challenge = exact(tls, 32)
            local = socket.inet_aton(tls.getsockname()[0])
            tls.sendall(challenge + local)
            check(exact(tls, 2) == b"OK")


def prove(s, peers):
    fp = cert_id(s.getpeercert(binary_form=True))
    tag = peers[fp]
    check(valid_tag(tag) and not s.session_reused)
    nonce = secrets.token_bytes(32)
    s.sendall(nonce)
    check(secrets.compare_digest(exact(s, 32), nonce))
    source = s.getpeername()[0]
    check(source == socket.inet_ntoa(exact(s, 4)))
    return tag, dict(peer=source, at=int(time.time()), fp=fp, protocol=s.version())


def server():
    db = Path(os.environ["STATE_DIRECTORY"])
    pins = BASE / "peers"
    slots = threading.BoundedSemaphore(6)
    write = threading.Lock()

    def process(raw):
        try:
            with raw:
                raw.settimeout(4)
                paths = [f for f in pins.glob("*.pem") if valid_tag(f.stem)]
                peers = {pin(p): p.stem for p in paths}
                check(len(peers) == len(paths))
                context = ctx(True, *credentials(), paths)
                with context.wrap_socket(raw, server_side=True) as tls:
                    tag, record = prove(tls, peers)
                    check(ipaddress.ip_address(record["peer"]).is_global)
                    with write:
                        tmp = db / (tag + ".tmp")
                        tmp.write_text(json.dumps(record))
                        tmp.replace(db / (tag + ".json"))
                    tls.sendall(b"OK")
        except (OSError, ValueError, KeyError):
            pass
        finally:
            slots.release()

    with (
        socket.create_server(endpoint(), backlog=16) as listener,
        concurrent.futures.ThreadPoolExecutor(6) as pool,
    ):
        while True:
            raw, _ = listener.accept()
            if slots.acquire(False):
                pool.submit(process, raw)
            else:
                raw.close()


def summary():
    # Read-only comparison. Never feed an observed address into the firewall.
    read = lambda p: json.loads(Path(p).read_bytes())
    state = read("/var/lib/storozh-ip/state.json")
    policy = read("/etc/storozh-ip/policy.json")
    registry = Path("/var/lib/storozh-trust/trust.json")
    conf = read(registry) if registry.exists() else None
    now = int(time.time())
    for d, entry in policy.items():
        tag = entry["tag"]
        if not valid_tag(tag) or entry["mode"] != "auto":
            continue
        last = state["answers"].get(d)
        route = state["routes"].get(d, policy[d]["base"])
        status = "missing"
        age = None
        ip = None
        try:
            r = read("/var/lib/storozh-proof/" + tag + ".json")
            age = now - int(r["at"])
            ip = str(ipaddress.IPv4Address(r["peer"]))
            if not 0 <= age < 720 or not 0 <= now - state["last_run"] < 720:
                status = "stale"
            elif (
                pin(BASE / "peers" / (tag + ".pem")) != r["fp"]
                or r["protocol"] != "TLSv1.3"
            ):
                status = "identity mismatch"
            elif (
                state.get("locked")
                or d in state.get("pending", {})
                or d in state.get("warnings", {})
            ):
                status = "hold"
            elif not last or ip != last or ip != route:
                status = "mismatch"
            elif conf and ip != conf["nodes"].get(tag):
                status = "review address"
            else:
                status = "matched"
        except (OSError, KeyError, ValueError, TypeError):
            pass
        yield tag, status, age, ip


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "listen":
        server()
    elif mode == "send":
        peer = BASE / "monitor.pem"
        client(ctx(False, *credentials(), [peer]), pin(peer), *endpoint())
        print("mTLS callback OK")
    elif mode == "report":
        for row in summary():
            print(*row)
    else:
        sys.exit(2)
