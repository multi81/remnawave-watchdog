import json
import subprocess
import time
from unittest.mock import patch

from address import dnswatch as g

P = {
    n: dict(name=n, tag=n, base="8.8.8." + str(i), port=22, mode="auto")
    for i, n in enumerate(["alpha", "beta", "gamma"], 1)
}
H = {n: dict(host=p["base"]) for n, p in P.items()}


def trial(a, verify=True):
    st = {}
    for t in (1, 100, 301):
        g.decide(P, H, st, a, t, lambda p, ip: verify)
        if t < 150:
            assert not st["routes"]
    return st


a = {"alpha": "1.1.1.1"}
assert trial(a)["routes"] == a
assert not trial(a, False)["routes"]
for ip in [
    "::1",
    "127.0.0.1",
    "169.254.169.254",
    "10.0.0.1",
    "224.0.0.1",
    "8.8.8.2",
    None,
]:
    assert not trial({"alpha": ip})["routes"]
assert not trial(dict(a, beta="1.1.1.1"))["routes"]
s = trial(dict(a, beta="1.1.1.2", gamma="1.1.1.3"))
assert s["locked"] and not s["routes"]
g.decide(P, H, s, a, 800, lambda *x: True)
assert s["locked"] and not s["routes"]
P["alpha"]["mode"] = "notify"
assert not trial(a)["routes"]
P["alpha"]["mode"] = "auto"
with patch.object(g, "query", side_effect=["1.1.1.1", "8.8.8.8"]):
    assert not g.lookup("node.example.org")
with patch.object(
    g.subprocess, "run", side_effect=subprocess.CalledProcessError(255, "ssh")
) as run:
    assert not g.check(P["alpha"], "1.1.1.1", "key")
    args = run.call_args.args[0]
    for opt in (
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "HostKeyAlias=node-alpha",
        "GlobalKnownHostsFile=/dev/null",
    ):
        assert opt in args
with patch.object(g.subprocess, "run") as run:
    run.return_value.stdout = json.dumps({"samples": [{"ts": time.time() - 3600}]})
    assert not g.check(P["alpha"], "1.1.1.1", "key")
    run.return_value.stdout = json.dumps({"samples": [{"ts": time.time()}]})
    assert g.check(P["alpha"], "1.1.1.1", "key")
print("OK")
