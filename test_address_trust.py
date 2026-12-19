"""Exercise the split and timeout on a disposable filesystem, without privileges."""

import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import shield_ctl as shield
from address import trust as t


def rejected(fn, *args):
    try:
        fn(*args)
    except (ValueError, RuntimeError):
        return
    raise AssertionError("unexpected approval")


with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    t.HOME = t.D = root
    t.REG = root / "trust.json"
    t.PEND = root / "pending.json"
    t.BOOT = root / "boot"
    t.BOOT.write_text("first")
    t.CTL = root / "control"
    t.CTL.write_text("split_trust")
    t.CONF = root / "config.json"
    t.SYNC = root / "allow-sync.txt"
    t.LOCK = root / "lock"
    t.root_owned = lambda path: path.parent == root
    if os.name == "nt":
        t.syncdir = lambda path: None
        t.seconds = lambda: 100
        os.fchmod = lambda fd, mode: None
    initial = ["1.1.1.1", "8.8.8.8"]
    cfg = {"allow": initial, "gate_extra": []}
    policy = {"fixedShield": initial[:1], "nodes": {"alpha": initial[1]}}
    t.CONF.write_bytes(t.enc(cfg))
    t.SYNC.write_bytes(b"1.1.1.1/32\n8.8.8.8/32\n")
    t.put(root / "baseline.json", t.enc(policy))
    t.live = lambda k: b"1.1.1.1, 8.8.8.8"
    t.cmd = lambda *args: b"active" if "is-active" in args else b"enabled"

    def action(*args):
        if os.name == "nt":
            with patch.dict(
                "sys.modules",
                {
                    "fcntl": type(
                        "Lock", (), {"flock": lambda *args: None, "LOCK_EX": 0}
                    )
                },
            ):
                t.main(args)
        else:
            t.main(args)

    before = [p.read_bytes() for p in (t.CONF, t.SYNC)]
    rejected(t.check_policy, dict(policy, fixedShield=[]), policy)
    rejected(t.check_policy, dict(policy, nodes={"alpha": "1.1.1.1"}), policy)
    with patch.object(t, "real_ips", return_value=set()):
        rejected(action, "stage")
    assert not t.PEND.exists()
    action("stage")
    tx = t.read(t.PEND)
    t.verify(tx)
    rejected(action, "confirm", "wrong")
    rejected(action, "stage")
    action("expire")
    assert t.PEND.exists()
    with patch.object(t, "seconds", return_value=tx["until"] + 1):
        action("expire")
    assert not t.PEND.exists() and not t.REG.exists()
    assert before == [p.read_bytes() for p in (t.CONF, t.SYNC)]
    action("stage")
    t.BOOT.write_text("second")
    action("expire")
    assert not t.REG.exists()
    action("stage")
    key = t.read(t.PEND)["id"]
    action("confirm", key)
    assert t.REG.exists() and not t.PEND.exists()
    with (
        patch.object(
            shield,
            "cfg",
            return_value=dict(t.read(t.CONF), allow_sync=t.SYNC.read_text().split()),
        ),
        patch.object(shield, "table_state", return_value=True),
        patch.object(shield, "nft", side_effect=AssertionError),
    ):
        call = lambda text: shield.dispatch(["allow-sync"], {}, {}, text)
        assert call("1.1.1.1\n8.8.8.8")["unchanged"]
        for v in ("1.1.1.1", "0.0.0.0/0", "8.8.8.8\n1.1.1.1\n9.9.9.9", ""):
            rejected(call, v)
    action("revert", key)
    assert before == [p.read_bytes() for p in (t.CONF, t.SYNC)]
print("split, confirmation, timeout, reboot and revert OK")
