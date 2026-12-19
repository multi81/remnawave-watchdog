"""Generate one local identity. Existing credentials must never be replaced."""

import os
import re
import subprocess as s
import sys
from pathlib import Path


def make_cert(path, tag):
    name = (
        "monitor.storozh.invalid"
        if tag == "monitor"
        else tag.lower() + ".storozh.invalid"
    )
    role = "serverAuth" if tag == "monitor" else "clientAuth"
    if any(
        (path / name).exists() or (path / name).is_symlink()
        for name in ("identity.key", "identity.pem")
    ):
        raise FileExistsError("identity already exists")
    s.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-subj",
            "/CN=" + name,
            "-addext",
            "subjectAltName=DNS:" + name,
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=" + role,
            "-keyout",
            str(path / "identity.key"),
            "-out",
            str(path / "identity.pem"),
        ],
        check=True,
        capture_output=True,
    )
    (path / "identity.key").chmod(0o600)
    (path / "identity.pem").chmod(0o644)


if __name__ == "__main__":
    os.umask(0o077)
    tag = sys.argv[1]
    if not re.fullmatch("[a-z][a-z0-9_-]{0,40}", tag):
        raise SystemExit("invalid tag")
    path = Path("/etc/storozh-proof")
    make_cert(path, tag)
    s.run(
        [
            "openssl",
            "x509",
            "-in",
            str(path / "identity.pem"),
            "-noout",
            "-fingerprint",
            "-sha256",
            "-dates",
        ],
        check=True,
    )
