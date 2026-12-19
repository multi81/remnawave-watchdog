import concurrent.futures
import os
import socket
import ssl
import tempfile
from pathlib import Path

os.umask(0o077)
from address import proof as p
from address.identity import make_cert

with tempfile.TemporaryDirectory() as td:
    conf = Path(td) / "openssl.cnf"
    conf.write_text("[req]\ndistinguished_name=dn\n[dn]\n")
    os.environ["OPENSSL_CONF"] = str(conf)

    def identity(tag):
        d = Path(td) / tag
        d.mkdir()
        make_cert(d, tag)
        return d / "identity.pem", d / "identity.key"

    srv = identity("monitor")
    valid = identity("alpha")
    foreign = identity("other")
    server = p.ctx(True, *srv, [valid[0]])
    pin = p.pin(srv[0])
    client = p.ctx(False, *valid, [srv[0]])

    def trial(c, kind):
        with (
            socket.create_server(("127.0.0.1", 0)) as ls,
            concurrent.futures.ThreadPoolExecutor(1) as pool,
        ):
            ls.settimeout(4)

            def accept():
                try:
                    sock, _ = ls.accept()
                    with sock:
                        sock.settimeout(3)
                        with server.wrap_socket(sock, server_side=True) as tls:
                            tag, record = p.prove(tls, {p.pin(valid[0]): "alpha"})
                            tls.sendall(b"OK")
                            return tag == "alpha"
                except (ValueError, OSError, KeyError):
                    return False

            task = pool.submit(accept)
            try:
                if kind in ("replay", "wrong-ip"):
                    with (
                        socket.create_connection(ls.getsockname(), timeout=3) as sock,
                        c.wrap_socket(
                            sock, server_hostname="monitor.storozh.invalid"
                        ) as tls,
                    ):
                        nonce = p.exact(tls, 32)
                        tls.sendall(
                            (bytes(32) if kind == "replay" else nonce)
                            + socket.inet_aton(
                                "127.0.0.2" if kind == "wrong-ip" else "127.0.0.1"
                            )
                        )
                        tls.recv(2)
                else:
                    p.client(
                        c, pin if kind != "bad-server" else "wrong", *ls.getsockname()
                    )
            except (ValueError, OSError):
                pass
            result = task.result()
            print(kind, result)
            assert result == (kind == "valid")

    empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    empty.load_verify_locations(cafile=str(srv[0]))
    empty.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    for kind, c in [
        ("valid", client),
        ("absent", empty),
        ("foreign", p.ctx(False, *foreign, [srv[0]])),
        ("replay", client),
        ("wrong-ip", client),
        ("bad-server", client),
    ]:
        trial(c, kind)
