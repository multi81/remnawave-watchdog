import ipaddress
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import threats
import isolation as iso


def profile(*rules):
    return {"outbounds": [{"tag": "SECRET", "protocol": "blackhole"},
                          {"tag": "pass", "protocol": "freedom"}], "routing": {"rules": list(rules)}}


def deny(**kw):
    return dict(outboundTag="SECRET", ip=["geoip:private"], **kw)


class TestIsolation(unittest.TestCase):
    def test_base(self):
        self.assertEqual(iso.classify(profile(deny()))["private"], "declared")
        self.assertEqual(iso.classify(profile())["private"], "missing")

    def test_order(self):
        direct = dict(outboundTag="pass", inboundTag=["hidden"])
        self.assertEqual(iso.classify(profile(direct, deny()))["private"], "review")
        self.assertEqual(iso.classify(profile(deny(), direct))["private"], "declared")
        self.assertEqual(iso.classify(profile(deny(port=53), deny()))["private"], "declared")

    def test_wrong_protocol(self):
        x = profile(deny())
        x["outbounds"][0]["protocol"] = "freedom"
        self.assertEqual(iso.classify(x)["private"], "missing")

    def test_scoped(self):
        for kw in [dict(user=["secret"]), dict(port="22"), dict(inboundTag=["A"]), dict(network="tcp")]:
            self.assertEqual(iso.classify(profile(deny(**kw)))["private"], "review")

    def test_duplicate(self):
        x = profile()
        x["outbounds"].append(x["outbounds"][0])
        with self.assertRaises(ValueError):
            iso.classify(x)

    def test_services(self):
        service = [(ipaddress.ip_network("192.0.2.1/32"), {22, 23, 80}),
                   (ipaddress.ip_network("2001:db8::/64"), {22})]
        rules = [dict(ip=["192.0.2.0/24"], port="20-23,443", outboundTag="SECRET"),
                 dict(ip=["2001:db8::/48"], outboundTag="SECRET")]
        self.assertEqual(iso.exact_services(profile(*rules), service), dict(pairs=4, mentioned=3))
        self.assertEqual(iso.exact_services(profile(deny()), service)["mentioned"], 0)

    def test_uncertain(self):
        service = [(ipaddress.ip_network("192.0.2.0/24"), {22})]
        for rule in [dict(outboundTag="pass", port=22), dict(outboundTag="SECRET", port="invalid"),
                     dict(outboundTag="SECRET", ip=["192.0.2.1"]), deny(user=["SECRET"])]:
            self.assertEqual(iso.exact_services(profile(rule), service)["mentioned"], 0)

    @patch("socket.socket", side_effect=AssertionError)
    @patch("subprocess.run", side_effect=AssertionError)
    def test_private(self, *_):
        with tempfile.TemporaryDirectory() as path:
            d = Path(path)
            f = d/"routing-profiles.json"
            f.write_text(json.dumps(dict(profiles=[profile(deny()), {"bad": "SECRET"}])))
            before = f.read_bytes()
            data = threats.report(d, time.time())
            self.assertEqual([x["private"] for x in data["isolation"]], ["declared", "unknown"])
            self.assertNotIn("SECRET", json.dumps(data) + str(list(threats.render(data))))
            self.assertEqual(f.read_bytes(), before)

    def test_timeline(self):
        with tempfile.TemporaryDirectory() as path:
            d = Path(path)
            f = d/"access.log"
            now = 1800000000
            with f.open("w") as out:
                for age in [10, 12, 72]:
                    ts = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(now-age))
                    out.write(f"{ts} from 192.0.2.1:1024 accepted tcp:10.1.1.1:80 [IN >> BLOCK] email: 12345\n")
            data = threats.report(d, now, f)
            self.assertEqual([x["policy_denied"] for x in data["rows"][0]["timeline"]], [1, 2])
            self.assertNotIn("10.1.1.1", str(list(threats.render(data))))
            self.assertNotIn("12345", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
