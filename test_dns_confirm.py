import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import dns_confirm as dns

NAME = 'node.example.org'
OLD, NEW = [str(ipaddress.IPv4Address(n)) for n in (134744072, 16843009)]
PIN = {'id': 'a'*32, 'initial': OLD, 'tag': 'node'}
BEFORE = dict(name=NAME, content=OLD, id=PIN['id'], ttl=60, modified='t', proxied=False, version='v')


class Checks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'test.sqlite'
        self.db = dns.connect(self.path)
        self.addCleanup(self.db.close)
        self.cloud = Mock()
        self.cloud.record.return_value = BEFORE
        self.tg = Mock(return_value={'ok': True, 'result': {'message_id': 9, 'chat': {'id': 42, 'type': 'private'}}})
        self.now = 100000
        self.verify = Mock(return_value=True)
        self.ctl = dns.Controller(self.db, self.cloud, 42, self.tg, self.verify, lambda: self.now)
        self.pins = {NAME: PIN}

    def observe(self, target=NEW):
        self.ctl.observe(NAME, PIN, target, self.now)

    def offer(self):
        self.observe()
        self.now += 60
        self.observe()
        data = self.tg.call_args.args[1]['reply_markup']['inline_keyboard'][0][0]['callback_data']
        self.assertLessEqual(len(data), 64)
        return {'id': 'test', 'from': {'id': 42}, 'message': {'message_id': 9, 'chat': {'id': 42, 'type': 'private'}}, 'data': data}

    def decide(self, cq):
        return dns.decide(self.db, cq, 42, self.now)

    def drain(self):
        self.ctl.drain(self.pins)

    def state(self):
        return self.db.execute('SELECT state FROM actions').fetchone()[0]

    def test_stable_silent(self):
        for i in range(10):
            self.observe(OLD)
            self.now += 60
        self.tg.assert_not_called()
        self.cloud.record.assert_not_called()

    def test_two_distinct_samples(self):
        self.observe()
        self.observe()
        self.tg.assert_not_called()
        self.now += 350
        self.observe()
        self.tg.assert_not_called()

    def test_exactly_once(self):
        cq = self.offer()
        self.drain()
        self.cloud.change.assert_not_called()
        dns.callback(cq, '42', self.tg, self.now, self.path)
        self.assertEqual(self.state(), 'approved')
        self.cloud.change.assert_not_called()
        self.drain()
        self.drain()
        self.cloud.change.assert_called_once_with(BEFORE, NEW)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(self.state(), 'done')
        self.assertRaises(ValueError, self.decide, cq)
        self.assertEqual(json.loads(self.db.execute('SELECT before_json FROM actions').fetchone()[0]), BEFORE)

    def test_owner_binding(self):
        cq = self.offer()
        for change in [{'from': {'id': 10}}, {'data': 'cf:yes:'+'b'*32},
                       {'message': dict(cq['message'], forward_origin={})},
                       {'message': dict(cq['message'], message_id=8)},
                       {'message': dict(cq['message'], chat={'id': 42, 'type': 'group'})},
                       {'message': dict(cq['message'], chat={'id': 3, 'type': 'private'})}]:
            self.assertRaises(ValueError, self.decide, dict(cq, **change))
        self.assertEqual(self.state(), 'offered')
        self.cloud.change.assert_not_called()

    def test_decline(self):
        cq = self.offer()
        self.decide(dict(cq, data=cq['data'].replace('yes', 'no')))
        self.assertRaises(ValueError, self.decide, cq)
        self.drain()
        self.assertEqual(self.state(), 'declined')
        self.cloud.change.assert_not_called()

    def test_expired(self):
        cq = self.offer()
        self.now += 900
        self.assertRaises(ValueError, self.decide, cq)
        self.drain()
        self.assertEqual(self.state(), 'expired')

    def test_expiry_during_recheck(self):
        self.decide(self.offer())
        def slow(*args):
            self.now += 901
            return True
        self.verify.side_effect = slow
        self.drain()
        self.cloud.change.assert_not_called()

    def test_changed_version(self):
        self.decide(self.offer())
        self.cloud.record.return_value = dict(BEFORE, version='other')
        self.drain()
        self.cloud.change.assert_not_called()
        self.assertEqual(self.state(), 'cancelled')

    def test_identity_lost(self):
        self.decide(self.offer())
        self.verify.return_value = False
        self.drain()
        self.cloud.change.assert_not_called()

    def test_removed_node(self):
        self.decide(self.offer())
        self.pins.clear()
        self.drain()
        self.cloud.change.assert_not_called()

    def test_already_changed(self):
        self.cloud.record.return_value = dict(BEFORE, content=NEW)
        self.observe()
        self.now += 60
        self.observe()
        self.tg.assert_not_called()

    def test_interrupted(self):
        self.decide(self.offer())
        self.db.execute("UPDATE actions SET state='writing'")
        self.drain()
        self.assertEqual(self.state(), 'unknown')
        self.cloud.change.assert_not_called()

    def test_timeout_no_retry(self):
        self.decide(self.offer())
        self.cloud.change.side_effect = TimeoutError
        self.drain()
        self.drain()
        self.assertEqual(self.state(), 'unknown')
        self.cloud.change.assert_called_once()

    def test_reject_unsafe_ips(self):
        for i in (0, 1, 10 << 24, 127 << 24, 224 << 24, 255 << 24):
            self.assertRaises(ValueError, dns.ipv4, str(ipaddress.IPv4Address(i)))

    def test_evidence(self):
        status = dict(health='ok', ipv4=[NEW], ip_at=self.now)
        pem = dns.ssl.DER_cert_to_PEM_cert(b'test')
        proof = dict(peer=NEW, at=self.now, protocol='TLSv1.3', fp=hashlib.sha256(b'test').hexdigest())
        self.assertEqual(dns.evidence(status, proof, pem, self.now), (NEW, self.now))
        for bad in [dict(peer=OLD), dict(fp='wrong'), dict(at=self.now-421), dict(protocol='http')]:
            self.assertRaises(ValueError, dns.evidence, status, dict(proof, **bad), pem, self.now)
        for bad in [dict(ipv4=[NEW, OLD]), dict(health='error'), dict(ip_at=self.now-241)]:
            self.assertRaises(ValueError, dns.evidence, dict(status, **bad), proof, pem, self.now)

    def test_ambiguous_dns(self):
        api = dns.Cloud('x'*32, 'b'*32)
        row = dict(BEFORE, type='A', modified_on='t')
        for rows in ([row, row], [dict(row, proxied=True)], [dict(row, id='d'*32)],
                     [row, dict(row, type='AAAA')], [row, dict(row, type='CNAME')], []):
            api.request = Mock(return_value=dict(result=rows, result_info=dict(total_count=len(rows))))
            self.assertRaises(ValueError, api.record, NAME, PIN['id'])

    def test_only_content(self):
        api = dns.Cloud('x'*32, 'b'*32)
        after = dict(BEFORE, content=NEW, type='A', modified_on='t2')
        api.request = Mock(side_effect=[dict(result=after), dict(result=[after], result_info=dict(total_count=1))])
        api.change(BEFORE, NEW)
        self.assertEqual(api.request.call_args_list[0].args, (api.path+'/'+PIN['id'], {'content': NEW}))
        self.assertEqual(len(api.request.call_args_list[1].args), 1)


if __name__ == '__main__':
    unittest.main()
