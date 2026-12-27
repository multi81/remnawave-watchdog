import base64
import json
import unittest
from unittest.mock import patch, Mock
import qga_events as q


class Events(unittest.TestCase):
    def test_guest_calls(self):
        for cmd, expected in [('uptime','probe_sys'), ('ip addr del x','net_drop'),
                              ('ip addr add x && ip route replace default via y','net_set'),
                              ('apt upgrade','package'), ('systemctl reload x','svc_change'),
                              ('pgrep xray','vpn_probe'), ('echo abc','exec'),
                              ('uptime && cat /etc/shadow','secrets')]:
            self.assertEqual(q.classify('guest-exec called: '+cmd), expected)
        self.assertEqual(q.classify('info: guest-shutdown called, mode: powerdown'), 'shutdown')
        self.assertIsNone(q.classify('other'))

    def test_decoding(self):
        command = 'find wallet.dat; pgrep xray reality'
        for i in range(2):
            command = 'echo '+base64.b64encode(command.encode()).decode()+' | base64 -d'
        self.assertEqual(q.classify('guest-exec called: '+command), 'secrets_vpn')
        self.assertEqual(q.classify('guest-exec called: base64 -d %%%'), 'opaque')
        self.assertEqual(q.classify('guest-exec called: '+'x'*70000), 'opaque')

    def test_closed_vocabulary(self):
        row = dict(SYSLOG_IDENTIFIER='qemu-ga', MESSAGE='guest-exec called: cat /etc/shadow private-example',
                   __REALTIME_TIMESTAMP='10000000000')
        events = list(q.extract([json.dumps(row), 'bad', json.dumps(dict(row, SYSLOG_IDENTIFIER='other'))]))
        self.assertEqual(events, [[10000, 'secrets']])
        text = q.render('node', events*2, 10010)
        self.assertIn('×2', text[0])
        self.assertNotIn('private-example', str(text))
        self.assertRaises(ValueError, q.render, 'node', [[10000, 'private-example']], 10010)
        self.assertRaises(ValueError, q.render, 'node', events*26, 10010)
        self.assertRaises(ValueError, q.render, 'node', events, 200000)

    def test_card(self):
        api, cards = Mock(), Mock()
        with patch.dict('sys.modules', {'probe': api, 'tg_reports': cards}), patch.object(q.time, 'time', return_value=10001):
            cards.card.return_value = 'ok'
            q.send('node', [[10000, 'net']], [[9999, 'shutdown']])
            self.assertEqual(len(cards.card.call_args.args[2]), 2)
            api.tg_send.assert_not_called()
            cards.card.return_value = None
            q.send('node', [[10000, 'net']])
            api.tg_send.assert_called_once()


if __name__ == '__main__':
    unittest.main()
