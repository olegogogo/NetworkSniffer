import json
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen
from http.server import ThreadingHTTPServer

from app import HOSTS, RETENTION, Store, handler_for, parse_ping, probe


def output(sent=5, received=5, avg=12):
    return (f'{sent} packets transmitted, {received} received, 0% packet loss, time 4000ms\n'
            + (f'rtt min/avg/max/mdev = 10.000/{avg:.3f}/20.000/1.000 ms\n' if received else ''))


class PingTests(unittest.TestCase):
    def test_success_partial_and_down(self):
        for received, state, loss in [(5, 'up', 0), (3, 'partial', 40), (0, 'down', 100)]:
            with self.subTest(state=state):
                result = parse_ping(HOSTS[0], output(received=received), 0 if received else 1)
                self.assertEqual(result['state'], state)
                self.assertEqual(result['loss'], loss)
                self.assertEqual(result['rtt_avg'], 12 if received else None)

    def test_dns_and_command_error(self):
        r = parse_ping('google.com', 'ping: google.com: Temporary failure in name resolution', 2)
        self.assertEqual(r['state'], 'dns_error')
        self.assertIsNone(r['loss'])
        self.assertEqual(parse_ping(HOSTS[0], 'Operation not permitted', 2)['state'], 'error')
        with patch('app.subprocess.run', side_effect=FileNotFoundError(2, 'missing')):
            self.assertEqual(probe(HOSTS[0])['state'], 'error')

    def test_timeout_preserves_known_counts(self):
        with patch('app.subprocess.run', side_effect=subprocess.TimeoutExpired('ping', 15, output(3, 1).encode())):
            r = probe(HOSTS[0])
        self.assertEqual(r['state'], 'timeout')
        self.assertEqual(r['sent'], 3)
        self.assertEqual(r['received'], 1)
        with patch('app.subprocess.run', side_effect=subprocess.TimeoutExpired('ping', 15)):
            self.assertIsNone(probe(HOSTS[0])['loss'])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'test.sqlite3'
        self.store = Store(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_persistence_cleanup_and_latest(self):
        self.assertIsNone(self.store.latest()[HOSTS[0]])
        self.store.save(parse_ping(HOSTS[0], output(), 0))
        self.store.save(parse_ping(HOSTS[1], output(), 0, time.time() - RETENTION - 1))
        reopened = Store(self.path)
        self.assertEqual(reopened.latest()[HOSTS[0]]['state'], 'up')
        self.assertIsNone(reopened.latest()[HOSTS[1]])

    def test_packet_weighted_aggregation(self):
        stamp = int(time.time() / 3600) * 3600 + 1
        self.store.save(parse_ping(HOSTS[0], output(5, 5, 10), 0, stamp))
        self.store.save(parse_ping(HOSTS[0], output(1, 0), 1, stamp + 1))
        self.store.save(parse_ping(HOSTS[0], '', 2, stamp + 2))
        points = self.store.history(720)['series'][HOSTS[0]]
        self.assertEqual(len(points), 1)
        self.assertAlmostEqual(points[0]['loss'], 100/6)
        self.assertEqual(points[0]['rtt_avg'], 10)
        self.assertEqual(points[0]['errors'], 1)

    def test_http_contract(self):
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler_for(self.store))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        root = f'http://127.0.0.1:{server.server_port}'
        try:
            with urlopen(root + '/api/status') as r:
                self.assertEqual(set(json.load(r)['hosts']), set(HOSTS))
            with urlopen(root + '/api/history?hours=24') as r:
                self.assertEqual(json.load(r)['hours'], 24)
            for path, code in [('/api/history?hours=0', 400), ('/api/history?hours=nan', 400), ('/../app.py', 404)]:
                with self.assertRaises(HTTPError) as raised:
                    urlopen(root + path)
                self.assertEqual(raised.exception.code, code)
            for path in ['/', '/app.js', '/style.css']:
                with urlopen(root + path) as r:
                    self.assertEqual(r.status, 200)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    unittest.main()
