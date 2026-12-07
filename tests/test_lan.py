from http.server import ThreadingHTTPServer
from ipaddress import IPv4Interface
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request

from app import HOSTS, Store, handler_for, parse_ping
from lan import LanPeers, PROTOCOL, vpn_interface


class LanTests(unittest.TestCase):
    def test_wireguard_route_selects_vpn_address_with_shared_subnet(self):
        route = [{'dev': 'wg0', 'prefsrc': '10.69.0.105'}]
        with patch('lan.ip_info', side_effect=[route, [{'linkinfo': {'info_kind': 'wireguard'}}]]):
            self.assertEqual(vpn_interface(), (IPv4Interface('10.69.0.105/24'), 'wg0'))
        with patch('lan.ip_info', side_effect=[route, [{'linkinfo': {'info_kind': 'veth'}}]]):
            self.assertIsNone(vpn_interface())

    def test_vpn_replies_to_discovered_peer_only_over_wireguard(self):
        peers = LanPeers(IPv4Interface('10.69.0.105/24'), vpn_device='wg0',
                         seeds=('10.69.0.1', '10.69.0.105'))
        peers.receive(json.dumps(dict(protocol=PROTOCOL, name='remote')).encode(), '10.69.0.106')
        def route_for(_route, _get, address, _from, _source):
            return [{'dev': 'wg0' if address == '10.69.0.106' else 'eth0'}]
        with patch('lan.ip_info', side_effect=route_for) as routes:
            self.assertEqual(peers.announcement_targets(), ['10.69.0.106'])
        checked = {call.args[2] for call in routes.call_args_list}
        self.assertEqual(checked, {'10.69.0.1', '10.69.0.106'})

    def test_sweep_announces_to_whole_vpn_subnet_without_fixed_addresses(self):
        peers = LanPeers(IPv4Interface('10.69.0.105/24'), vpn_device='wg0')
        def route_for(_route, _get, address, _from, _source):
            return [{'dev': 'eth0' if address == '10.69.0.7' else 'wg0'}]
        with patch('lan.ip_info', side_effect=route_for) as routes:
            self.assertEqual(peers.announcement_targets(), [])
            targets = peers.announcement_targets(sweep=True)
            self.assertEqual(len(targets), 252)  # 254 hosts minus itself and the non-VPN route
            self.assertNotIn('10.69.0.105', targets)
            self.assertNotIn('10.69.0.7', targets)
            self.assertEqual(targets[:2], ['10.69.0.1', '10.69.0.2'])
            lookups = routes.call_count
            peers.announcement_targets(sweep=True)
            self.assertEqual(routes.call_count, lookups)  # route checks are cached

    def test_hint_names_vpn_interface_for_firewall(self):
        peers = LanPeers(IPv4Interface('10.69.0.105/24'), vpn_device='wg0')
        self.assertIn('sudo ufw allow in on wg0 to any port 8766', peers.alone_hint())

    def test_discovery_ignores_invalid_and_expires_old_peers(self):
        peers = LanPeers(IPv4Interface('192.168.10.2/24'))
        announcement = json.dumps({'protocol': PROTOCOL, 'name': 'workstation'}).encode()
        peers.receive(announcement, '192.168.10.2')
        peers.receive(announcement, '192.168.11.3')
        peers.receive(b'[]', '192.168.10.3')
        self.assertEqual(peers.list(), [])
        with patch('lan.time.monotonic', return_value=100):
            peers.receive(announcement, '192.168.10.3')
            self.assertEqual(peers.list(), [{'id': '192.168.10.3', 'name': 'workstation'}])
        with patch('lan.time.monotonic', return_value=121):
            self.assertEqual(peers.list(), [])

    def test_selected_peer_returns_its_data_and_exposes_only_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            local, remote = (Store(Path(directory) / f'{name}.db') for name in ('local', 'remote'))
            remote.save(parse_ping(HOSTS[0], '5 packets transmitted, 0 received', 1, time.time()))
            reader = LanPeers(IPv4Interface('127.0.0.2/24'))
            publisher = LanPeers(IPv4Interface('127.0.0.3/24'))
            reader.receive(json.dumps(dict(protocol=PROTOCOL, name='remote')).encode(), publisher.address)
            shared = ThreadingHTTPServer((publisher.address, 0), handler_for(remote, peers=publisher, shared=True))
            panel = ThreadingHTTPServer(('127.0.0.1', 0), handler_for(local, peers=reader))
            servers = (shared, panel)
            for server in servers:
                threading.Thread(target=server.serve_forever, daemon=True).start()
            opener = build_opener(ProxyHandler({}))
            url = f'http://127.0.0.1:{panel.server_port}'
            try:
                with patch('app.LAN_PORT', shared.server_port), patch('lan.PORT', shared.server_port):
                    with opener.open(url + '/api/peer-measurements?peer=127.0.0.3&hours=1', timeout=3) as response:
                        data = json.load(response)
                    self.assertEqual(data['status']['hosts'][HOSTS[0]]['loss'], 100)
                    self.assertEqual(data['history']['series'][HOSTS[0]][0]['sent'], 5)
                    self.assertIsNone(local.latest()[HOSTS[0]])
                    for request in (
                        url + '/api/peer-measurements?peer=127.0.0.4',
                        f'http://127.0.0.3:{shared.server_port}/',
                        Request(f'http://127.0.0.3:{shared.server_port}/api/settings', data=b'{}'),
                    ):
                        with self.assertRaises(HTTPError) as raised:
                            opener.open(request, timeout=3)
                        self.assertEqual(raised.exception.code, 404)
            finally:
                for server in servers:
                    server.shutdown()
                    server.server_close()
