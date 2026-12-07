"""IPv4 LAN discovery and read-only access to peer measurements."""
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address, IPv4Interface
import json
import logging
import math
import socket
import subprocess
import time
from threading import Lock

GROUP = '239.255.81.42'
PORT = 8766
PROTOCOL = 'networksniffer/1'
PERIODS = (1, 24, 168, 720)
MAX_RESPONSE = 2 * 1024 * 1024
ANNOUNCE_SECONDS = 4
SWEEP_SECONDS = 15
ROUTE_TTL = 600
ALONE_WARNING_SECONDS = 60


def valid_number(value):
    return type(value) in (int, float) and abs(value) <= 1e15 and math.isfinite(value)


def valid_timestamp(value):
    return valid_number(value) and 0 <= value <= 253402300799


def valid_measurements(data, hours):
    if not isinstance(data, dict) or data.get('protocol') != PROTOCOL:
        return False
    status, history = data.get('status'), data.get('history')
    if not isinstance(status, dict) or not valid_timestamp(status.get('server_time')):
        return False
    if not isinstance(history, dict) or history.get('hours') != hours:
        return False
    hosts, series = status.get('hosts'), history.get('series')
    if not isinstance(hosts, dict) or not isinstance(series, dict):
        return False
    if not valid_number(history.get('bucket_seconds')) or history['bucket_seconds'] <= 0:
        return False
    for result in hosts.values():
        if result is not None and (not isinstance(result, dict) or not valid_timestamp(result.get('timestamp'))):
            return False
    for points in series.values():
        if not isinstance(points, list) or len(points) > 721:
            return False
        for point in points:
            if not isinstance(point, dict) or not valid_timestamp(point.get('timestamp')):
                return False
            if any(point.get(key) is not None and not valid_number(point[key])
                   for key in ('rtt_avg', 'rtt_min', 'rtt_max', 'loss', 'sent', 'received', 'samples', 'errors')):
                return False
            if 'modes' in point and not isinstance(point['modes'], str):
                return False
    return True


def ip_info(*args):
    try:
        output = subprocess.check_output(['ip', '-j', *args], stderr=subprocess.DEVNULL, timeout=1)
        return json.loads(output)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def vpn_interface():
    routes = ip_info('route', 'get', '10.69.0.1')
    if not routes:
        return None
    route = routes[0]
    device, address = route.get('dev'), route.get('prefsrc')
    if not device or not address:
        return None
    links = ip_info('-d', 'link', 'show', 'dev', device)
    if not links or links[0].get('linkinfo', {}).get('info_kind') != 'wireguard':
        return None
    interface = IPv4Interface(f'{address}/24')
    if interface.network.with_prefixlen != '10.69.0.0/24':
        return None
    return interface, device


class LanPeers:
    def __init__(self, interface, *, vpn_device=None, seeds=()):
        self.interface = interface
        self.vpn_device = vpn_device
        self.seeds = tuple(str(ip) for ip in seeds)
        self.address = str(interface.ip)
        self.name = socket.gethostname()[:100]
        self.lock = Lock()
        self.seen = {}
        self.routes = {}  # address -> (goes through the VPN device, checked at)

    def on_subnet(self, address):
        ip = IPv4Address(address)
        return ip in self.interface.network and not (ip.is_multicast or ip.is_unspecified)

    def receive(self, packet, address):
        if address == self.address or not self.on_subnet(address):
            return
        try:
            message = json.loads(packet)
        except (ValueError, RecursionError):
            return
        if not isinstance(message, dict) or message.get('protocol') != PROTOCOL:
            return
        name = message.get('name')
        if not isinstance(name, str) or not name.strip() or len(name) > 100 or not name.isprintable():
            return
        with self.lock:
            self.seen[address] = (name, time.monotonic())

    def list(self):
        cutoff = time.monotonic() - 20
        with self.lock:
            self.seen = {ip: value for ip, value in self.seen.items() if value[1] > cutoff}
            return [dict(id=ip, name=name) for ip, (name, _) in sorted(self.seen.items())]

    def via_vpn(self, address):
        if not self.vpn_device:
            return True
        routes = ip_info('route', 'get', address, 'from', self.address)
        return bool(routes and routes[0].get('dev') == self.vpn_device)

    def routed_via_vpn(self, address):
        # Route lookups spawn `ip`, so cache them for the subnet sweep.
        now = time.monotonic()
        cached = self.routes.get(address)
        if cached is None or now - cached[1] > ROUTE_TTL:
            cached = self.routes[address] = (self.via_vpn(address), now)
        return cached[0]

    def announcement_targets(self, sweep=False):
        if not self.vpn_device:
            return [GROUP]
        addresses = set(self.seeds)
        addresses.update(peer['id'] for peer in self.list())
        if sweep:
            # No fixed addresses: probe every host of the VPN subnet.
            addresses.update(str(ip) for ip in self.interface.network.hosts())
        return sorted((ip for ip in addresses
                       if ip != self.address and self.on_subnet(ip) and self.routed_via_vpn(ip)),
                      key=IPv4Address)

    def alone_hint(self):
        device = self.vpn_device or 'имя_интерфейса'
        return ('Другие компьютеры не найдены. Запустите приложение на второй машине. '
                f'Если включён ufw, откройте порт {PORT} на обеих: '
                f'sudo ufw allow in on {device} to any port {PORT}')

    def open(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if self.vpn_device:
                sock.bind((self.address, PORT))
            else:
                sock.bind(('', PORT))
                local = socket.inet_aton(self.address)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + local)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, local)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.settimeout(0.5)
            return sock
        except OSError:
            sock.close()
            raise

    def discover(self, sock, stop):
        packet = json.dumps(dict(protocol=PROTOCOL, name=self.name)).encode()
        started = time.monotonic()
        warned = False
        with sock:
            next_announce = next_sweep = 0
            while not stop.is_set():
                now = time.monotonic()
                if now >= next_announce:
                    next_announce = now + ANNOUNCE_SECONDS
                    sweep = self.vpn_device is not None and now >= next_sweep
                    if sweep:
                        next_sweep = now + SWEEP_SECONDS
                    if not warned and not self.list() and now - started >= ALONE_WARNING_SECONDS:
                        warned = True
                        logging.warning(self.alone_hint())
                    for address in self.announcement_targets(sweep):
                        try:
                            sock.sendto(packet, (address, PORT))
                        except OSError:
                            continue  # The interface can temporarily go offline.
                try:
                    data, (address, _) = sock.recvfrom(1024)
                except socket.timeout:
                    continue
                self.receive(data, address)

    def measurements(self, peer, hours):
        if not any(item['id'] == peer for item in self.list()):
            raise KeyError(peer)
        if not self.via_vpn(peer):
            raise OSError('Маршрут через VPN недоступен')
        connection = HTTPConnection(peer, PORT, timeout=1.5, source_address=(self.address, 0))
        try:
            connection.request('GET', f'/measurements?hours={hours}', headers={'Connection': 'close'})
            response = connection.getresponse()
            if response.status != 200 or response.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                raise ValueError('Неожиданный ответ')
            payload = response.read(MAX_RESPONSE + 1)
            if len(payload) > MAX_RESPONSE:
                raise ValueError('Слишком большой ответ')
            data = json.loads(payload)
            if not valid_measurements(data, hours):
                raise ValueError('Несовместимый экземпляр приложения')
            return data
        except (HTTPException, RecursionError) as exc:
            raise ValueError('Некорректный ответ') from exc
        finally:
            connection.close()
