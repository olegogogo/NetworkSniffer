#!/usr/bin/env python3
"""Local ICMP monitoring, using only Python's standard library and iputils ping."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
HOSTS = ('10.69.0.65', '10.69.0.1', 'google.com')
INTERVAL = 30
RETENTION = 30 * 86400


def parse_ping(host, output, returncode, timestamp=None, timed_out=False):
    result = dict(host=host, timestamp=timestamp if timestamp is not None else time.time(),
                  sent=0, received=0, loss=None, rtt_min=None, rtt_avg=None,
                  rtt_max=None, state='error', error=None)
    counts = re.search(r'(\d+) packets transmitted,\s*(\d+) (?:packets )?received', output)
    if counts:
        sent, received = map(int, counts.groups())
        result.update(sent=sent, received=received,
                      loss=100 * (sent - received) / sent if sent else None)
    rtt = re.search(r'(?:rtt|round-trip)[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)/', output)
    if rtt and result['received']:
        result.update(zip(('rtt_min', 'rtt_avg', 'rtt_max'), map(float, rtt.groups())))
    if timed_out:
        result.update(state='timeout', error='Превышено время выполнения замера')
    elif re.search(r'Name or service not known|Temporary failure in name resolution|unknown host|Name has no usable address', output, re.I):
        result.update(state='dns_error', error='Не удалось разрешить имя узла')
    elif returncode not in (0, 1) or not counts or not result['sent']:
        result['error'] = 'Ошибка выполнения ping'
    elif result['received'] == 0:
        result['state'] = 'down'
    elif result['received'] < result['sent']:
        result['state'] = 'partial'
    else:
        result['state'] = 'up'
    return result


def probe(host):
    started = time.time()
    try:
        proc = subprocess.run(['ping', '-n', '-c', '5', '-i', '1', '-W', '2', '-w', '12', host],
                              capture_output=True, text=True, timeout=15,
                              env={**os.environ, 'LC_ALL': 'C'})
        return parse_ping(host, proc.stdout + proc.stderr, proc.returncode, started)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b''
        if isinstance(output, bytes):
            output = output.decode(errors='replace')
        return parse_ping(host, output, -1, started, timed_out=True)
    except OSError as exc:
        result = parse_ping(host, '', -1, started)
        result['error'] = f'Не удалось запустить ping: {exc.strerror}'
        return result


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('''CREATE TABLE IF NOT EXISTS measurements (
                id INTEGER PRIMARY KEY, host TEXT NOT NULL, timestamp REAL NOT NULL,
                sent INTEGER NOT NULL, received INTEGER NOT NULL, loss REAL,
                rtt_min REAL, rtt_avg REAL, rtt_max REAL, state TEXT NOT NULL, error TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS measurements_host_time ON measurements(host, timestamp)')
            db.execute('CREATE INDEX IF NOT EXISTS measurements_time ON measurements(timestamp)')
        self.cleanup()

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def cleanup(self):
        with self.connect() as db:
            db.execute('DELETE FROM measurements WHERE timestamp < ?', (time.time() - RETENTION,))

    def save(self, result):
        keys = tuple(result)
        with self.connect() as db:
            db.execute(f"INSERT INTO measurements ({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})", tuple(result.values()))

    def latest(self):
        with self.connect() as db:
            return {host: dict(row) if (row := db.execute(
                'SELECT * FROM measurements WHERE host=? ORDER BY timestamp DESC, id DESC LIMIT 1', (host,)).fetchone()) else None for host in HOSTS}

    def history(self, hours):
        # Up to 720 points per host. Packet-weighted loss and reply-weighted RTT.
        bucket = max(30, math.ceil(hours * 3600 / 720 / 30) * 30)
        with self.connect() as db:
            rows = db.execute('''SELECT host, CAST(timestamp / ? AS INTEGER) * ? AS timestamp,
                SUM(sent) AS sent, SUM(received) AS received,
                100.0 * (SUM(sent) - SUM(received)) / NULLIF(SUM(sent), 0) AS loss,
                MIN(rtt_min) AS rtt_min, MAX(rtt_max) AS rtt_max,
                SUM(rtt_avg * received) / NULLIF(SUM(CASE WHEN rtt_avg IS NOT NULL THEN received ELSE 0 END), 0) AS rtt_avg,
                COUNT(*) AS samples,
                SUM(CASE WHEN state IN ('error','dns_error','timeout') THEN 1 ELSE 0 END) AS errors
                FROM measurements WHERE timestamp >= ? GROUP BY host, CAST(timestamp / ? AS INTEGER)
                ORDER BY timestamp''', (bucket, bucket, time.time() - hours * 3600, bucket)).fetchall()
        series = {host: [] for host in HOSTS}
        for row in rows:
            if row['host'] in series:
                series[row['host']].append(dict(row))
        return dict(hours=hours, bucket_seconds=bucket, series=series)


def monitor(store, stop):
    with ThreadPoolExecutor(max_workers=3) as pool:
        while not stop.is_set():
            started = time.monotonic()
            try:
                for result in pool.map(probe, HOSTS):
                    store.save(result)
                store.cleanup()
            except Exception:
                logging.exception('Ошибка цикла мониторинга')
            stop.wait(max(0, INTERVAL - (time.monotonic() - started)))


def handler_for(store):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlparse(self.path)
            try:
                if parsed.path == '/api/status':
                    return self.json_response(dict(server_time=time.time(), interval_seconds=INTERVAL,
                                                   hosts=store.latest()))
                if parsed.path == '/api/history':
                    try:
                        hours = int(parse_qs(parsed.query).get('hours', ['24'])[0])
                        if hours not in (1, 24, 168, 720):
                            raise ValueError()
                    except ValueError:
                        return self.json_response({'error': 'hours: допустимы 1, 24, 168, 720'}, 400)
                    return self.json_response(store.history(hours))
                files = {'/': ('index.html', 'text/html; charset=utf-8'),
                         '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
                         '/style.css': ('style.css', 'text/css; charset=utf-8')}
                if parsed.path not in files:
                    return self.json_response({'error': 'Не найдено'}, 404)
                name, mime = files[parsed.path]
                self.respond((ROOT / 'static' / name).read_bytes(), mime)
            except Exception:
                logging.exception('Ошибка HTTP')
                self.json_response({'error': 'Внутренняя ошибка сервера'}, 500)

        def respond(self, body, mime, status=200):
            self.send_response(status)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(body)

        def json_response(self, data, status=200):
            self.respond(json.dumps(data, ensure_ascii=False, allow_nan=False).encode(),
                         'application/json; charset=utf-8', status)

        def log_message(self, format, *args):
            logging.debug(format, *args)
    return Handler


def main():
    parser = argparse.ArgumentParser(description='Локальный мониторинг пинга')
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--db', type=Path, default=ROOT / 'data' / 'monitor.sqlite3')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    if not shutil.which('ping'):
        parser.error('Не найден ping. Установите пакет iputils-ping.')
    store = Store(args.db)
    server = ThreadingHTTPServer(('127.0.0.1', args.port), handler_for(store))
    server.daemon_threads = True
    stop = threading.Event()
    worker = threading.Thread(target=monitor, args=(store, stop), name='monitor', daemon=True)
    def interrupt(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    worker.start()
    logging.info('Интерфейс: http://127.0.0.1:%s · база: %s', args.port, args.db)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        logging.info('Остановка мониторинга…')
    finally:
        stop.set()
        server.server_close()
        worker.join(timeout=18)


if __name__ == '__main__':
    main()
