#!/usr/bin/env python3
"""Loopback application, real HTTP load and measured macOS companion demo.

No remote fleet is fabricated. Children are owned by this demo supervisor,
not by the Linux Faultkeep agent. Standard library only; no root required.
"""
import argparse
from collections import Counter, OrderedDict, deque
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
import uuid

from model import normalize
from server import BoundedHTTPServer, handler as companion_handler
from http.server import BaseHTTPRequestHandler

PROFILES = ('steady', 'burst', 'latency', 'errors', 'recovery', 'paused')
LIMIT = 65536


def atomic_json(path, value):
    data = json.dumps(value, allow_nan=False).encode()
    if len(data) > 2 * 1024 * 1024:
        raise ValueError('publication exceeds bound')
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def loopback_request(port, path, payload=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
    try:
        body = None if payload is None else json.dumps(payload)
        connection.request('GET' if payload is None else 'POST', path, body,
                           {'Content-Type': 'application/json'})
        response = connection.getresponse()
        data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError('application response too large')
        return response.status, json.loads(data)
    finally:
        connection.close()


def allowed(request):
    expected = '127.0.0.1:' + str(request.server.server_port)
    origins = request.headers.get_all('Origin', [])
    return (request.headers.get_all('Host', []) == [expected]
            and request.headers.get('Sec-Fetch-Site') != 'cross-site'
            and (not origins or origins == ['http://' + expected]))


def respond(request, status, value):
    body = json.dumps(value, allow_nan=False).encode()
    request.send_response(status)
    request.send_header('Content-Type', 'application/json; charset=utf-8')
    request.send_header('Content-Length', str(len(body)))
    request.send_header('Cache-Control', 'no-store')
    request.send_header('X-Content-Type-Options', 'nosniff')
    request.send_header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
    request.end_headers()
    request.wfile.write(body)


def body_json(request):
    lengths = request.headers.get_all('Content-Length', [])
    if (len(lengths) != 1 or not lengths[0].isdigit()
            or not 0 < int(lengths[0]) <= 1024
            or request.headers.get('Transfer-Encoding') is not None
            or request.headers.get('Content-Type') != 'application/json'):
        raise ValueError('bounded application/json body required')
    raw = request.rfile.read(int(lengths[0]))
    if len(raw) != int(lengths[0]):
        raise ValueError('incomplete request')
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError('object required')
    return value


class Application:
    def __init__(self, directory):
        self.lock = threading.RLock()
        self.started = time.monotonic()
        self.profile_started = self.started
        self.profile = 'steady'
        self.counts = Counter()
        self.samples = deque(maxlen=2048)
        self.events = deque(maxlen=120)
        self.cache = OrderedDict()
        self.in_flight = 0
        self.sequence = 0
        self.instance = uuid.uuid4().hex
        self.db = sqlite3.connect(directory / 'orders.sqlite3', check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('PRAGMA max_page_count=2048')
        self.db.execute('CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, created REAL, sku INTEGER, quantity INTEGER, cents INTEGER)')
        self.db.commit()
        self.event('info', 'Local catalogue cache and SQLite order-store components started; no Faultkeep enrollment.')

    def event(self, level, message):
        with self.lock:
            self.events.append({'at': time.time(), 'level': level, 'message': message})

    def set_profile(self, name):
        if name not in PROFILES:
            raise ValueError('unsupported traffic profile')
        with self.lock:
            self.profile = name
            self.profile_started = time.monotonic()
            self.event('warning' if name in ('latency', 'errors') else 'info',
                       'Operator selected real HTTP workload profile: ' + name)

    def configuration(self):
        with self.lock:
            elapsed = time.monotonic() - self.profile_started
            base = {'steady': 4, 'burst': 14, 'latency': 8, 'errors': 8,
                    'recovery': 4, 'paused': 0}[self.profile]
            rate = 0 if not base else max(1, min(20, base + 2 * math.sin(elapsed / 7)))
            return {'profile': self.profile, 'requests_per_second_target': rate,
                    'profiles': list(PROFILES), 'max_rps': 20,
                    'fault_injection': self.profile in ('latency', 'errors')}

    def execute(self, route, sku=0, quantity=1):
        started = time.monotonic()
        with self.lock:
            self.sequence += 1
            sequence, profile = self.sequence, self.profile
            self.in_flight += 1
        status = 200
        try:
            # These are real, bounded faults in this demo application, not
            # alterations of the telemetry being shown by the companion.
            if profile == 'latency':
                time.sleep(0.075 + (sequence % 8) * 0.025)
            if profile == 'errors' and sequence % 5 == 0:
                status = 503
                self.event('warning', 'Controlled application failure returned HTTP 503.')
                return status, {'error': 'controlled local-demo fault'}
            with self.lock:
                if route == 'catalog':
                    cached = self.cache.get(sku)
                    if cached is not None and time.monotonic() - cached[0] < 8:
                        self.counts['cache_hits'] += 1
                        self.cache.move_to_end(sku)
                        return 200, cached[1]
                    self.counts['cache_misses'] += 1
                    digest = hashlib.pbkdf2_hmac('sha256', str(sku).encode(), b'local-catalogue', 1500).hex()
                    result = {'sku': sku, 'name': 'Local catalogue item ' + str(sku),
                              'price_cents': 500 + sku * 13, 'etag': digest}
                    self.cache[sku] = (time.monotonic(), result)
                    self.cache.move_to_end(sku)
                    while len(self.cache) > 128:
                        self.cache.popitem(last=False)
                    return 200, result
                if route == 'checkout':
                    cursor = self.db.execute('INSERT INTO orders(created,sku,quantity,cents) VALUES(?,?,?,?)',
                                             (time.time(), sku, quantity, quantity * (500 + sku * 13)))
                    order = cursor.lastrowid
                    self.db.execute('DELETE FROM orders WHERE id <= ?', (order - 5000,))
                    self.db.commit()
                    self.counts['orders'] += 1
                    if self.counts['orders'] % 25 == 0:
                        self.event('info', 'SQLite committed ' + str(self.counts['orders']) + ' local-demo orders in this session.')
                    status = 201
                    return status, {'order_id': order, 'committed': True}
                status = 404
                return status, {'error': 'not found'}
        except sqlite3.Error:
            status = 503
            self.event('error', 'SQLite operation failed; request returned 503.')
            return status, {'error': 'order store unavailable'}
        finally:
            duration = (time.monotonic() - started) * 1000
            with self.lock:
                self.in_flight -= 1
                self.counts['requests'] += 1
                self.counts['errors'] += int(status >= 500)
                self.counts['route_' + route] += 1
                self.samples.append((time.monotonic(), duration, status >= 500))

    def orders(self):
        """Bounded durable rows; inspection does not count as business traffic."""
        with self.lock:
            rows = self.db.execute('SELECT id,created,sku,quantity,cents FROM orders ORDER BY id DESC LIMIT 25').fetchall()
            return {'observed_at': time.time(), 'instance': self.instance,
                    'retained': self.db.execute('SELECT COUNT(*) FROM orders').fetchone()[0],
                    'limit': 25,
                    'orders': [dict(zip(('id', 'created_at', 'sku', 'quantity', 'total_cents'), row)) for row in rows]}

    def telemetry(self):
        with self.lock:
            now = time.monotonic()
            recent = [item for item in self.samples if now - item[0] <= 10]
            durations = sorted(item[1] for item in recent)
            window = max(0.001, min(10, now - self.started))
            values = {
                'local_demo_http_requests_total': self.counts['requests'],
                'local_demo_http_errors_total': self.counts['errors'],
                'local_demo_http_requests_per_second': len(recent) / window,
                'local_demo_http_error_ratio': sum(item[2] for item in recent) / len(recent) if recent else 0,
                'local_demo_http_in_flight': self.in_flight,
                'local_demo_orders_committed_total': self.counts['orders'],
                'local_demo_orders_retained': self.db.execute('SELECT COUNT(*) FROM orders').fetchone()[0],
                'local_demo_cache_hits_total': self.counts['cache_hits'],
                'local_demo_cache_misses_total': self.counts['cache_misses'],
                'local_demo_cache_entries': len(self.cache),
                'local_demo_uptime_seconds': now - self.started,
            }
            if durations:
                values['local_demo_http_latency_p50_ms'] = durations[math.ceil(len(durations) * .5) - 1]
                values['local_demo_http_latency_p95_ms'] = durations[math.ceil(len(durations) * .95) - 1]
            return {'configuration': self.configuration(), 'pid': os.getpid(), 'observed_at': time.time(),
                    'metrics': [{'name': name, 'value': value, 'labels': 'instance="' + self.instance + '"'} for name, value in values.items()],
                    'events': list(self.events)}


def application_handler(app):
    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try:
                super().handle()
            except (TimeoutError, ConnectionError):
                pass

        def do_GET(self):
            if not allowed(self):
                return respond(self, 403, {'error': 'loopback origin required'})
            parsed = urlsplit(self.path)
            if self.path == '/orders':
                try:
                    return respond(self, 200, app.orders())
                except sqlite3.Error:
                    return respond(self, 503, {'error': 'order store unavailable'})
            if parsed.path == '/telemetry':
                return respond(self, 200, app.telemetry())
            if parsed.path == '/configuration':
                return respond(self, 200, app.configuration())
            if parsed.path == '/':
                return respond(self, 200, {'application': 'Local catalogue and orders',
                                         'real_http_and_sqlite': True, 'faultkeep_managed': False,
                                         'routes': ['GET /catalog?sku=1', 'POST /checkout', 'GET /telemetry']})
            if parsed.path != '/catalog':
                return respond(self, 404, {'error': 'not found'})
            try:
                query = parse_qs(parsed.query, strict_parsing=True, max_num_fields=2)
                if set(query) - {'sku'} or len(query.get('sku', ['0'])) != 1:
                    raise ValueError('invalid query')
                sku = int(query.get('sku', ['0'])[0])
                if not 0 <= sku <= 255:
                    raise ValueError('invalid sku')
                status, value = app.execute('catalog', sku)
                respond(self, status, value)
            except ValueError:
                respond(self, 400, {'error': 'sku must be an integer from 0 to 255'})

        def do_POST(self):
            if not allowed(self):
                return respond(self, 403, {'error': 'loopback origin required'})
            try:
                data = body_json(self)
                if self.path == '/profile' and set(data) == {'profile'}:
                    app.set_profile(data['profile'])
                    return respond(self, 200, app.configuration())
                if self.path != '/checkout' or set(data) != {'sku', 'quantity'}:
                    raise ValueError('invalid operation')
                if (type(data['sku']) is not int or not 0 <= data['sku'] <= 255
                        or type(data['quantity']) is not int or not 1 <= data['quantity'] <= 5):
                    raise ValueError('invalid order')
                status, value = app.execute('checkout', data['sku'], data['quantity'])
                respond(self, status, value)
            except (ValueError, TypeError):
                respond(self, 400, {'error': 'invalid bounded demo request'})

        def log_message(self, *_args):
            pass
    return Handler


class LocalLifecycle:
    """Bounded operator requests, executed only by the owning supervisor."""
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = False
        self.restarts = 0
        self.samples = deque(maxlen=120)

    def record(self, telemetry):
        metrics = {m['name']: m for m in telemetry['metrics']}
        request = metrics.get('local_demo_http_requests_total')
        if request is None:
            return
        sample = {'observed_at': telemetry['observed_at'], 'instance': request['labels'],
                  'profile': telemetry['configuration']['profile']}
        for field, metric in (('throughput', 'local_demo_http_requests_per_second'),
                              ('latency_p95_ms', 'local_demo_http_latency_p95_ms'),
                              ('error_ratio', 'local_demo_http_error_ratio')):
            sample[field] = metrics[metric]['value'] if metric in metrics else None
        with self.lock:
            if not self.samples or sample['observed_at'] > self.samples[-1]['observed_at']:
                self.samples.append(sample)

    def history(self):
        with self.lock:
            return {'kind': 'measured-local-demo-history', 'samples': [dict(sample) for sample in self.samples], 'limit': 120}

    def request_restart(self):
        with self.lock:
            if self.pending or self.restarts >= 5:
                return False
            self.pending = True
            return True

    def status(self):
        with self.lock:
            return {'restart_pending': self.pending, 'restarts': self.restarts, 'restart_limit': 5}

    def completed(self):
        with self.lock:
            self.restarts += 1
            self.pending = False


def ui_handler(snapshot, app_port, stop, lifecycle=None):
    base = companion_handler([snapshot], False)
    class Handler(base):
        def do_GET(self):
            if self.path == '/api/local-demo/orders':
                if not allowed(self):
                    return respond(self, 403, {'error': 'loopback origin required'})
                try:
                    status, result = loopback_request(app_port, '/orders')
                    return respond(self, status, result)
                except (OSError, ValueError, http.client.HTTPException):
                    return respond(self, 503, {'error': 'local application unavailable'})
            if self.path == '/api/local-demo/history' and lifecycle:
                if not allowed(self):
                    return respond(self, 403, {'error': 'loopback origin required'})
                return respond(self, 200, lifecycle.history())
            if self.path != '/api/local-demo':
                return super().do_GET()
            if not allowed(self):
                return respond(self, 403, {'error': 'loopback origin required'})
            try:
                status, configuration = loopback_request(app_port, '/configuration')
                respond(self, status, {'kind': 'measured-local-demo', 'configuration': configuration,
                                      'application_url': 'http://127.0.0.1:' + str(app_port),
                                      'faultkeep_managed': False,
                                      'history_available': lifecycle is not None,
                                      'manual_requests_available': True,
                                      'orders_available': True,
                                      'lifecycle': lifecycle.status() if lifecycle else None})
            except (OSError, ValueError, http.client.HTTPException):
                respond(self, 503, {'error': 'local application unavailable'})

        def do_POST(self):
            if not allowed(self):
                return respond(self, 403, {'error': 'loopback origin required'})
            # This mutation surface exists only on this explicit local-demo
            # launcher, not the general read-only companion or controller.
            try:
                value = body_json(self)
                if self.path == '/api/local-demo/request':
                    if (set(value) != {'route', 'sku', 'quantity'}
                            or value['route'] not in ('catalog', 'checkout')
                            or type(value['sku']) is not int or not 0 <= value['sku'] <= 255
                            or type(value['quantity']) is not int or not 1 <= value['quantity'] <= 5):
                        raise ValueError('invalid local business request')
                    status, result = loopback_request(app_port,
                        '/catalog?sku=' + str(value['sku']) if value['route'] == 'catalog' else '/checkout',
                        None if value['route'] == 'catalog' else {'sku': value['sku'], 'quantity': value['quantity']})
                    return respond(self, status, result)
                if self.path == '/api/local-demo/restart' and set(value) == {'restart'} and value['restart'] is True and lifecycle:
                    accepted = lifecycle.request_restart()
                    return respond(self, 202 if accepted else 409,
                                   {'accepted': accepted, **lifecycle.status()})
                if self.path == '/api/local-demo/profile' and set(value) == {'profile'}:
                    if value['profile'] not in PROFILES:
                        raise ValueError('invalid profile')
                    status, result = loopback_request(app_port, '/profile', value)
                    return respond(self, status, result)
                if self.path == '/api/local-demo/stop' and set(value) == {'stop'} and value['stop'] is True:
                    respond(self, 200, {'stopping': True})
                    stop.set()
                    return
                respond(self, 404, {'error': 'unknown local-demo operation'})
            except (ValueError, TypeError):
                respond(self, 400, {'error': 'invalid bounded demo request'})
            except (OSError, http.client.HTTPException):
                respond(self, 503, {'error': 'local application unavailable'})
    return Handler


def process_sample(pid):
    """Inspect only a retained, explicitly launched PID; never scan the host."""
    try:
        result = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'pid=,ppid=,%cpu=,rss='],
                                capture_output=True, text=True, timeout=1,
                                env={**os.environ, 'LC_ALL': 'C'})
        values = result.stdout.split()
        if result.returncode or len(values) != 4 or int(values[0]) != pid:
            return None
        return {'pid': pid, 'ppid': int(values[1]), 'cpu_percent': float(values[2]),
                'rss_bytes': int(values[3]) * 1024}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def host_memory():
    try:
        result = subprocess.run(['/usr/sbin/sysctl', '-n', 'hw.memsize'],
                                capture_output=True, text=True, timeout=1)
        return int(result.stdout) if result.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def parse_host_sample(output, boot, observed, memory):
    """Use the second top interval; never substitute lifetime CPU or fake zero."""
    cpu = re.findall(r'CPU usage: ([\d.]+)% user, ([\d.]+)% sys, ([\d.]+)% idle', output)
    physical = re.findall(r'PhysMem: ([\d.]+)([KMG]) used', output)
    result = {'observed_at': observed, 'cpu_percent': None, 'memory_used_bytes': None, 'uptime_seconds': None}
    if len(cpu) >= 2:
        user, system, idle = map(float, cpu[-1])
        if all(0 <= value <= 100 for value in (user, system, idle)) and abs(user + system + idle - 100) < .2:
            result['cpu_percent'] = user + system
    if len(physical) >= 2 and memory is not None:
        amount, unit = physical[-1]
        used = int(float(amount) * 1024 ** {'K': 1, 'M': 2, 'G': 3}[unit])
        if 0 <= used <= memory:
            result['memory_used_bytes'] = used
    match = re.search(r'\bsec\s*=\s*(\d+)', boot)
    if match and 0 < int(match[1]) <= observed:
        result['uptime_seconds'] = observed - int(match[1])
    return result


def host_sample(memory):
    if platform.system() != 'Darwin':
        return None
    observed = time.time()
    try:
        summary = subprocess.run(['/usr/bin/top', '-l', '2', '-n', '0', '-s', '1'],
                                 capture_output=True, text=True, timeout=4, env={**os.environ, 'LC_ALL': 'C'})
        boot = subprocess.run(['/usr/sbin/sysctl', '-n', 'kern.boottime'],
                              capture_output=True, text=True, timeout=1)
        return parse_host_sample(summary.stdout if summary.returncode == 0 else '',
                                 boot.stdout if boot.returncode == 0 else '', observed, memory)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def measured_snapshot(run, started, children, telemetry, memory, host=None):
    # Preserve the oldest participating observation; process sampling happens
    # after the HTTP measurement and cannot make those metrics newer.
    observed = min(telemetry['observed_at'], host['observed_at']) if host else telemetry['observed_at']
    root = run + ':supervisor:' + str(os.getpid())
    processes = []
    entries = [('supervisor', os.getpid(), None)] + [(role, child.pid, child) for role, child in children]
    for role, pid, child in entries:
        if child is not None and child.poll() is not None:
            continue
        measurement = process_sample(pid)
        if child is not None and (child.poll() is not None or (measurement and measurement['ppid'] != os.getpid())):
            continue
        identity = getattr(child, 'local_demo_identity', str(pid)) if child is not None else str(pid)
        processes.append({'id': run + ':' + role + ':' + identity, 'name': 'local-demo-' + role,
                          'pid': pid, 'ppid': None if measurement is None else measurement['ppid'],
                          'parent_id': None if role == 'supervisor' else root,
                          'state': 'running', 'started_at': 'Not measured; identity bound to retained local-demo launch',
                          'cpu_percent': None if measurement is None else measurement['cpu_percent'],
                          'rss_bytes': None if measurement is None else measurement['rss_bytes'],
                          'uptime_seconds': None,
                          'ownership': 'Retained local-demo supervisor child; NOT Faultkeep managed. CPU is ps-reported process utilization.',
                          'plugin_ids': ['catalog-cache', 'order-store'] if role == 'application' else []})
    return normalize({'schema_version': 1, 'collection_scope': 'local-demo',
                      'observed_at': observed,
                      'source': 'Measured HTTP / SQLite / retained processes; macOS top interval CPU and rounded PhysMem used, sysctl boot uptime when available; no Faultkeep enrollment',
                      'asset': {'id': run, 'name': platform.node()[:256], 'kind': 'unknown',
                                'address': '127.0.0.1', 'zone': 'Local macOS; datacenter location not supplied',
                                'os': platform.platform()[:256], 'agent_version': 'Not enrolled; local-demo supervisor',
                                'health': 'unknown', 'cpu_count': os.cpu_count(), 'memory_bytes': memory,
                                'cpu_percent': host.get('cpu_percent') if host else None,
                                'memory_used_bytes': host.get('memory_used_bytes') if host else None,
                                'uptime_seconds': host.get('uptime_seconds') if host else None},
                      'processes': processes,
                      'plugins': [{'id': name, 'state': 'registered local application component',
                                   'desired_generation': None, 'current_generation': None}
                                  for name in ('catalog-cache', 'order-store')],
                      'metrics': telemetry['metrics'], 'events': telemetry['events']})


def install_signals(stop):
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_args: stop.set())


def request_interval(rate, rng):
    """Vary arrivals without ever scheduling more than 20 starts/second."""
    if not math.isfinite(rate) or not 0 < rate <= 20:
        raise ValueError('unsafe load')
    return max(.05, rng.uniform(.5, 1.5) / rate)


def traffic(port, stop):
    rng = random.Random()
    while not stop.is_set():
        try:
            status, config = loopback_request(port, '/configuration')
            if status != 200:
                raise ValueError('configuration unavailable')
            rate = float(config['requests_per_second_target'])
            if not 0 <= rate <= 20:
                raise ValueError('unsafe load')
            if rate == 0:
                stop.wait(.5)
                continue
            begin = time.monotonic()
            interval = request_interval(rate, rng)
            # A skewed working set yields real cache hits, misses and churn.
            sku = rng.randrange(12) if rng.random() < .85 else rng.randrange(256)
            if rng.random() < .25:
                loopback_request(port, '/checkout', {'sku': sku, 'quantity': rng.randint(1, 5)})
            else:
                loopback_request(port, '/catalog?sku=' + str(sku))
            # Serial client means at most one load-generator request in flight.
            stop.wait(max(0.01, interval - (time.monotonic() - begin)))
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            stop.wait(1)


def serve(args, stop):
    directory = args.state_dir.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.chmod(directory, 0o700)
    started, run = time.time(), 'macos-demo-' + uuid.uuid4().hex[:12]
    servers, children, threads, logs = [], [], [], []
    snapshot = directory / 'snapshot.json'
    lifecycle = LocalLifecycle()
    lifecycle_events = deque(maxlen=10)
    def launch(role, sequence):
        log = open(directory / (role + '-' + str(sequence) + '.log'), 'xb')
        os.chmod(log.name, 0o600)
        logs.append(log)
        command = [sys.executable, str(Path(__file__).resolve()), role,
                   '--app-port', str(args.app_port), '--state-dir', str(directory)]
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True)
        child.local_demo_identity = uuid.uuid4().hex
        return child

    def ready(child):
        for _ in range(30):
            if child.poll() is not None:
                raise RuntimeError('application exited during startup')
            try:
                code, payload = loopback_request(args.app_port, '/telemetry')
                if code == 200 and payload.get('pid') == child.pid:
                    return
                raise RuntimeError('port belongs to another application')
            except (OSError, ValueError, http.client.HTTPException):
                if stop.wait(.1):
                    raise RuntimeError('startup cancelled')
        raise RuntimeError('application did not become ready')
    try:
        # Bind UI ports first, so a conflict cannot leave workload children.
        servers.append(BoundedHTTPServer(('127.0.0.1', args.ui_port), ui_handler(snapshot, args.app_port, stop, lifecycle)))
        servers.append(BoundedHTTPServer(('127.0.0.1', args.synthetic_port), companion_handler([], True)))
        for role in ('application', 'traffic'):
            child = launch(role, 0)
            children.append((role, child))
            if role == 'application':
                ready(child)
        memory = host_memory()
        for server in servers:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            threads.append(thread)
        manifest = {'run_id': run, 'supervisor_pid': os.getpid(), 'started_at': started,
                    'expires_at': started + args.duration,
                    'ui_url': 'http://127.0.0.1:' + str(args.ui_port),
                    'synthetic_url': 'http://127.0.0.1:' + str(args.synthetic_port),
                    'application_url': 'http://127.0.0.1:' + str(args.app_port),
                    'children': {role: child.pid for role, child in children},
                    'scope': 'Measured local application; not a Faultkeep Linux deployment'}
        atomic_json(directory / 'run.json', manifest)
        print(json.dumps(manifest), flush=True)
        deadline = time.monotonic() + args.duration
        host, next_host = None, 0
        while not stop.is_set() and time.monotonic() < deadline:
            if lifecycle.status()['restart_pending']:
                old = children[0][1]
                if old.poll() is not None:
                    raise RuntimeError('application exited before requested restart')
                old.terminate()
                try:
                    old.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    old.kill()
                    old.wait(timeout=2)
                if stop.is_set():
                    break
                replacement = launch('application', lifecycle.status()['restarts'] + 1)
                children[0] = ('application', replacement)
                ready(replacement)
                lifecycle.completed()
                lifecycle_events.append({'at': time.time(), 'level': 'info',
                    'message': 'Local supervisor restarted its application. New process identity; session counters and cache reset. SQLite orders retained. Not a Faultkeep rollout.'})
                manifest['children'] = {role: child.pid for role, child in children}
                manifest['lifecycle'] = lifecycle.status()
                atomic_json(directory / 'run.json', manifest)
            if any(child.poll() is not None for _, child in children):
                raise RuntimeError('owned demo child exited; preserving last snapshot')
            code, payload = loopback_request(args.app_port, '/telemetry')
            if code != 200 or payload.get('pid') != children[0][1].pid:
                raise RuntimeError('application identity changed')
            lifecycle.record(payload)
            payload['metrics'].append({'name': 'local_demo_application_restarts_total',
                                       'value': lifecycle.status()['restarts'], 'labels': ''})
            payload['events'] = sorted(list(lifecycle_events) + payload['events'], key=lambda event: event['at'])[-120:]
            if time.monotonic() >= next_host:
                host = host_sample(memory)
                next_host = time.monotonic() + 15
            atomic_json(snapshot, measured_snapshot(run, started, children, payload, memory, host))
            stop.wait(2)
    finally:
        for server, thread in zip(servers, threads):
            server.shutdown()
            thread.join(timeout=3)
        for server in servers:
            server.server_close()
        for _, child in reversed(children):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
        for log in logs:
            log.close()
        atomic_json(directory / 'stopped.json', {'stopped_at': time.time(), 'children_reaped': True})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('serve', 'application', 'traffic'))
    parser.add_argument('--state-dir', type=Path, required=True,
                        help='serve requires a NEW directory; never reuses existing state')
    parser.add_argument('--app-port', type=int, default=8767)
    parser.add_argument('--ui-port', type=int, default=8766)
    parser.add_argument('--synthetic-port', type=int, default=8765)
    parser.add_argument('--duration', type=int, default=14400,
                        help='supervisor lifetime in seconds, maximum 24 hours')
    args = parser.parse_args()
    if (not 1 <= args.duration <= 86400 or any(not 1024 <= port <= 65535 for port in
            (args.app_port, args.ui_port, args.synthetic_port))
            or len({args.app_port, args.ui_port, args.synthetic_port}) != 3):
        parser.error('distinct unprivileged ports and bounded duration required')
    os.umask(0o077)
    stop = threading.Event()
    install_signals(stop)
    if args.command == 'serve':
        serve(args, stop)
    elif args.command == 'traffic':
        traffic(args.app_port, stop)
    else:
        app = Application(args.state_dir)
        server = BoundedHTTPServer(('127.0.0.1', args.app_port), application_handler(app), request_seconds=3)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            stop.wait()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == '__main__':
    main()
