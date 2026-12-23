import http.client
from http.server import BaseHTTPRequestHandler
import json
import os
import random
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from local_demo import (Application, LocalLifecycle, atomic_json, application_handler, loopback_request,
                        measured_snapshot, parse_host_sample, PROFILES, ui_handler, respond, request_interval)
from model import demo, normalize, DEMO_TIME
from server import BoundedHTTPServer


class LiveApplicationTests(unittest.TestCase):
    def test_arrival_variation_is_bounded_and_never_invents_telemetry(self):
        for rate in (1, 4, 14, 20):
            rng = random.Random(42)
            intervals = [request_interval(rate, rng) for _ in range(1000)]
            self.assertGreater(len(set(intervals)), 100)
            self.assertGreaterEqual(min(intervals), .05)
            self.assertLessEqual(max(intervals), max(.05, 1.5 / rate))
            if rate < 14:
                self.assertAlmostEqual(sum(intervals) / len(intervals), 1 / rate, delta=.03 / rate)
        for rate in (0, -1, 21, float('inf'), float('nan')):
            with self.assertRaises(ValueError):
                request_interval(rate, random.Random(42))

    def test_host_samples_use_interval_cpu_reported_memory_and_oldest_timestamp(self):
        summary = ('CPU usage: 80% user, 10% sys, 10% idle\nPhysMem: 10G used\n'
                   'CPU usage: 14.58% user, 10.94% sys, 74.46% idle\nPhysMem: 15360M used\n')
        observed = time.time() - 12
        host = parse_host_sample(summary, '{ sec = 100, usec = 0 }', observed, 16 * 1024 ** 3)
        self.assertAlmostEqual(host['cpu_percent'], 25.52)
        self.assertEqual(host['memory_used_bytes'], 15 * 1024 ** 3)
        self.assertEqual(host['uptime_seconds'], observed - 100)
        with patch('local_demo.process_sample', return_value=None):
            snapshot = measured_snapshot('test-run', observed, [], self.app.telemetry(), 16 * 1024 ** 3, host)
        self.assertEqual(snapshot['observed_at'], observed)
        self.assertEqual(snapshot['asset']['cpu_percent'], host['cpu_percent'])
        self.assertEqual(snapshot['asset']['health'], 'unknown')
        self.assertEqual(snapshot['asset']['kind'], 'unknown')

    def test_unusable_host_samples_stay_unknown_not_zero(self):
        one = 'CPU usage: 20% user, 10% sys, 70% idle\nPhysMem: 10G used\n'
        result = parse_host_sample(one, 'unsupported', 100, 16 * 1024 ** 3)
        self.assertIsNone(result['cpu_percent'])
        self.assertIsNone(result['memory_used_bytes'])
        self.assertIsNone(result['uptime_seconds'])
        invalid = one + 'CPU usage: 90% user, 90% sys, 90% idle\nPhysMem: 99G used\n'
        result = parse_host_sample(invalid, '{ sec = 999 }', 100, 16 * 1024 ** 3)
        self.assertIsNone(result['cpu_percent'])
        self.assertIsNone(result['memory_used_bytes'])
        self.assertIsNone(result['uptime_seconds'])

    def test_restart_requests_are_coalesced_and_bounded(self):
        lifecycle = LocalLifecycle()
        for _ in range(5):
            self.assertTrue(lifecycle.request_restart())
            self.assertFalse(lifecycle.request_restart())
            lifecycle.completed()
        self.assertFalse(lifecycle.request_restart())
        self.assertEqual(lifecycle.status()['restarts'], 5)

    def test_history_retains_only_collected_values_and_instance_boundaries(self):
        lifecycle = LocalLifecycle()
        empty = self.app.telemetry()
        lifecycle.record(empty)
        self.assertIsNone(lifecycle.history()['samples'][0]['latency_p95_ms'])
        self.app.execute('catalog', 1)
        measured = self.app.telemetry()
        lifecycle.record(measured)
        sample = lifecycle.history()['samples'][-1]
        actual = {m['name']: m['value'] for m in measured['metrics']}
        self.assertEqual(sample['latency_p95_ms'], actual['local_demo_http_latency_p95_ms'])
        self.assertEqual(sample['throughput'], actual['local_demo_http_requests_per_second'])
        lifecycle.record(measured)
        self.assertEqual(len(lifecycle.history()['samples']), 2)
        for i in range(130):
            measured['observed_at'] += 1
            lifecycle.record(measured)
        self.assertEqual(len(lifecycle.history()['samples']), 120)
        self.app.instance = 'replacement-test-instance'
        replacement = self.app.telemetry()
        replacement['observed_at'] = measured['observed_at'] + 1
        lifecycle.record(replacement)
        history = lifecycle.history()['samples']
        self.assertNotEqual(history[-1]['instance'], history[-2]['instance'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        self.app = Application(self.path)
        self.server = BoundedHTTPServer(('127.0.0.1', 0), application_handler(self.app), request_seconds=1)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.app.db.close()
        self.tmp.cleanup()

    def request(self, path, body=None):
        return loopback_request(self.server.server_port, path, body)

    def test_real_requests_cache_and_durable_order_are_measured(self):
        self.assertEqual(self.request('/catalog?sku=1')[0], 200)
        self.assertEqual(self.request('/catalog?sku=1')[0], 200)
        status, order = self.request('/checkout', {'sku': 1, 'quantity': 2})
        self.assertEqual(status, 201)
        self.assertTrue(order['committed'])
        self.assertEqual(self.app.db.execute('SELECT quantity,cents FROM orders').fetchone(), (2, 1026))
        values = {m['name']: m['value'] for m in self.request('/telemetry')[1]['metrics']}
        self.assertEqual(values['local_demo_http_requests_total'], 3)
        self.assertEqual(values['local_demo_cache_hits_total'], 1)
        self.assertEqual(values['local_demo_cache_misses_total'], 1)
        self.assertGreater(values['local_demo_http_latency_p95_ms'], 0)

    def test_order_ledger_is_bounded_durable_and_does_not_inflate_traffic(self):
        self.assertEqual(self.request('/orders')[1]['orders'], [])
        for sku in range(30):
            self.request('/checkout', {'sku': sku, 'quantity': 2})
        status, ledger = self.request('/orders')
        self.assertEqual(status, 200)
        self.assertEqual(ledger['retained'], 30)
        self.assertEqual(len(ledger['orders']), 25)
        self.assertEqual([row['id'] for row in ledger['orders']], list(range(30, 5, -1)))
        self.assertEqual(ledger['orders'][0]['total_cents'], 2 * (500 + 29 * 13))
        self.assertEqual(self.app.counts['requests'], 30)
        self.assertEqual(self.request('/orders?limit=5000')[0], 404)
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port)
        connection.request('GET', '/orders', headers={'Origin': 'https://foreign.example'})
        self.assertEqual(connection.getresponse().status, 403)
        connection.close()

    def test_fault_profiles_change_actual_http_responses_not_metrics(self):
        self.assertEqual(self.request('/profile', {'profile': 'errors'})[0], 200)
        results = [self.request('/catalog?sku=2')[0] for _ in range(5)]
        self.assertEqual(results.count(503), 1)
        self.assertEqual(self.app.counts['errors'], 1)
        self.request('/profile', {'profile': 'latency'})
        before = time.monotonic()
        self.assertEqual(self.request('/catalog?sku=2')[0], 200)
        self.assertGreaterEqual(time.monotonic() - before, .075)
        self.request('/profile', {'profile': 'recovery'})
        self.assertTrue(all(self.request('/catalog?sku=2')[0] == 200 for _ in range(6)))
        for profile in PROFILES:
            self.app.set_profile(profile)
            self.assertLessEqual(self.app.configuration()['requests_per_second_target'], 20)
        self.assertEqual(self.app.configuration()['requests_per_second_target'], 0)

    def test_cache_history_and_events_are_bounded(self):
        for sku in range(256):
            self.app.execute('catalog', sku)
            self.app.event('info', 'test event')
        self.assertLessEqual(len(self.app.cache), 128)
        self.assertEqual(len(self.app.events), 120)
        self.assertEqual(self.app.samples.maxlen, 2048)

    def test_no_latency_is_invented_before_any_requests(self):
        values = {m['name'] for m in self.app.telemetry()['metrics']}
        self.assertNotIn('local_demo_http_latency_p95_ms', values)

    def test_invalid_or_cross_site_mutations_do_not_change_profile(self):
        for headers, body, expected in [
            ({'Host': 'evil.example'}, '{"profile":"burst"}', 403),
            ({'Origin': 'https://evil.example'}, '{"profile":"burst"}', 403),
            ({'Sec-Fetch-Site': 'cross-site'}, '{"profile":"burst"}', 403),
            ({}, '{"profile":"remote","url":"https://example.com"}', 400),
            ({}, 'x' * 1025, 400),
        ]:
            connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=2)
            try:
                connection.request('POST', '/profile', body, {'Content-Type': 'application/json', **headers})
                response = connection.getresponse()
                self.assertEqual(response.status, expected)
                response.read()
            finally:
                connection.close()
        self.assertEqual(self.app.profile, 'steady')
        self.assertEqual(self.request('/checkout', {'sku': True, 'quantity': 1})[0], 400)
        self.assertEqual(self.request('/catalog?sku=999')[0], 400)

    def test_snapshot_labels_management_and_preserves_measurement_age(self):
        telemetry = self.app.telemetry()
        telemetry['observed_at'] -= 5
        with patch('local_demo.process_sample', return_value=None):
            result = measured_snapshot('test-run', time.time(), [], telemetry, None)
        self.assertEqual(result['collection_scope'], 'local-demo')
        self.assertEqual(result['observed_at'], telemetry['observed_at'])
        self.assertEqual(result['asset']['kind'], 'unknown')
        self.assertEqual(result['asset']['health'], 'unknown')
        self.assertIsNone(result['asset']['cpu_percent'])
        self.assertIsNone(result['processes'][0]['rss_bytes'])
        self.assertIn('NOT Faultkeep managed', result['processes'][0]['ownership'])
        self.assertTrue(all(p['current_generation'] is None for p in result['plugins']))
        legacy = demo()[0]
        self.assertNotIn('collection_scope', normalize(legacy, now=DEMO_TIME))
        legacy['collection_scope'] = 'invented'
        with self.assertRaises(ValueError):
            normalize(legacy, now=DEMO_TIME)

    def test_atomic_private_publication(self):
        output = self.path / 'snapshot.json'
        atomic_json(output, {'value': 1})
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        atomic_json(output, {'value': 2})
        self.assertEqual(json.loads(output.read_text()), {'value': 2})
        self.assertEqual(list(self.path.glob('*.tmp')), [])

    def test_manual_request_bridge_rejects_foreign_origins_and_preserves_real_faults(self):
        ui = BoundedHTTPServer(('127.0.0.1', 0), ui_handler(self.path / 'snapshot.json', self.server.server_port, threading.Event()))
        worker = threading.Thread(target=ui.serve_forever, daemon=True)
        worker.start()
        try:
            payload = {'route': 'checkout', 'sku': 9, 'quantity': 2}
            for headers in ({'Origin': 'https://other.example'},
                            {'Sec-Fetch-Site': 'cross-site'},
                            {'Host': 'other.example'}):
                connection = http.client.HTTPConnection('127.0.0.1', ui.server_port, timeout=2)
                try:
                    connection.request('POST', '/api/local-demo/request', json.dumps(payload),
                                       {'Content-Type': 'application/json', **headers})
                    response = connection.getresponse()
                    self.assertEqual(response.status, 403)
                    response.read()
                finally:
                    connection.close()
            self.assertEqual(self.app.counts['requests'], 0)
            self.assertEqual(self.app.db.execute('SELECT COUNT(*) FROM orders').fetchone()[0], 0)
            self.app.set_profile('errors')
            responses = [loopback_request(ui.server_port, '/api/local-demo/request', payload) for _ in range(5)]
            self.assertEqual([status for status, _ in responses], [201, 201, 201, 201, 503])
            self.assertEqual(responses[-1][1], {'error': 'controlled local-demo fault'})
            self.assertEqual(self.app.counts['requests'], 5)
            self.assertEqual(self.app.counts['errors'], 1)
            self.assertEqual(self.app.db.execute('SELECT COUNT(*) FROM orders').fetchone()[0], 4)
            self.app.set_profile('recovery')
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/request', payload)[0], 201)
            self.assertEqual(self.app.db.execute('SELECT COUNT(*) FROM orders').fetchone()[0], 5)
        finally:
            ui.shutdown()
            ui.server_close()
            worker.join(timeout=2)

    def test_ui_controls_are_scoped_and_reject_cross_origin(self):
        stop = threading.Event()
        lifecycle = LocalLifecycle()
        ui = BoundedHTTPServer(('127.0.0.1', 0), ui_handler(self.path / 'snapshot.json', self.server.server_port, stop, lifecycle))
        worker = threading.Thread(target=ui.serve_forever, daemon=True)
        worker.start()
        try:
            status, metadata = loopback_request(ui.server_port, '/api/local-demo')
            self.assertEqual(status, 200)
            self.assertFalse(metadata['faultkeep_managed'])
            self.assertEqual(metadata['configuration']['profile'], 'steady')
            self.assertTrue(metadata['history_available'])
            self.assertTrue(metadata['manual_requests_available'])
            self.assertTrue(metadata['orders_available'])
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/orders')[1]['orders'], [])
            connection = http.client.HTTPConnection('127.0.0.1', ui.server_port)
            connection.request('GET', '/api/local-demo/orders', headers={'Origin': 'https://foreign.example'})
            self.assertEqual(connection.getresponse().status, 403)
            connection.close()
            code, item = loopback_request(ui.server_port, '/api/local-demo/request', {'route': 'catalog', 'sku': 7, 'quantity': 1})
            self.assertEqual(code, 200)
            self.assertEqual(item['sku'], 7)
            before = self.app.counts['orders']
            code, receipt = loopback_request(ui.server_port, '/api/local-demo/request', {'route': 'checkout', 'sku': 7, 'quantity': 2})
            self.assertEqual(code, 201)
            self.assertTrue(receipt['committed'])
            self.assertEqual(self.app.counts['orders'], before + 1)
            self.assertEqual(self.app.db.execute('SELECT sku,quantity FROM orders WHERE id=?', (receipt['order_id'],)).fetchone(), (7, 2))
            for invalid in ({'route': 'checkout', 'sku': True, 'quantity': 1},
                            {'route': 'checkout', 'sku': 256, 'quantity': 1},
                            {'route': 'checkout', 'sku': 1, 'quantity': 6},
                            {'route': 'https://example.com', 'sku': 1, 'quantity': 1}):
                self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/request', invalid)[0], 400)
            self.assertEqual(self.app.counts['orders'], before + 1)
            lifecycle.record(self.app.telemetry())
            code, history = loopback_request(ui.server_port, '/api/local-demo/history')
            self.assertEqual(code, 200)
            self.assertEqual(len(history['samples']), 1)
            connection = http.client.HTTPConnection('127.0.0.1', ui.server_port, timeout=2)
            try:
                connection.request('POST', '/api/local-demo/profile', '{"profile":"errors"}',
                                   {'Content-Type': 'application/json', 'Origin': 'https://other.example'})
                response = connection.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
            finally:
                connection.close()
            self.assertEqual(self.app.profile, 'steady')
            for value in ({'restart': False}, {'restart': 1}, {'restart': True, 'pid': os.getpid()}):
                self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/restart', value)[0], 404)
                self.assertFalse(lifecycle.status()['restart_pending'])
            connection = http.client.HTTPConnection('127.0.0.1', ui.server_port, timeout=2)
            try:
                connection.request('POST', '/api/local-demo/restart', '{"restart":true}',
                                   {'Content-Type': 'application/json', 'Origin': 'https://other.example'})
                rejected = connection.getresponse()
                self.assertEqual(rejected.status, 403)
                rejected.read()
            finally:
                connection.close()
            self.assertFalse(lifecycle.status()['restart_pending'])
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/restart', {'restart': True})[0], 202)
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/restart', {'restart': True})[0], 409)
            lifecycle.completed()
            for _ in range(4):
                self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/restart', {'restart': True})[0], 202)
                lifecycle.completed()
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/restart', {'restart': True})[0], 409)
            self.assertFalse(lifecycle.status()['restart_pending'])
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/profile', {'profile': 'latency'})[0], 200)
            self.assertEqual(self.app.profile, 'latency')
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/stop', {'stop': 1})[0], 404)
            self.assertFalse(stop.is_set())
            self.assertEqual(loopback_request(ui.server_port, '/api/local-demo/stop', {'stop': True})[0], 200)
            self.assertTrue(stop.is_set())
        finally:
            ui.shutdown()
            ui.server_close()
            worker.join(timeout=2)


class SupervisorJourney(unittest.TestCase):
    def test_occupied_application_port_is_not_taken_over(self):
        class ExistingService(BaseHTTPRequestHandler):
            def do_GET(self):
                respond(self, 200, {'pid': os.getpid(), 'existing': True})

            def log_message(self, *_args):
                pass
        occupant = BoundedHTTPServer(('127.0.0.1', 0), ExistingService)
        worker = threading.Thread(target=occupant.serve_forever, daemon=True)
        worker.start()
        sockets = [socket.socket() for _ in range(2)]
        try:
            for sock in sockets:
                sock.bind(('127.0.0.1', 0))
            ports = [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets:
                sock.close()
        # A different retained PID must not be mistaken for our new application.
        try:
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary) / 'collision-run'
                result = subprocess.run([sys.executable, str(Path(__file__).with_name('local_demo.py')), 'serve',
                                         '--state-dir', str(directory), '--ui-port', str(ports[0]),
                                         '--synthetic-port', str(ports[1]), '--app-port', str(occupant.server_port)],
                                        capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(json.loads((directory / 'stopped.json').read_text())['children_reaped'])
                self.assertFalse((directory / 'run.json').exists())
                self.assertEqual(loopback_request(occupant.server_port, '/')[0], 200)
        finally:
            occupant.shutdown()
            occupant.server_close()
            worker.join(timeout=2)

    def test_real_children_traffic_snapshot_profile_and_scoped_shutdown(self):
        sockets = [socket.socket() for _ in range(3)]
        try:
            for sock in sockets:
                sock.bind(('127.0.0.1', 0))
            ports = [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets:
                sock.close()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'new-run'
            command = [sys.executable, str(Path(__file__).with_name('local_demo.py')), 'serve',
                       '--state-dir', str(directory), '--ui-port', str(ports[0]),
                       '--app-port', str(ports[1]), '--synthetic-port', str(ports[2]), '--duration', '20']
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if (directory / 'snapshot.json').exists():
                        break
                    if process.poll() is not None:
                        self.fail(process.communicate(timeout=1)[1].decode())
                    time.sleep(.1)
                self.assertTrue((directory / 'snapshot.json').exists())
                status, live = loopback_request(ports[0], '/api/snapshot')
                self.assertEqual(status, 200)
                self.assertEqual(live['mode'], 'snapshot')
                asset = live['assets'][0]
                self.assertEqual(asset['collection_scope'], 'local-demo')
                self.assertEqual(len(asset['processes']), 3)
                self.assertTrue(all(p['pid'] > 0 for p in asset['processes']))
                self.assertEqual(loopback_request(ports[2], '/api/snapshot')[1]['mode'], 'demo')
                self.assertEqual(loopback_request(ports[0], '/api/local-demo/profile', {'profile': 'burst'})[0], 200)
                before = loopback_request(ports[1], '/telemetry')[1]['metrics'][0]['value']
                time.sleep(.8)
                after = loopback_request(ports[1], '/telemetry')[1]['metrics'][0]['value']
                self.assertGreater(after, before)
                old_app = next(p for p in asset['processes'] if p['name'] == 'local-demo-application')
                old_traffic = next(p for p in asset['processes'] if p['name'] == 'local-demo-traffic')
                # Commit a real order before restarting, and distinguish durable
                # rows from per-application-session counters afterwards.
                status, receipt = loopback_request(ports[1], '/checkout', {'sku': 255, 'quantity': 3})
                self.assertEqual(status, 201)
                ledger_before = loopback_request(ports[0], '/api/local-demo/orders')[1]
                self.assertTrue(any(row['id'] == receipt['order_id'] for row in ledger_before['orders']))
                prior = loopback_request(ports[1], '/telemetry')[1]
                retained = next(m['value'] for m in prior['metrics'] if m['name'] == 'local_demo_orders_retained')
                self.assertEqual(loopback_request(ports[0], '/api/local-demo/restart', {'restart': True})[0], 202)
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    fresh = loopback_request(ports[0], '/api/snapshot')[1]['assets'][0]
                    values = {m['name']: m['value'] for m in fresh['metrics']}
                    if values.get('local_demo_application_restarts_total') == 1:
                        break
                    time.sleep(.1)
                else:
                    self.fail('restart did not produce a fresh measured snapshot')
                new_app = next(p for p in fresh['processes'] if p['name'] == 'local-demo-application')
                self.assertNotEqual(new_app['id'], old_app['id'])
                self.assertEqual(next(p for p in fresh['processes'] if p['name'] == 'local-demo-traffic')['id'], old_traffic['id'])
                self.assertGreaterEqual(values['local_demo_orders_retained'], retained)
                ledger_after = loopback_request(ports[0], '/api/local-demo/orders')[1]
                self.assertNotEqual(ledger_before['instance'], ledger_after['instance'])
                durable = next(row for row in ledger_after['orders'] if row['id'] == receipt['order_id'])
                self.assertEqual((durable['sku'], durable['quantity'], durable['total_cents']), (255, 3, 11445))
                self.assertNotEqual(fresh['metrics'][0]['labels'], prior['metrics'][0]['labels'])
                self.assertTrue(any('session counters and cache reset' in e['message'] for e in fresh['events']))
                self.assertEqual(loopback_request(ports[0], '/api/local-demo')[1]['configuration']['profile'], 'steady')
                self.assertEqual(loopback_request(ports[0], '/api/local-demo/stop', {'stop': True})[0], 200)
                out, err = process.communicate(timeout=8)
                self.assertEqual(process.returncode, 0, err.decode())
                self.assertTrue(json.loads((directory / 'stopped.json').read_text())['children_reaped'])
                with self.assertRaises(OSError):
                    loopback_request(ports[1], '/telemetry')
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.communicate(timeout=8)


if __name__ == '__main__':
    unittest.main()
