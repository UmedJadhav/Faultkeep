import http.client
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from collect_agent import collect, fetch_metrics, parse_metrics, publish
from model import MAX_BYTES
from server import BoundedHTTPServer, handler

METRICS = '''faultkeep_agent_health_status{state="not_live"} 0
faultkeep_agent_health_status{state="not_ready"} 0
faultkeep_agent_health_status{state="degraded"} 1
faultkeep_agent_health_status{state="ready"} 0
faultkeep_ipc_connections 1
faultkeep_plugin_desired_generation{plugin="worker-a"} 7
faultkeep_plugin_current_generation{plugin="worker-a"} 0
faultkeep_plugin_lifecycle_state{plugin="worker-a",state="starting"} 1
'''


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.output = Path(self.tmp.name) / 'asset.json'
        self.servers = []

    def tearDown(self):
        for server, thread in self.servers:
            server.shutdown()
            server.server_close()
            thread.join()
        self.tmp.cleanup()

    def serve(self, cls):
        server = BoundedHTTPServer(('127.0.0.1', 0), cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        return server.server_port

    def source(self, body=METRICS, status=200, delay=0, content_length=None):
        class Source(BaseHTTPRequestHandler):
            def do_GET(self):
                time.sleep(delay)
                data = body.encode()
                try:
                    self.send_response(status)
                    self.send_header('Content-Type', 'text/plain; version=0.0.4')
                    self.send_header('Content-Length', content_length if content_length is not None else str(len(data)))
                    self.send_header('Location', 'http://192.0.2.1/private')
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            def log_message(self, *_args):
                pass
        return self.serve(Source)

    def test_end_to_end_scrape_publish_and_companion_http(self):
        port = self.source()
        before = time.time()
        with patch.dict(os.environ, {'HTTP_PROXY': 'http://192.0.2.1:1', 'ALL_PROXY': 'http://192.0.2.1:1', 'NO_PROXY': ''}):
            snapshot = collect(port, 'node-a', kind='vm')
        self.assertGreaterEqual(snapshot['observed_at'], before)
        self.assertLessEqual(snapshot['observed_at'], time.time())
        self.assertEqual(snapshot['plugins'][0]['current_generation'], None)
        self.assertFalse(any(m['name'] == 'faultkeep_plugin_current_generation' for m in snapshot['metrics']))
        self.assertEqual(snapshot['plugins'][0]['desired_generation'], 7)
        self.assertEqual(snapshot['plugins'][0]['state'], 'starting')
        self.assertEqual(snapshot['processes'], [])
        self.assertEqual(snapshot['events'], [])
        self.assertIsNone(snapshot['asset']['cpu_percent'])
        self.assertEqual(snapshot['asset']['health'], 'unknown')
        self.assertIsNone(snapshot['asset']['memory_used_bytes'])
        publish(snapshot, self.output)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        ui = self.serve(handler([self.output], False))
        conn = http.client.HTTPConnection('127.0.0.1', ui, timeout=2)
        conn.request('GET', '/api/snapshot')
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        envelope = json.loads(response.read())
        conn.close()
        self.assertEqual(envelope['mode'], 'snapshot')
        self.assertEqual(envelope['assets'], [snapshot])
        self.assertEqual(envelope['errors'], [])

    def test_scrape_timestamp_is_start_not_response_finish(self):
        port = self.source(delay=0.08)
        snapshot = collect(port, 'node-a')
        self.assertGreater(time.time() - snapshot['observed_at'], 0.07)

    def test_rejects_redirects_and_invalid_destinations(self):
        with self.assertRaises(ValueError):
            fetch_metrics(self.source(status=302))
        for port, path in [(0, '/metrics'), (70000, '/metrics'), (7081, '//evil?secret=x'), (7081, '/ready'), (7081, '/metrics\r\nX: y')]:
            with self.subTest(port=port, path=path), self.assertRaises(ValueError):
                fetch_metrics(port, path)

    def test_total_deadline_interrupts_slow_headers(self):
        before = time.monotonic()
        with self.assertRaises((OSError, ValueError, http.client.HTTPException)):
            fetch_metrics(self.source(delay=0.4), timeout=0.08)
        self.assertLess(time.monotonic() - before, 0.3)

    def test_total_deadline_interrupts_trickled_body(self):
        class Slow(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', '100')
                self.end_headers()
                try:
                    for _ in range(100):
                        self.wfile.write(b'x')
                        self.wfile.flush()
                        time.sleep(0.02)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            def log_message(self, *_args):
                pass
        port = self.serve(Slow)
        before = time.monotonic()
        with self.assertRaises((OSError, ValueError, http.client.HTTPException)):
            fetch_metrics(port, timeout=0.1)
        self.assertLess(time.monotonic() - before, 0.35)

    def test_rejects_body_and_cardinality_limits(self):
        with self.assertRaises(ValueError):
            fetch_metrics(self.source(' ' * (MAX_BYTES + 1)))
        with self.assertRaises(ValueError):
            parse_metrics(METRICS + ''.join(f'faultkeep_plugin_current_generation{{plugin="p{i}"}} 1\n' for i in range(4096)))

    def test_rejects_oversized_or_noncanonical_content_length(self):
        for value in ('9' * 1000, '0' * 1000, '01', str(MAX_BYTES + 1)):
            with self.subTest(length=len(value)), self.assertRaises(ValueError):
                fetch_metrics(self.source(content_length=value))

    def test_allowlists_families_and_labels(self):
        metrics, _, _ = parse_metrics(METRICS + 'arbitrary_secret{token="do-not-export"} 1\n')
        self.assertNotIn('do-not-export', json.dumps(metrics))
        metrics, _, _ = parse_metrics(METRICS + 'faultkeep_plugin_readiness_latency_milliseconds{plugin="worker-a"} 0\n')
        self.assertFalse(any('readiness_latency' in m['name'] for m in metrics))
        for line in ['faultkeep_ipc_connections{token="credential"} 1',
                     'faultkeep_plugin_exits_total{cause="credential"} 1',
                     'faultkeep_plugin_current_generation{plugin="bad identity"} 1']:
            with self.subTest(line=line), self.assertRaises(ValueError):
                parse_metrics(METRICS + line + '\n')

    def test_runtime_proxies_and_uninstrumented_defaults_are_not_measurements(self):
        ignored = ['faultkeep_runtime_runnable', 'faultkeep_runtime_mailbox_depth',
                   'faultkeep_runtime_poll_latency_microseconds', 'faultkeep_ipc_pending_requests',
                   'faultkeep_sync_attempts_total']
        metrics, _, _ = parse_metrics(METRICS + ''.join(name + ' 0\n' for name in ignored)
            + 'faultkeep_driver_in_flight{driver="completion"} 0\n')
        self.assertFalse(any(m['name'] in ignored or 'driver_' in m['name'] for m in metrics))

    def test_rejects_contradictions_and_unsafe_values(self):
        for extra in ['faultkeep_plugin_lifecycle_state{plugin="worker-a",state="ready"} 1',
                      'faultkeep_ipc_connections 4',
                      'faultkeep_agent_health_status{state="ready"} 1',
                      'faultkeep_ipc_connections NaN',
                      'faultkeep_ipc_connections -1',
                      'faultkeep_plugin_current_generation{plugin="b"} 9007199254740992']:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                parse_metrics(METRICS + extra + '\n')
        with self.assertRaises(ValueError):
            parse_metrics(METRICS.replace('state="ready"} 0', 'state="ready"} 1'))
        with self.assertRaises(ValueError):
            parse_metrics('faultkeep_runtime_runnable 1\n')
        with self.assertRaisesRegex(ValueError, 'partial plugin'):
            parse_metrics(METRICS.replace('faultkeep_plugin_current_generation{plugin="worker-a"} 0\n', ''))

    def test_bounds_numeric_lexeme_before_integer_conversion(self):
        for digits in ('9' * 100000, '0' * 100000, '01', '90071992547409920'):
            with self.subTest(length=len(digits)), patch('collect_agent.int', create=True, side_effect=AssertionError('conversion must not run')):
                with self.assertRaisesRegex(ValueError, 'noncanonical or oversized'):
                    parse_metrics('faultkeep_ipc_connections ' + digits + '\n')

    @unittest.skipUnless(os.environ.get('FAULTKEEP_EXPORTER_PROBE'), 'compile exporter_probe.rs and set FAULTKEEP_EXPORTER_PROBE')
    def test_actual_rust_exporter_and_partial_budget(self):
        probe = os.environ['FAULTKEEP_EXPORTER_PROBE']
        body = subprocess.check_output([probe], text=True, timeout=5)
        self.assertIn('faultkeep_plugin_readiness_latency_milliseconds{plugin="worker-a"} 0', body)
        snapshot = collect(self.source(body), 'exporter-contract-test')
        self.assertEqual(snapshot['asset']['health'], 'unknown')
        self.assertEqual(snapshot['plugins'][0]['current_generation'], None)
        self.assertEqual(snapshot['plugins'][0]['desired_generation'], 7)
        self.assertEqual(snapshot['plugins'][0]['state'], 'starting')
        self.assertFalse(any('readiness_latency' in m['name'] for m in snapshot['metrics']))
        partial = subprocess.check_output([probe, 'partial'], text=True, timeout=5)
        with self.assertRaisesRegex(ValueError, 'partial plugin'):
            parse_metrics(partial)

    def test_failure_preserves_last_snapshot_and_timestamp(self):
        snapshot = collect(self.source(), 'node-a')
        publish(snapshot, self.output)
        original = self.output.read_bytes()
        bad_port = self.source('invalid upstream secret')
        result = subprocess.run([sys.executable, str(Path(__file__).with_name('collect_agent.py')),
            '--port', str(bad_port), '--asset-id', 'node-a', '--output', str(self.output)],
            capture_output=True, timeout=4)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(b'secret', result.stdout + result.stderr)
        self.assertEqual(self.output.read_bytes(), original)
        with patch('collect_agent.os.replace', side_effect=OSError('disk failure')):
            with self.assertRaises(OSError):
                publish(snapshot, self.output)
        self.assertEqual(self.output.read_bytes(), original)
        self.assertEqual(list(self.output.parent.glob('.faultkeep-*')), [])


if __name__ == '__main__':
    unittest.main()
