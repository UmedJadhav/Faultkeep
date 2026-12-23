import copy
import http.client
import json
import os
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from model import DEMO_TIME, MAX_BYTES, demo, normalize
from server import BoundedHTTPServer, handler, read_snapshot


class ModelTests(unittest.TestCase):
    def test_deterministic_fixture_and_frontend_contract(self):
        self.assertEqual(demo(), demo())
        fixture = json.loads((Path(__file__).parent / 'frontend/src/demo-fixture.json').read_text())
        self.assertEqual(fixture, {'mode':'demo', 'served_at':DEMO_TIME, 'assets':demo(), 'errors':[]})

    def test_missing_values_stay_null(self):
        asset = demo()[5]
        self.assertIsNone(asset['asset']['cpu_percent'])
        self.assertEqual(asset['processes'], [])
        self.assertEqual(asset['metrics'], [])

    def test_allowlist(self):
        asset = demo()[0]
        asset['secret'] = 'not exported'
        asset['asset']['password'] = 'not exported'
        result = normalize(asset, now=DEMO_TIME)
        self.assertNotIn('secret', result)
        self.assertNotIn('password', result['asset'])

    def test_reject_bad_boundaries(self):
        for variant in ['cycle', 'orphan', 'plugin', 'duplicate', 'future', 'boolean', 'fraction', 'nan', 'source', 'large']:
            with self.subTest(variant=variant):
                a = demo()[0]
                if variant == 'cycle': a['processes'][0]['parent_id'] = a['processes'][1]['id']
                if variant == 'orphan': a['processes'][0]['parent_id'] = 'missing'
                if variant == 'plugin': a['processes'][0]['plugin_ids'] = ['missing']
                if variant == 'duplicate': a['plugins'].append(copy.deepcopy(a['plugins'][0]))
                if variant == 'future': a['observed_at'] = DEMO_TIME + 1000
                if variant == 'boolean': a['processes'][0]['pid'] = True
                if variant == 'fraction': a['processes'][0]['pid'] = 1.5
                if variant == 'nan': a['asset']['cpu_percent'] = float('nan')
                if variant == 'source': a['source'] = ''
                if variant == 'large': a['plugins'][0]['current_generation'] = 2**54
                with self.assertRaises(ValueError): normalize(a, now=DEMO_TIME)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'snapshot.json'
        self.server = BoundedHTTPServer(('127.0.0.1', 0), handler([self.path], False))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def request(self, path='/api/snapshot', headers=None, method='GET'):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        conn.close()
        return result

    def test_missing_source_is_partial_error_not_demo(self):
        status, _, body = self.request()
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(data['mode'], 'snapshot')
        self.assertEqual(data['assets'], [])
        self.assertEqual(len(data['errors']), 1)
        self.assertNotIn(str(self.path), body.decode())

    def test_oversized_source_is_rejected(self):
        self.path.write_bytes(b' ' * (MAX_BYTES + 1))
        self.assertEqual(len(json.loads(self.request()[2])['errors']), 1)

    def test_symlink_and_directory_sources_are_withheld(self):
        target = Path(self.tmp.name) / 'real.json'
        target.write_text(json.dumps(demo()[0]))
        self.path.symlink_to(target)
        for source in ('symlink', 'directory'):
            with self.subTest(source=source):
                if source == 'directory':
                    self.path.unlink()
                    self.path.mkdir()
                status, _, body = self.request()
                result = json.loads(body)
                self.assertEqual(status, 200)
                self.assertEqual(result['assets'], [])
                self.assertEqual(len(result['errors']), 1)
                self.assertNotIn(str(self.path), body.decode())

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFO support')
    def test_fifo_without_writer_is_rejected_without_blocking(self):
        os.mkfifo(self.path)
        # An independent child deadline makes a blocking-open regression fail
        # without stranding a request thread or hanging test teardown.
        result = subprocess.run(
            [sys.executable, '-c',
             'import sys; from pathlib import Path; from server import read_snapshot\n'
             'try: read_snapshot(Path(sys.argv[1]))\n'
             'except (OSError, ValueError): sys.exit(0)\n'
             'sys.exit(1)', str(self.path)],
            cwd=Path(__file__).parent, timeout=3, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_bounded_regular_snapshot_bytes_are_preserved(self):
        self.path.write_bytes(b'{}')
        self.assertEqual(read_snapshot(self.path), b'{}')

    def test_snapshot_change_during_read_is_rejected(self):
        self.path.write_bytes(b'{}')
        before = self.path.stat()
        after = SimpleNamespace(st_size=before.st_size,
                                st_mtime_ns=before.st_mtime_ns + 1,
                                st_ctime_ns=before.st_ctime_ns)
        with patch('server.os.fstat', side_effect=[before, after]):
            with self.assertRaisesRegex(ValueError, 'changed while reading'):
                read_snapshot(self.path)

    def test_snapshot_and_security_headers(self):
        a = demo()[0]
        a['observed_at'] = time.time() - 4
        for event in a['events']:
            event['at'] = a['observed_at'] - 20
        self.path.write_text(json.dumps(a))
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['assets'][0]['source'], a['source'])
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(headers['Cache-Control'], 'no-store')

    def test_reject_cross_site_host_and_mutation(self):
        self.assertEqual(self.request(headers={'Host':'attacker.example'})[0], 403)
        self.assertEqual(self.request(headers={'Origin':'https://attacker.example'})[0], 403)
        self.assertEqual(self.request(headers={'Sec-Fetch-Site':'cross-site'})[0], 403)
        self.assertEqual(self.request(method='POST')[0], 501)
        self.assertEqual(self.request('/assets/../../server.py')[0], 404)
        self.assertEqual(self.request('/api/proxy?url=http://example.com')[0], 404)


class HttpResourceTests(unittest.TestCase):
    def setUp(self):
        self.server = BoundedHTTPServer(('127.0.0.1', 0), handler([], False),
                                        max_connections=2, request_seconds=0.5)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.clients = []

    def tearDown(self):
        for client in self.clients:
            client.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.assertFalse(self.thread.is_alive())
        self.wait_workers(0)

    def connect(self):
        client = socket.create_connection(self.server.server_address, timeout=2)
        self.clients.append(client)
        return client

    def wait_workers(self, count):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with self.server._request_lock:
                if len(self.server._requests) == count:
                    return
            threading.Event().wait(0.005)
        self.fail(f'worker count did not reach {count}')

    def assert_healthy(self):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        try:
            conn.request('GET', '/api/snapshot')
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())['mode'], 'snapshot')
        finally:
            conn.close()

    def test_idle_connections_are_bounded_and_slots_recover(self):
        first, second = self.connect(), self.connect()
        self.wait_workers(2)
        excess = self.connect()
        try:
            self.assertEqual(excess.recv(1), b'')
        except ConnectionResetError:
            pass
        first.close()
        second.close()
        self.wait_workers(0)
        self.assert_healthy()

    def test_trickled_headers_cannot_extend_absolute_deadline(self):
        client = self.connect()
        self.wait_workers(1)
        client.sendall(b'GET /api/snapshot HTTP/1.1\r\nX-Slow: ')
        started = time.monotonic()
        # Each write is comfortably inside the socket idle timeout, but the
        # overall request must still expire before headers are completed.
        while time.monotonic() - started < 0.8:
            try:
                client.sendall(b'x')
            except OSError:
                break
            threading.Event().wait(0.025)
        try:
            self.assertEqual(client.recv(1), b'')
        except ConnectionResetError:
            pass
        self.assertLess(time.monotonic() - started, 1.5)
        self.wait_workers(0)
        self.assert_healthy()

    def test_close_disconnects_idle_clients_without_waiting_for_deadline(self):
        self.server._request_seconds = 30
        client = self.connect()
        self.wait_workers(1)
        self.server.shutdown()
        started = time.monotonic()
        self.server.server_close()
        self.assertEqual(client.recv(1), b'')
        self.wait_workers(0)
        self.assertLess(time.monotonic() - started, 1)

    def test_expired_socket_does_not_release_a_still_busy_worker(self):
        release = threading.Event()

        class WaitingHandler(handler([], False)):
            def do_GET(self):
                release.wait(timeout=3)

        self.server.RequestHandlerClass = WaitingHandler
        try:
            first, second = self.connect(), self.connect()
            for client in (first, second):
                client.sendall(b'GET / HTTP/1.0\r\n\r\n')
            self.wait_workers(2)
            for client in (first, second):
                self.assertEqual(client.recv(1), b'')
            # Socket expiry is not worker cancellation. No extra worker may
            # enter while the two handlers are still doing simulated disk I/O.
            self.wait_workers(2)
            excess = self.connect()
            try:
                self.assertEqual(excess.recv(1), b'')
            except ConnectionResetError:
                pass
        finally:
            release.set()
        self.wait_workers(0)
        self.server.RequestHandlerClass = handler([], False)
        self.assert_healthy()


if __name__ == '__main__': unittest.main()
