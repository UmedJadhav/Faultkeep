#!/usr/bin/env python3
"""Read-only, loopback-only Faultkeep companion. Python standard library only."""
import argparse
import json
import mimetypes
import os
import stat
import socket
import threading
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import time

from model import MAX_BYTES, DEMO_TIME, demo, normalize

STATIC = Path(__file__).parent / 'frontend' / 'dist'


class BoundedHTTPServer(ThreadingHTTPServer):
    """Local inspector only: bounded workers and absolute socket lifetimes.

    A socket deadline does not cancel filesystem I/O. Such a worker retains its
    admission slot until it exits, bounding accumulation even on a stalled disk.
    Excess connections are closed without allocating a worker or writing a body.
    """
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, handler_class, *, max_connections=8,
                 request_seconds=10.0):
        if (type(max_connections) is not int or max_connections < 1
                or not 0 < request_seconds <= 60):
            raise ValueError('invalid HTTP resource limits')
        self._slots = threading.BoundedSemaphore(max_connections)
        self._request_lock = threading.Lock()
        self._requests = {}
        self._request_seconds = request_seconds
        super().__init__(address, handler_class)

    @staticmethod
    def _expire(request):
        try:
            request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # Already closed by the handler or server shutdown.

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        timer = threading.Timer(self._request_seconds, self._expire, (request,))
        timer.daemon = True
        with self._request_lock:
            self._requests[request] = timer
        try:
            request.settimeout(self._request_seconds)
            timer.start()
            super().process_request(request, client_address)
        except BaseException:
            self._release(request)
            self.shutdown_request(request)
            raise

    def _release(self, request):
        with self._request_lock:
            timer = self._requests.pop(request, None)
        if timer is not None:
            timer.cancel()
            self._slots.release()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request)

    def server_close(self):
        with self._request_lock:
            requests = list(self._requests)
        for request in requests:
            self._expire(request)
        super().server_close()


def read_snapshot(path):
    """Read a bounded regular file; publishers should replace files atomically.

    The final path component cannot be a symlink. Parent directories remain
    trusted operator configuration. Nonblocking open prevents a FIFO without a
    writer from hanging before its descriptor can be checked.
    """
    if not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_NONBLOCK'):
        raise ValueError('safe snapshot file access is unavailable')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise ValueError('snapshot must be a bounded regular file')
        data = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        if (len(data) > MAX_BYTES or len(data) != before.st_size
                or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError('snapshot changed while reading')
    return data


def handler(snapshot_paths, demo_mode):
    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try:
                super().handle()
            except (TimeoutError, ConnectionError):
                pass  # Client disconnect or the absolute socket deadline.

        def do_GET(self):
            expected = f'127.0.0.1:{self.server.server_port}'
            if self.headers.get('Host') != expected or self.headers.get('Sec-Fetch-Site') == 'cross-site':
                self.respond(403, b'Forbidden', 'text/plain')
                return
            origin = self.headers.get('Origin')
            if origin and origin != 'http://' + expected:
                self.respond(403, b'Forbidden', 'text/plain')
                return
            if self.path == '/api/snapshot':
                assets, errors = [], []
                if demo_mode:
                    assets = demo()
                else:
                    for i, path in enumerate(snapshot_paths):
                        try:
                            data = read_snapshot(path)
                            assets.append(normalize(json.loads(data)))
                        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
                            errors.append(f'Source {i+1}: unavailable or invalid snapshot')
                ids = [item['asset']['id'] for item in assets]
                if len(ids) != len(set(ids)):
                    assets = []
                    errors.append('Duplicate asset IDs: inventory withheld')
                body = json.dumps({'mode': 'demo' if demo_mode else 'snapshot', 'served_at': DEMO_TIME if demo_mode else time.time(),
                                   'assets': assets, 'errors': errors}, allow_nan=False).encode()
                if len(body) > 16 * 1024 * 1024:
                    self.respond(413, b'Snapshot response exceeds 16 MiB', 'text/plain')
                    return
                self.respond(200, body, 'application/json')
                return
            path = urlsplit(self.path).path
            # Serve only Vite's build entry and hashed assets; no directory listing or SPA path fallback.
            if path != '/' and not path.startswith('/assets/'):
                self.respond(404, b'Not found', 'text/plain')
                return
            target = (STATIC / ('index.html' if path == '/' else path.lstrip('/'))).resolve()
            if not target.is_relative_to(STATIC.resolve()) or not target.is_file():
                self.respond(404, b'Build the React app first; see companion/README.md', 'text/plain')
                return
            self.respond(200, target.read_bytes(), mimetypes.guess_type(target.name)[0] or 'application/octet-stream')

        def respond(self, code, body, content_type):
            self.send_response(code)
            self.send_header('Content-Type', content_type + '; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--demo', action='store_true')
    mode.add_argument('--snapshot', type=Path, action='append', help='repeat for each BM/VM collector snapshot')
    parser.add_argument('--port', type=int, default=8765)
    args = parser.parse_args()
    if args.snapshot and len(args.snapshot) > 128:
        parser.error('at most 128 assets per local inspector')
    server = BoundedHTTPServer(('127.0.0.1', args.port), handler(args.snapshot or [], args.demo))
    print(f'Faultkeep companion: http://127.0.0.1:{server.server_port} ({"DEMO" if args.demo else "SNAPSHOT"}, read-only)', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
