#!/usr/bin/env python3
"""Isolated real-process journey. Explicit adapters; never production certification."""
import argparse
import concurrent.futures
import hashlib
import http.server
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def call(address, path='/', body=None, timeout=2):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f'http://127.0.0.1:{address}{path}', data=data,
                                 headers={'Content-Type': 'application/json', 'Authorization': 'Bearer '+os.environ['JOURNEY_TOKEN']})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.load(response)


def store(op, *args):
    result = subprocess.run([os.environ['JOURNEY_BINARY'], 'store', op, *map(str, args)],
                            capture_output=True, text=True, timeout=8)
    if result.returncode:
        raise RuntimeError('database operation unavailable or fenced: '+op)
    return json.loads(result.stdout)


def durable(path, data):
    path = Path(path)
    temporary = path.with_suffix('.tmp')
    with temporary.open('w') as output:
        json.dump(data, output)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)


def wait_for(predicate, timeout=12):
    deadline = time.monotonic()+timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, ValueError, RuntimeError) as error:
            last = error
        time.sleep(.05)
    raise AssertionError(f'condition did not converge within {timeout}s: {last}')


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # Cap concurrently admitted handlers, including slow clients.
    slots = threading.BoundedSemaphore(32)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_json(None)

    def do_POST(self):
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 <= size <= 8192:
                raise ValueError('body limit')
            self.handle_json(json.loads(self.rfile.read(size)))
        except (ValueError, OSError):
            self.send_json(400, {'error': 'invalid request'})

    def handle_json(self, body):
        if self.headers.get('Authorization') != 'Bearer '+os.environ['JOURNEY_TOKEN']:
            self.send_json(403, {'error': 'unauthorized'})
            return
        try:
            self.send_json(200, self.server.action(self.path, body))
        except Exception as error:
            # Keep test credentials, URLs and exception messages out of responses.
            self.send_json(503, {'error': type(error).__name__})

    def send_json(self, status, body):
        encoded = json.dumps(body).encode()
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
        except (OSError, TimeoutError):
            pass


def serve(address, action):
    server = Server(('127.0.0.1', address), Handler)
    server.action = action
    server.serve_forever()


def node(args):
    lock = threading.Lock()
    current = {}
    root = Path(args.root)
    state = root / f'{args.name}.json'
    generation = 0

    def action(path, body):
        nonlocal current, generation
        with lock:
            if path == '/status':
                if not current:
                    return {'ready': False}
                result = call(current['port'], '/health')
                return dict(result, port=current['port'], ready=True)
            if path == '/drain':
                old = current
                current = {}
                if old:
                    stop(old['process'])
                return {'drained': True}
            if path != '/apply' or not body:
                raise ValueError('unsupported operation')
            revision = body['revision']
            if revision not in ('A', 'B', 'BAD'):
                raise ValueError('unknown revision')
            if not args.components_only:
                store('fence', body['epoch'])
            if current and current['revision'] == revision:
                return {'unchanged': True}
            artifact = call(args.artifact, '/'+revision)
            if artifact['revision'] != revision:
                raise ValueError('artifact mismatch')
            secret = call(args.secret, '/value')
            if secret.get('available') is not True:
                raise ValueError('secret unavailable')
            generation += 1000
            candidate_port = port()
            log = (root / f'{args.name}-{generation}.log').open('a')
            process = subprocess.Popen([args.binary, 'supervise', str(candidate_port), revision,
                                        args.name, str(generation)], stdout=log, stderr=log,
                                       start_new_session=True)
            log.close()
            try:
                wait_for(lambda: call(candidate_port, '/health'), timeout=4)
                durable(state, {'revision': revision, 'generation': generation})
            except Exception:
                stop(process)
                raise
            old = current
            current = {'revision': revision, 'port': candidate_port, 'process': process}
            if old:
                stop(old['process'])
            return {'committed': revision, 'generation': generation}

    # The demo does not implement orphan reconciliation: kill/reboot gates stay not-run.
    serve(args.port, action)


def controller(args):
    while True:
        try:
            lease = store('leader', args.name)
            desired = store('get')
            for address in args.nodes:
                call(address, '/apply', {'revision': desired['revision'], 'epoch': lease['epoch']}, timeout=6)
        except Exception:
            pass  # outages observable in independent traffic/report; no fabricated success
        time.sleep(.4)


def router(args):
    index = 0
    lock = threading.Lock()

    def action(path, body):
        nonlocal index
        # Demo polling discovery, explicitly not the production snapshot/watch adapter.
        healthy = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(call, address, '/status', timeout=.5) for address in args.nodes]
            for future in futures:
                try:
                    endpoint = future.result()
                    if endpoint.get('ready'):
                        healthy.append(endpoint)
                except Exception:
                    pass
        if not healthy:
            raise RuntimeError('no ready endpoints')
        with lock:
            endpoint = healthy[index % len(healthy)]
            index += 1
        return call(endpoint['port'], '/receipt')
    serve(args.port, action)


def run(args):
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=False)
    os.environ['JOURNEY_BINARY'] = str(Path(args.binary).resolve())
    os.environ['JOURNEY_TOKEN'] = os.urandom(24).hex()
    if not args.components_only:
        store('leader', 'preflight')  # initializes production control schema
        store('init')
        time.sleep(3.1)  # expire preflight authority before controller election
    processes = {}
    logs = []
    samples = []
    done = threading.Event()
    cases = {f'J{i:02}': {'status': 'not-run', 'reason': 'requires the full Linux/platform gate described in the implementation guide'} for i in range(1, 33)}
    artifact, secret, routing = port(), port(), port()
    nodes = [port() for _ in range(3)]
    common = ['--binary', os.environ['JOURNEY_BINARY'], '--root', str(root)]

    def launch(name, role, extra):
        log = (root / (name+'.log')).open('a')
        logs.append(log)
        process = subprocess.Popen([sys.executable, __file__, role, *common, *extra],
                                   stdout=log, stderr=log, start_new_session=True)
        processes[name] = process
        return process

    def record(identifier, fn):
        started = time.monotonic()
        try:
            observations = fn()
            cases[identifier] = {'status': 'passed', 'duration_ms': round((time.monotonic()-started)*1000),
                                 'observations': observations, 'level': 'local-process-adapter'}
            print(identifier, 'PASS', flush=True)
        except Exception as error:
            cases[identifier] = {'status': 'failed', 'error': str(error)}
            raise

    def apply(revision):
        epoch = 0 if args.components_only else store('leader', 'operator')['epoch']
        for address in nodes:
            call(address, '/apply', {'revision': revision, 'epoch': epoch}, timeout=7)

    def healthy():
        return [call(address, '/status') for address in nodes]

    def traffic():
        sequence = 0
        while not done.is_set():
            started = time.monotonic()
            sequence += 1
            try:
                response = call(routing, '/receipt')
                sample = {'request_id': sequence, 'ok': True, **response}
            except Exception:
                sample = {'request_id': sequence, 'ok': False}
            sample.update(at=time.time(), latency_ms=(time.monotonic()-started)*1000)
            samples.append(sample)
            done.wait(.05)

    observer = None
    try:
        launch('artifact', 'artifact', ['--port', str(artifact)])
        launch('secret', 'secret', ['--port', str(secret)])
        wait_for(lambda: call(artifact, '/A'))
        wait_for(lambda: call(secret, '/value'))
        for i, address in enumerate(nodes):
            launch(f'node-{i}', 'node', ['--name', f'node-{i}', '--port', str(address), '--artifact', str(artifact), '--secret', str(secret), *(['--components-only'] if args.components_only else [])])
            wait_for(lambda a=address: call(a, '/status'))
        apply('A')
        launch('router', 'router', ['--port', str(routing), '--nodes', *map(str, nodes)])
        wait_for(lambda: call(routing))
        observer = threading.Thread(target=traffic)
        observer.start()
        def deployment():
            values = healthy()
            assert len({v['node'] for v in values}) == 3
            assert all(v['revision'] == 'A' for v in values)
            return values
        record('J01', deployment)
        def panic():
            old = healthy()[0]
            result = call(old['port'], '/panic')
            new = call(old['port'], '/receipt')
            assert result['isolated'] and old['pid'] == new['pid'] and old['generation'] == new['generation']
            return {'before': old, 'after': new}
        record('J02', panic)
        def crash():
            old = healthy()[0]
            os.kill(old['pid'], signal.SIGKILL)
            new = wait_for(lambda: (v if (v := call(nodes[0], '/status'))['generation'] > old['generation'] else None))
            assert new['pid'] != old['pid']
            return {'before': old, 'after': new}
        record('J04', crash)
        def bad():
            try:
                call(nodes[0], '/apply', {'revision': 'BAD', 'epoch': 0 if args.components_only else store('leader','operator')['epoch']}, timeout=7)
            except urllib.error.HTTPError as error:
                assert error.code == 503
            else:
                raise AssertionError('bad revision accepted')
            assert all(v['revision'] == 'A' for v in healthy())
            assert not any(s.get('revision') == 'BAD' for s in samples)
            return {'bad_revision_routed': False, 'old_revision': 'A'}
        record('J15', bad)
        def outage(name, address):
            stop(processes[name])
            try:
                call(nodes[0], '/apply', {'revision':'B','epoch':0 if args.components_only else store('leader','operator')['epoch']}, timeout=7)
            except urllib.error.HTTPError:
                pass
            else:
                raise AssertionError('new deployment succeeded without provider')
            assert call(routing)['revision'] == 'A'
            launch(name, name, ['--port', str(address)])
            wait_for(lambda: call(address))
            return {'new_deployment_rejected': True, 'existing_service': 'A'}
        record('J17', lambda: outage('artifact', artifact))
        record('J20', lambda: outage('secret', secret))
        def rolling():
            apply('B')
            values = healthy()
            assert all(v['revision'] == 'B' for v in values)
            return values
        record('J16', rolling)
        if not args.components_only:
            store('set', 'B')
            time.sleep(3.1)
            for name in ('controller-1', 'controller-2'):
                launch(name, 'controller', ['--name', name, '--nodes', *map(str, nodes)])
            wait_for(lambda: (v if (v := store('leader-state'))['holder'].startswith('controller-') and v['active'] else None))
            def leader_failover():
                old = store('leader-state')
                leader = processes[old['holder']]
                os.killpg(leader.pid, signal.SIGKILL)
                leader.wait(timeout=3)
                new = wait_for(lambda: (v if (v := store('leader-state'))['epoch'] > old['epoch'] and v['active'] else None))
                assert new['holder'] != old['holder']
                try:
                    call(nodes[0], '/apply', {'revision':'A','epoch':old['epoch']})
                except urllib.error.HTTPError as error:
                    assert error.code == 503
                else:
                    raise AssertionError('stale controller accepted')
                assert call(routing)['revision'] == 'B'
                return {'old':old,'new':new,'stale_controller_rejected':True}
            record('J10', leader_failover)
            def control_outage():
                stop(processes['controller-1'])
                stop(processes['controller-2'])
                values = [call(routing) for _ in range(12)]
                assert all(v['revision'] == 'B' for v in values)
                return {'successful_requests_without_controllers':len(values)}
            record('J11', control_outage)

        if args.database_container:
            def database_outage():
                podman = shutil.which('podman')
                details = json.loads(subprocess.check_output([podman, 'inspect', args.database_container], text=True))[0]
                assert details['Config']['Labels'].get('faultkeep.demo') == 'service-journey', 'refusing unrelated container'
                subprocess.run([podman, 'pause', args.database_container], check=True, stdout=subprocess.DEVNULL)
                started = time.monotonic()
                try:
                    try:
                        store('get')
                    except (RuntimeError, subprocess.TimeoutExpired):
                        pass
                    else:
                        raise AssertionError('paused database unexpectedly answered')
                    assert time.monotonic()-started < 10
                    assert call(routing)['revision'] == 'B'
                finally:
                    subprocess.run([podman, 'unpause', args.database_container], check=True, stdout=subprocess.DEVNULL)
                wait_for(lambda: store('get'))
                return {'query_deadline_seconds':8, 'data_plane_continued':True, 'scope':'helper-process deadline, not driver socket-timeout certification'}
            record('J12', database_outage)
        def router_restart():
            stop(processes['router'])
            launch('router', 'router', ['--port', str(routing), '--nodes', *map(str, nodes)])
            result = wait_for(lambda: call(routing))
            assert result['revision'] == 'B'
            return {'recovered': result, 'discovery': 'demo polling; watch-gap gate not covered'}
        record('J14', router_restart)
        def stubborn_shutdown():
            old = healthy()[0]
            assert call(old['port'], '/ignore-term')['ignoring_term']
            started = time.monotonic()
            call(nodes[0], '/drain', {}, timeout=5)
            elapsed = time.monotonic()-started
            try:
                os.kill(old['pid'], 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError('uncooperative child was not reaped')
            assert elapsed < 4
            assert 'Signal(9)' in ''.join(p.read_text() for p in root.glob('node-0-*.log'))
            return {'old_pid':old['pid'],'forced_and_reaped':True,'elapsed_seconds':elapsed}
        record('J05', stubborn_shutdown)
        def drain():
            call(nodes[0], '/drain', {})
            assert not call(nodes[0], '/status')['ready']
            values = [call(routing) for _ in range(8)]
            assert all(v['node'] != 'node-0' for v in values)
            return {'remaining_replicas': 2, 'responses': values}
        record('J28', drain)
    finally:
        done.set()
        if observer:
            observer.join(timeout=4)
        for address in nodes:
            try:
                call(address, '/drain', {})
            except Exception:
                pass
        for process in reversed(list(processes.values())):
            stop(process)
        for log in logs:
            log.close()
        (root/'traffic.jsonl').write_text(''.join(json.dumps(sample)+'\n' for sample in samples))
        report = {'schema_version': 1, 'mode': 'component-process' if args.components_only else 'postgres-process',
                  'release_eligible': False, 'binary_sha256': hashlib.sha256(Path(args.binary).read_bytes()).hexdigest(),
                  'cases': cases, 'traffic_samples': len(samples), 'traffic_errors': sum(not s['ok'] for s in samples),
                  'platform': sys.platform, 'python': sys.version, 'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  'limitations': ['demo adapters, not production daemons', 'no Linux node power loss/cgroup/HA/soak certification', 'see guide for all required gates']}
        durable(root/'report.json', report)
        print('Evidence:', root/'report.json')
    if args.require_full and any(c['status'] != 'passed' for c in cases.values()):
        raise SystemExit('full gate incomplete: required scenarios not run')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=['run','node','router','controller','artifact','secret'])
    parser.add_argument('--binary', required=True)
    parser.add_argument('--root', required=True)
    parser.add_argument('--port', type=int)
    parser.add_argument('--name')
    parser.add_argument('--nodes', type=int, nargs='+', default=[])
    parser.add_argument('--artifact', type=int)
    parser.add_argument('--secret', type=int)
    parser.add_argument('--components-only', action='store_true')
    parser.add_argument('--database-container', help='owned Podman demo container; enables pause injection')
    parser.add_argument('--require-full', action='store_true')
    args = parser.parse_args()
    if args.role == 'run':
        run(args)
    elif args.role == 'node':
        node(args)
    elif args.role == 'controller':
        controller(args)
    elif args.role == 'router':
        router(args)
    elif args.role == 'artifact':
        serve(args.port, lambda path, body: {'revision':path.strip('/'), 'kind':'demo-metadata'})
    elif args.role == 'secret':
        serve(args.port, lambda path, body: {'available':True, 'version':1})


if __name__ == '__main__':
    main()
