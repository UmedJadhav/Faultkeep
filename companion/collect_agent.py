#!/usr/bin/env python3
"""Collect the existing same-host agent metrics contract into a private snapshot."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import time

from model import MAX_BYTES, identity, normalize

# Exact stable names from faultkeep-agent/src/telemetry.rs. Arbitrary families
# and labels never reach the browser. No controller/session credentials are read.
# Audited against daemon.rs/telemetry.rs: runtime task/mailbox values are plugin
# proxies; driver/sync/pending IPC fields are uninstrumented defaults. Exclude
# them, including zero, instead of claiming those subsystems were measured.
PLAIN = {'plugin_restarts_total', 'ipc_connections',
         'agent_reconciliation_duration_milliseconds', 'agent_reconciliation_errors_total'}
FAMILIES = {f'faultkeep_{name}': set() for name in PLAIN}
FAMILIES.update({
    'faultkeep_plugin_desired_generation': {'plugin'},
    'faultkeep_plugin_current_generation': {'plugin'},
    'faultkeep_plugin_lifecycle_state': {'plugin', 'state'},
    'faultkeep_plugin_exits_total': {'cause'},
    'faultkeep_agent_health_status': {'state'},
})
HEALTH = {'ready', 'degraded', 'not_ready', 'not_live'}
LIFECYCLE = {'ready', 'starting', 'disabled', 'failed'}
LINE = re.compile(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? ([0-9]+)')
LABEL = re.compile(r'([a-z_]+)=("(?:[^"\\]|\\["\\])*")(?:,|$)')


def fetch_metrics(port, path='/metrics', timeout=3):
    """Literal IPv4 loopback, no proxy/redirect support, wall-clock deadline."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid port')
    if not re.fullmatch(r'/[a-z0-9/_-]{0,62}', path) or path in ('/live', '/ready'):
        raise ValueError('invalid metrics path')
    started = time.monotonic()
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    timer = response = None
    try:
        conn.connect()
        sock = conn.sock
        def interrupt():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError('scrape deadline')
        timer = threading.Timer(remaining, interrupt)
        timer.daemon = True
        timer.start()
        conn.request('GET', path, headers={'Accept': 'text/plain', 'Connection': 'close'})
        response = conn.getresponse()
        length = response.getheader('Content-Length', '')
        if (response.status != 200 or len(length) > 7 or not length.isascii() or not length.isdecimal()
                or (len(length) > 1 and length[0] == '0')
                or int(length) > MAX_BYTES or response.getheader('Transfer-Encoding')
                or response.getheader('Content-Encoding') not in (None, 'identity')
                or response.getheader('Content-Type', '').split(';')[0] != 'text/plain'):
            raise ValueError('unsupported metrics response')
        body = response.read(MAX_BYTES + 1)
        if len(body) != int(length) or time.monotonic() - started >= timeout:
            raise ValueError('incomplete or expired scrape')
        return body.decode('ascii')
    finally:
        if timer:
            timer.cancel()
        if response:
            response.close()
        conn.close()


def parse_metrics(body):
    if len(body.encode('utf-8')) > MAX_BYTES:
        raise ValueError('metrics too large')
    metrics, plugins, health, seen, plugin_fields = [], {}, {}, set(), {}
    for line in body.splitlines():
        if not line or line.startswith('#'):
            continue
        name = re.split(r'[{\s]', line, maxsplit=1)[0]
        if name not in FAMILIES:
            continue
        match = LINE.fullmatch(line)
        if not match:
            raise ValueError('invalid metric sample')
        labels, position = {}, 0
        raw = match[2] or ''
        if raw.endswith(','):
            raise ValueError('invalid trailing label separator')
        while position < len(raw):
            label = LABEL.match(raw, position)
            if not label or label[1] in labels:
                raise ValueError('invalid metric labels')
            value = json.loads(label[2])
            if not value or len(value) > 63 or not value.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise ValueError('invalid metric label value')
            labels[label[1]] = value
            position = label.end()
        if set(labels) != FAMILIES[name]:
            raise ValueError('unexpected metric labels')
        # Exporter plugin identifiers are operational IDs, not arbitrary text.
        if 'plugin' in labels and not re.fullmatch(r'[A-Za-z0-9_.-]{1,63}', labels['plugin']):
            raise ValueError('unsupported plugin identity')
        constants = {'driver': 'completion', 'cause': 'health_or_exit'}
        if any(k in labels and labels[k] != v for k, v in constants.items()):
            raise ValueError('unexpected bounded label')
        if 'outcome' in labels and labels['outcome'] != ('success' if name.endswith('publish_total') else 'rollback'):
            raise ValueError('unexpected outcome')
        key = (name, tuple(sorted(labels.items())))
        if key in seen or len(seen) >= 4096:
            raise ValueError('duplicate or excessive metrics')
        seen.add(key)
        digits = match[3]
        if len(digits) > 16 or (len(digits) > 1 and digits[0] == '0'):
            raise ValueError('noncanonical or oversized integer')
        value = int(digits)
        if value > 2**53 - 1:
            raise ValueError('unsafe metric integer')
        # Zero generations are absence sentinels, not plotted observations.
        if not name.endswith('_generation') or value != 0:
            metrics.append({'name': name, 'value': value, 'labels': ','.join(
                f'{k}={json.dumps(v)}' for k, v in sorted(labels.items()))})
        if name == 'faultkeep_agent_health_status':
            if labels['state'] not in HEALTH or value not in (0, 1):
                raise ValueError('invalid health')
            health[labels['state']] = value
        if 'plugin' in labels:
            plugin_fields.setdefault(labels['plugin'], set()).add(name)
            plugin = plugins.setdefault(labels['plugin'], {'id': labels['plugin'],
                'state': 'unknown', 'desired_generation': None, 'current_generation': None})
            if name.endswith('_generation'):
                field = 'desired_generation' if name.endswith('_desired_generation') else 'current_generation'
                plugin[field] = value or None  # Exporter uses zero for absent current generation.
            if name.endswith('_lifecycle_state'):
                if labels['state'] not in LIFECYCLE or value != 1 or plugin['state'] != 'unknown':
                    raise ValueError('contradictory lifecycle state')
                plugin['state'] = labels['state']
    if set(health) != HEALTH or sum(health.values()) != 1 or len(plugins) > 2048:
        raise ValueError('missing or contradictory agent health')
    required = {'faultkeep_plugin_desired_generation', 'faultkeep_plugin_current_generation',
                'faultkeep_plugin_lifecycle_state'}
    if any(fields != required for fields in plugin_fields.values()):
        raise ValueError('partial plugin observation')
    return metrics, list(plugins.values()), next(k for k, v in health.items() if v)


def collect(port, asset_id, name=None, kind='unknown', path='/metrics'):
    # Earliest boundary of this scrape, not response completion. Exporter has no
    # wall-clock reconciliation timestamp; this cannot claim process freshness.
    observed_at = time.time()
    identity(asset_id)
    body = fetch_metrics(port, path)
    metrics, plugins, _agent_health = parse_metrics(body)
    return normalize({'schema_version': 1, 'observed_at': observed_at,
        'source': 'Same-host metrics scrape; identity/kind operator configured; reconciliation time/processes unavailable; plugin inventory may be partial; runtime/driver/sync coverage unavailable',
        'asset': {'id': asset_id, 'name': name or asset_id, 'kind': kind, 'health': 'unknown'},
        'metrics': metrics, 'plugins': plugins, 'processes': [], 'events': []})


def publish(snapshot, output):
    payload = json.dumps(snapshot, allow_nan=False).encode()
    if len(payload) > MAX_BYTES:
        raise ValueError('snapshot too large')
    descriptor, temporary = tempfile.mkstemp(prefix='.faultkeep-', dir=output.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=7081)
    parser.add_argument('--metrics-path', default='/metrics')
    parser.add_argument('--asset-id', required=True)
    parser.add_argument('--name')
    parser.add_argument('--kind', choices=['bm', 'vm', 'unknown'], default='unknown')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--interval', type=float, help='repeat every N seconds (minimum 5)')
    args = parser.parse_args()
    if args.interval is not None and (not 5 <= args.interval <= 86400):
        parser.error('interval must be between 5 and 86400 seconds')
    while True:
        try:
            publish(collect(args.port, args.asset_id, args.name, args.kind, args.metrics_path), args.output)
        except (OSError, ValueError, http.client.HTTPException):
            # Keep the last successful file/time. Never publish an empty success
            # or include endpoint contents/configuration in browser errors.
            print('Agent collection failed; prior snapshot retained.', flush=True)
            if args.interval is None:
                return 1
        if args.interval is None:
            return 0
        time.sleep(args.interval)


if __name__ == '__main__':
    raise SystemExit(main())
