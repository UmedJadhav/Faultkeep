"""Versioned, bounded, allowlisted inspection snapshots. No credentials or payloads."""
import math
import time

MAX_BYTES = 2 * 1024 * 1024
DEMO_TIME = 1790676000  # 2026-09-29 10:00:00 UTC; deliberately frozen


def text(value, limit=256):
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError('invalid bounded text')
    return value


def identity(value):
    result = text(value)
    if not result:
        raise ValueError('empty identity or provenance')
    return result


def number(value, optional=True, integer=False, signed=False):
    if value is None and optional:
        return None
    if type(value) not in (int, float) or not math.isfinite(value) or (value < 0 and not signed):
        raise ValueError('invalid measurement')
    if integer and (int(value) != value or value > 2**53 - 1):
        raise ValueError('invalid safe integer')
    return value


def records(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError('record limit exceeded')
    return value


def normalize(raw, now=None):
    if raw.get('schema_version') != 1:
        raise ValueError('unsupported snapshot schema')
    asset = raw['asset']
    if asset['kind'] not in ('bm', 'vm', 'unknown'):
        raise ValueError('invalid asset kind')
    result = {'schema_version': 1, 'observed_at': number(raw['observed_at'], False),
              'source': identity(raw['source']),
              'asset': {key: text(asset.get(key, 'Unknown')) for key in
                        ('name', 'address', 'zone', 'os', 'agent_version', 'health')},
              'processes': [], 'plugins': [], 'metrics': [], 'events': []}
    # Existing collectors retain their original contract. Local demonstrations
    # must opt in explicitly so application components are not called managed
    # Faultkeep plugins by consumers.
    if 'collection_scope' in raw:
        if raw['collection_scope'] not in ('faultkeep', 'local-demo'):
            raise ValueError('invalid collection scope')
        result['collection_scope'] = raw['collection_scope']
    result['asset'].update(id=identity(asset['id']), kind=asset['kind'])
    for key in ('cpu_count', 'memory_bytes', 'cpu_percent', 'memory_used_bytes', 'uptime_seconds'):
        result['asset'][key] = number(asset.get(key))
    if result['asset']['cpu_percent'] is not None and result['asset']['cpu_percent'] > 100:
        raise ValueError('host CPU must be normalized to 0..100')
    for item in records(raw.get('processes', []), 2048):
        process = {key: text(item.get(key, 'Unknown')) for key in ('name', 'state', 'started_at')}
        process.update(id=identity(item['id']), ownership=identity(item['ownership']))
        process.update({key: number(item.get(key), integer=key in ('pid', 'ppid'))
                        for key in ('pid', 'ppid', 'cpu_percent', 'rss_bytes', 'uptime_seconds')})
        process['parent_id'] = None if item.get('parent_id') is None else identity(item['parent_id'])
        process['plugin_ids'] = [identity(v) for v in records(item.get('plugin_ids', []), 128)]
        result['processes'].append(process)
    for item in records(raw.get('plugins', []), 2048):
        plugin = {'id': identity(item['id']), 'state': text(item.get('state', 'unknown'))}
        plugin.update({key: number(item.get(key), integer=True) for key in ('desired_generation', 'current_generation')})
        result['plugins'].append(plugin)
    for item in records(raw.get('metrics', []), 4096):
        result['metrics'].append({'name': text(item['name']), 'value': number(item['value'], False, signed=True),
                                  'labels': text(item.get('labels', ''), 512)})
    for item in records(raw.get('events', []), 200):
        result['events'].append({'at': number(item['at'], False), 'level': text(item['level']),
                                 'message': text(item['message'], 1024)})
    for group in ('processes', 'plugins'):
        ids = [item['id'] for item in result[group]]
        if len(ids) != len(set(ids)):
            raise ValueError('duplicate entity ID')
    processes = {p['id']: p for p in result['processes']}
    plugins = {p['id'] for p in result['plugins']}
    for p in processes.values():
        if any(v not in plugins for v in p['plugin_ids']):
            raise ValueError('unknown plugin association')
        seen, parent = {p['id']}, p['parent_id']
        while parent is not None:
            if parent in seen or parent not in processes:
                raise ValueError('invalid process hierarchy')
            seen.add(parent)
            parent = processes[parent]['parent_id']
    if any(e['at'] > result['observed_at'] + 60 for e in result['events']):
        raise ValueError('event timestamp is after collection')
    if result['observed_at'] > (time.time() if now is None else now) + 60:
        raise ValueError('snapshot timestamp is in the future')
    return result


def demo():
    assets = []
    entries = [
        ('atlas-bm-01', 'bm', 'blr / rack-04', 'ready', 28.4),
        ('atlas-bm-02', 'bm', 'blr / rack-04', 'degraded', 67.2),
        ('nebula-vm-01', 'vm', 'blr / zone-a', 'ready', 16.8),
        ('nebula-vm-02', 'vm', 'blr / zone-b', 'ready', 41.3),
        ('orion-bm-01', 'bm', 'bom / rack-02', 'ready', 35.1),
        ('orion-vm-01', 'vm', 'bom / zone-a', 'unknown', None),
    ]
    for index, (name, kind, zone, state, cpu) in enumerate(entries):
        observed = DEMO_TIME - (486 if index == 3 else 12 + index)
        empty = index == 5
        plugins = [] if empty else [
            {'id': 'receipt-api', 'state': 'starting' if index == 1 else 'ready', 'desired_generation': 8, 'current_generation': 7 if index == 1 else 8},
            {'id': 'event-consumer', 'state': 'ready', 'desired_generation': 3, 'current_generation': 3}]
        root_id = name + ':100:boot-demo'
        processes = [] if empty else [{'id': root_id, 'pid': 100, 'ppid': 1, 'parent_id': None,
            'name': 'faultkeep-agent', 'state': 'running', 'started_at': '2026-09-28 10:30:00 UTC',
            'cpu_percent': 0.8, 'rss_bytes': 42000000, 'uptime_seconds': 84200, 'plugin_ids': [],
            'ownership': 'Demo fixture: agent root'}]
        for i, plugin in enumerate(plugins):
            processes.append({'id': f'{name}:{200+i}:boot-demo', 'pid': 200+i, 'ppid': 100, 'parent_id': root_id,
                'name': plugin['id'], 'state': plugin['state'], 'started_at': '2026-09-28 11:00:00 UTC',
                'cpu_percent': None if index == 2 else 13.2 + index * 4 + i,
                'rss_bytes': 180000000 + i * 50000000, 'uptime_seconds': 82100,
                'plugin_ids': [plugin['id']], 'ownership': 'Demo fixture: explicit supervisor child and plugin binding'})
        assets.append(normalize({'schema_version': 1, 'observed_at': observed,
            'source': 'Deterministic demo fixture / companion/model.py (synthetic)',
            'asset': {'id': name, 'name': name, 'kind': kind, 'address': f'192.0.2.{10+index}',
                'zone': zone, 'os': 'Ubuntu 24.04 LTS · fixture', 'agent_version': '0.1.0 · fixture',
                'cpu_count': 32 if kind == 'bm' else 8, 'memory_bytes': (128 if kind == 'bm' else 16)*1024**3,
                'health': state, 'cpu_percent': cpu, 'memory_used_bytes': None if empty else (38 if kind == 'bm' else 5)*1024**3,
                'uptime_seconds': None if empty else 84212+index*9200},
            'processes': processes, 'plugins': plugins,
            'metrics': [] if empty else [{'name': 'faultkeep_runtime_runnable', 'value': 18+index*7},
                {'name': 'faultkeep_runtime_mailbox_depth', 'value': index*3},
                {'name': 'faultkeep_ipc_connections', 'value': 2},
                {'name': 'faultkeep_plugin_restarts_total', 'value': index*2, 'labels': 'plugin="receipt-api"'}],
            'events': [] if empty else [
                {'at': observed-20, 'level': 'warning' if index == 1 else 'info',
                 'message': 'Generation 8 awaiting readiness; current generation is 7.' if index == 1 else 'Reconciliation completed. Desired state observed.'},
                {'at': observed-120, 'level': 'info', 'message': 'Plugin event-consumer authenticated at generation 3.'}]
        }, now=DEMO_TIME))
    return assets
