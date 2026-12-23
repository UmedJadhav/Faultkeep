"""Opt-in real-owned-child probe -> private snapshot -> served UI contract."""
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from model import normalize
from server import BoundedHTTPServer, handler


@unittest.skipUnless(os.environ.get('FAULTKEEP_INSPECTION_PROBE') or os.environ.get('FAULTKEEP_INSPECTION_SNAPSHOT'),
                     'set FAULTKEEP_INSPECTION_PROBE or FAULTKEEP_INSPECTION_SNAPSHOT')
class OwnedInspectionContract(unittest.TestCase):
    def test_real_owned_process_plugin_host_samples_and_metrics_reach_same_asset(self):
        with tempfile.TemporaryDirectory() as directory:
            if os.environ.get('FAULTKEEP_INSPECTION_PROBE'):
                private = Path(directory) / 'private'
                subprocess.run([os.environ['FAULTKEEP_INSPECTION_PROBE'], str(private)],
                               check=True, timeout=10, capture_output=True)
                path = private / 'snapshot.json'
                self.assertEqual(private.stat().st_mode & 0o777, 0o700)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            else:
                path = Path(os.environ['FAULTKEEP_INSPECTION_SNAPSHOT'])
            raw = json.loads(path.read_text())
            snapshot = normalize(raw)
            self.assertEqual(snapshot['asset']['health'], 'unknown')
            self.assertEqual(len(snapshot['processes']), 1)
            process = snapshot['processes'][0]
            self.assertEqual(process['plugin_ids'], ['probe-child'])
            self.assertIn('Supervisor-owned child', process['ownership'])
            self.assertIn('generation 1', process['ownership'])
            self.assertEqual(snapshot['plugins'][0]['current_generation'], 1)
            metrics = {m['name']: m['value'] for m in snapshot['metrics']}
            self.assertEqual(metrics['faultkeep_agent_observed_owned_processes'], 1)
            self.assertIn('faultkeep_agent_health_status', metrics)
            for omitted in ['faultkeep_runtime_runnable', 'faultkeep_runtime_mailbox_depth',
                            'faultkeep_driver_in_flight', 'faultkeep_plugin_readiness_latency_milliseconds']:
                self.assertNotIn(omitted, metrics)
            if snapshot['asset']['os'] == 'linux':
                self.assertIsNotNone(process['rss_bytes'])
                self.assertIsNotNone(process['cpu_percent'])
                self.assertIsNotNone(snapshot['asset']['cpu_percent'])
                self.assertIsNotNone(snapshot['asset']['memory_used_bytes'])
            server = BoundedHTTPServer(('127.0.0.1', 0), handler([path], False))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=2)
                conn.request('GET', '/api/snapshot')
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                envelope = json.loads(response.read())
                conn.close()
                self.assertEqual(envelope['mode'], 'snapshot')
                self.assertEqual(envelope['assets'], [snapshot])
                self.assertEqual(envelope['errors'], [])
                if os.environ.get('FAULTKEEP_INSPECTION_ENVELOPE_OUT'):
                    Path(os.environ['FAULTKEEP_INSPECTION_ENVELOPE_OUT']).write_text(json.dumps(envelope))
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
