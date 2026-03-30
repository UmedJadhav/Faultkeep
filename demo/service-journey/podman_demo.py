#!/usr/bin/env python3
"""Build/run an isolated PostgreSQL demo; never alter registry or SSH trust policy."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]


def checked(arguments, **kwargs):
    return subprocess.run(arguments, check=True, **kwargs)


def output(arguments):
    return subprocess.check_output(arguments, text=True).strip()


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def reachable(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.5):
            return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, help='new evidence directory')
    parser.add_argument('--image', default='localhost/faultkeep-journey-postgres:15.19')
    parser.add_argument('--build-image', action='store_true')
    parser.add_argument('--require-full', action='store_true')
    args = parser.parse_args()
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=False)
    root.chmod(0o700)
    podman = shutil.which('podman')
    if not podman:
        raise SystemExit('podman is required')
    container = None
    tunnel = None
    credential = root/'database.env'
    known_hosts = root/'vm-known-hosts'
    password = secrets.token_hex(24)
    credential.write_text('POSTGRES_PASSWORD='+password+'\n')
    credential.chmod(0o600)
    try:
        if args.build_image:
            with (root/'database-build.log').open('w') as log:
                checked([podman, 'build', '--pull=never', '-t', args.image, '-f',
                         str(REPO/'demo/service-journey/Containerfile.postgres'),
                         str(REPO/'demo/service-journey')], stdout=log, stderr=subprocess.STDOUT)
        container = output([podman, 'run', '--pull=never', '--detach', '--label',
                            'faultkeep.demo=service-journey', '--env-file', str(credential),
                            '-p', '127.0.0.1::5432', args.image])
        deadline = time.monotonic()+30
        while True:
            probe = subprocess.run([podman, 'exec', container, '/opt/postgresql/bin/pg_isready',
                                    '-U', 'postgres'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if probe.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('PostgreSQL startup deadline expired')
            time.sleep(.25)
        info = json.loads(output([podman, 'inspect', container]))[0]
        networks = info['NetworkSettings']['Networks']
        # The VM's localhost-published connection hairpins through this exact
        # container address on the supported Podman host. No all-source rule.
        address = next(v['IPAddress'] for v in networks.values() if v.get('IPAddress'))
        ip = ipaddress.ip_address(address)
        cidr = f'{ip}/{ip.max_prefixlen}'
        rule = f'host postgres postgres {cidr} scram-sha-256'
        checked([podman, 'exec', container, 'sh', '-c',
                 'printf "%s\\n" "$1" >> "$PGDATA/pg_hba.conf"; /opt/postgresql/bin/pg_ctl reload -D "$PGDATA"',
                 'hba', rule], stdout=subprocess.DEVNULL)
        port = int(output([podman, 'port', container, '5432/tcp']).rsplit(':', 1)[1])
        if not reachable(port):
            if sys.platform != 'darwin':
                raise RuntimeError('loopback port publication failed; inspect your Podman networking')
            machine = json.loads(output([podman, 'machine', 'inspect']))[0]
            ssh = machine['SSHConfig']
            host_port = ssh['Port']
            public_key = output([podman, 'machine', 'ssh', 'cat', '/etc/ssh/ssh_host_ed25519_key.pub']).split()
            if len(public_key) < 2 or public_key[0] != 'ssh-ed25519':
                raise RuntimeError('unexpected VM host key')
            known_hosts.write_text(f'[127.0.0.1]:{host_port} {public_key[0]} {public_key[1]}\n')
            local_port = free_port()
            tunnel = subprocess.Popen(['ssh', '-N', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                                       '-o', f'UserKnownHostsFile={known_hosts}', '-o', 'ExitOnForwardFailure=yes',
                                       '-i', ssh['IdentityPath'], '-p', str(host_port), '-L',
                                       f'127.0.0.1:{local_port}:127.0.0.1:{port}',
                                       f"{ssh['RemoteUsername']}@127.0.0.1"])
            deadline = time.monotonic()+10
            while not reachable(local_port):
                if tunnel.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('verified VM tunnel could not start')
                time.sleep(.1)
            port = local_port
        env = dict(os.environ, FAULTKEEP_TEST_POSTGRES_URL=f'postgres://postgres:{password}@127.0.0.1:{port}/postgres')
        (root/'database.json').write_text(json.dumps({'image':info['Image'], 'version':'15.19', 'allowed_client':cidr}))
        with (root/'database-tests.log').open('w') as log:
            checked(['cargo', 'test', '--locked', '-p', 'faultkeep-control', '-p', 'faultkeep-functions',
                     'live_postgres', '--', '--ignored', '--test-threads=1'], cwd=REPO, env=env,
                    stdout=log, stderr=subprocess.STDOUT, timeout=900)
        checked(['cargo', 'build', '--locked', '--release', '-p', 'faultkeep-journey'], cwd=REPO, env=env, timeout=900)
        target = Path(env.get('CARGO_TARGET_DIR', str(REPO/'target'))).resolve()
        command = [sys.executable, str(REPO/'demo/service-journey/journey.py'), 'run',
                   '--binary', str(target/'release/faultkeep-journey'), '--root', str(root/'journey'),
                   '--database-container', container]
        if args.require_full:
            command.append('--require-full')
        checked(command, cwd=REPO, env=env, timeout=300)
        report_path = root/'journey/report.json'
        report = json.loads(report_path.read_text())
        log = (root/'database-tests.log').read_text()
        for case, test in [('J24', 'live_postgres_redelivers_and_commits_one_terminal_result'),
                           ('J25', 'live_postgres_new_epoch_fences_unexpired_lease')]:
            if f'test {test} ... ok' not in log:
                raise RuntimeError('required database test did not execute: '+test)
            report['cases'][case] = {'status':'passed', 'level':'postgres-integration', 'evidence':'../database-tests.log'}
        report_path.write_text(json.dumps(report, indent=2)+'\n')
    finally:
        if tunnel is not None:
            tunnel.terminate()
            tunnel.wait(timeout=5)
        if container is not None:
            subprocess.run([podman, 'rm', '--force', container], stdout=subprocess.DEVNULL, check=False)
        credential.unlink(missing_ok=True)
        known_hosts.unlink(missing_ok=True)
    print('Demo artifacts:', root)


if __name__ == '__main__':
    main()
