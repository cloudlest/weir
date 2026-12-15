"""Run against isolated replay processes, including the real loopback TLS listener."""

import csv
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

BIN = Path(sys.argv[1] if len(sys.argv) > 1 else 'zig-out/bin').absolute()


def find_free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Harness:
    def __init__(self, root):
        self.root = root
        self.env = dict(os.environ, WEIR_CONFIG_DIR=str(root), WEIR_RUN_DIR=str(root))
        self.env.pop('WEIR_TOKEN_FILE', None)

        self.key = root / 'remote.key'
        self.other_key = root / 'unrelated.key'
        self.port = find_free_port()
        self.conf = root / 'weir.conf'

    def run(self, *args, code=0):
        cmd = [BIN / 'weir', *map(str, args)]
        result = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=10)
        assert result.returncode == code, (cmd, result.returncode, result.stdout[:500], result.stderr[:500])
        return result.stdout

    def call(self, *args, code=0):
        value = json.loads(self.run(*args, '--json', code=code))
        assert value['schema'] == 1 and value['ok'] == (code == 0), value
        if code:
            assert value['exit_code'] == code
        return value

    def write_config(self):
        self.conf.write_text(
            f'DbStorageDirectory={self.root}\n'
            f'RuntimeDirectory={self.root}\n'
            f'RemoteEnabled=true\n'
            f'RemotePort={self.port}\n'
            f'RemoteTokenFile={self.key}\n'
            f'RemoteAllow=127.0.0.1\n'
        )

    def start_daemon(self, seed=0):
        proc = subprocess.Popen(
            [BIN / 'weir-daemon', '--config', self.conf, '--replay', '--seed', str(seed)],
            stdout=subprocess.DEVNULL,
            env=self.env,
        )

        for _ in range(250):
            if (self.root / 'control.sock').exists():
                return proc
            if proc.poll() is not None:
                raise RuntimeError('replay daemon exited')
            time.sleep(0.02)

        proc.terminate()
        proc.wait(timeout=6)
        raise RuntimeError('socket did not appear')


def verify_pre_daemon_setup(h):
    h.call('keygen', h.key)
    h.call('keygen', h.other_key)
    assert h.key.stat().st_mode & 0o077 == 0
    h.call('keygen', h.key, code=6)

    h.write_config()
    h.call('hosts', 'add', 'lab', '127.0.0.1', '--port', h.port, '--token-file', h.key)
    assert h.key.read_text() not in h.run('hosts', '--json')

    h.call('history', 'clear', code=2)
    h.call('status', code=3)


def verify_remote_and_queries(h):
    status = h.call('status')['status']
    assert status['backend'] == 'replay' and not status['enforcing']
    assert {h.port, 22} <= set(status['management'])

    assert h.call('status', '--host', 'lab')['status']['remote_enabled']
    h.call('status', '--host', 'lab', '--token-file', h.other_key, code=4)

    query_cmds = (
        'status', 'geo', 'usage', 'history', 'alerts',
        'profiles', 'rules', 'limits', 'quotas', 'flows', 'settings',
    )
    for cmd in query_cmds:
        result = h.call(cmd)
        assert cmd in result or (cmd == 'geo' and 'flows' in result)

    rows = h.call('usage', '--scope', 'wan', '--group', 'app')['usage']
    assert len(rows) > 2 and all(row['name'] != '/usr/bin/ssh' for row in rows)

    csv_text = h.run('usage', '--scope', 'lan', '--group', 'app', '--csv')
    assert list(csv.DictReader(io.StringIO(csv_text)))[0]['name'] == '/usr/bin/ssh'

    assert h.call('history', '--window', '5m')['history']
    assert h.call('dashboard')['usage']


def verify_policy_mutations(h):
    h.call('profiles', 'create', 'test')
    h.call('profiles', 'switch', 'test')
    h.call('firewall', 'mode', 'ask')

    h.call('rules', 'block', '/usr/bin/firefox', '--direction', 'out')
    h.call('rules', 'allow', '/usr/bin/firefox', '--direction', 'in', '--host', 'lab')
    rule = h.call('rules')['rules'][0]
    assert rule['inbound'] and not rule['outbound']

    h.call('limits', 'set', '--up', '5', '--down', '7', '--burst-ms', '200')
    h.call('quotas', 'add', '--size', '2GB', '--cycle', 'daily', '--action', 'cutoff')
    assert h.call('quotas')['quotas'][0]['bytes'] == 2_000_000_000

    h.call('settings', 'set', 'watched_ports', '[22,443]')
    assert h.call('settings')['settings']['watched_ports'] == [22, 443]

    h.call('snooze', 'on')
    h.call('incognito', 'on', '--app', '/usr/bin/git')
    assert h.call('status')['status']['snoozed']

    h.call('alerts', 'read', 'all')
    h.call('firewall', 'off', '--revision', '0', code=5)
    h.call('apply', '[{"mode":"allow"},{"remove_limit":"/absent"}]', code=5)
    assert h.call('status')['status']['profile']['mode'] == 'ask'


def verify_watch_streams(h):
    events = [json.loads(line) for line in h.run('watch', '--json', '--count', 2).splitlines()]
    assert len(events) == 2
    assert all('status' in row and 'alerts' in row and 'flows' in row for row in events)
    assert events[1]['status']['tick']['time'] > events[0]['status']['tick']['time']
    assert h.call('alerts', '--type', 'ask')['alerts']

    stream = subprocess.Popen(
        [BIN / 'weir', 'watch', '--events-only', '--count', '4', '--json'],
        env=h.env,
        stdout=subprocess.PIPE,
        text=True,
    )
    first = json.loads(stream.stdout.readline())
    assert not first['alerts'] and 'flows' not in first and first['status']['snoozed']

    h.call('firewall', 'mode', 'allow')
    remaining, _ = stream.communicate(timeout=6)
    assert stream.returncode == 0

    alerts = [entry for line in remaining.splitlines() for entry in json.loads(line)['alerts']]
    assert len([entry for entry in alerts if entry['kind'] == 'policy']) == 1, alerts


def verify_restart_and_database(h):
    proc = h.start_daemon()
    try:
        assert h.call('limits')['limits'][0]['up_mbps'] == 5
        h.call('limits', 'remove')
        h.call('profiles', 'switch', 'Home')
        assert h.call('quotas')['quotas'] == []
        h.call('hosts', 'remove', 'lab')
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0

    assert not (h.root / 'weir.db').exists()
    with sqlite3.connect(h.root / 'replay.db') as db:
        assert db.execute('pragma integrity_check').fetchone() == ('ok',)
        assert db.execute('pragma journal_mode').fetchone() == ('wal',)
        totals = db.execute('SELECT sum(down),sum(up) FROM traffic GROUP BY resolution').fetchall()
        assert len(totals) == 3 and len(set(totals)) == 1


def verify(root):
    h = Harness(root)
    verify_pre_daemon_setup(h)

    proc = h.start_daemon(20)
    try:
        verify_remote_and_queries(h)
        verify_policy_mutations(h)
        verify_watch_streams(h)
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0

    verify_restart_and_database(h)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='weir-test-') as directory:
        verify(Path(directory))
    print('Local IPC, replay, TLS, host profiles, policy, streaming and restart checks passed.')
