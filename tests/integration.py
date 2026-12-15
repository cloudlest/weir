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


def verify(root):
    env = dict(os.environ, WEIR_CONFIG_DIR=str(root), WEIR_RUN_DIR=str(root))
    env.pop('WEIR_TOKEN_FILE', None)

    def run(*args, code=0):
        cmd = [BIN / 'weir', *map(str, args)]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10)
        assert r.returncode == code, (cmd, r.returncode, r.stdout[:500], r.stderr[:500])
        return r.stdout

    def call(*args, code=0):
        value = json.loads(run(*args, '--json', code=code))
        assert value['schema'] == 1 and value['ok'] == (code == 0), value
        if code:
            assert value['exit_code'] == code
        return value

    key = root / 'remote.key'
    other = root / 'unrelated.key'
    call('keygen', key)
    call('keygen', other)
    assert key.stat().st_mode & 0o077 == 0
    call('keygen', key, code=6)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    conf = root / 'weir.conf'
    conf.write_text(f'''DbStorageDirectory={root}
RuntimeDirectory={root}
RemoteEnabled=true
RemotePort={port}
RemoteTokenFile={key}
RemoteAllow=127.0.0.1
''')
    call('hosts', 'add', 'lab', '127.0.0.1', '--port', port, '--token-file', key)
    assert key.read_text() not in run('hosts', '--json')
    call('history', 'clear', code=2)
    call('status', code=3)

    def start(seed=0):
        proc = subprocess.Popen([BIN / 'weir-daemon', '--config', conf, '--replay', '--seed', str(seed)],
                                stdout=subprocess.DEVNULL, env=env)
        for _ in range(250):
            if (root / 'control.sock').exists():
                return proc
            if proc.poll() is not None:
                raise RuntimeError('replay daemon exited')
            time.sleep(.02)
        proc.terminate()
        proc.wait(timeout=6)
        raise RuntimeError('socket did not appear')

    proc = start(20)
    try:
        status = call('status')['status']
        assert status['backend'] == 'replay' and not status['enforcing']
        assert {port, 22} <= set(status['management'])
        assert call('status', '--host', 'lab')['status']['remote_enabled']
        call('status', '--host', 'lab', '--token-file', other, code=4)
        for cmd in ('status', 'geo', 'usage', 'history', 'alerts', 'profiles', 'rules', 'limits', 'quotas', 'flows', 'settings'):
            result = call(cmd)
            assert cmd in result or cmd == 'geo' and 'flows' in result
        rows = call('usage', '--scope', 'wan', '--group', 'app')['usage']
        assert len(rows) > 2 and all(r['name'] != '/usr/bin/ssh' for r in rows)
        text = run('usage', '--scope', 'lan', '--group', 'app', '--csv')
        assert list(csv.DictReader(io.StringIO(text)))[0]['name'] == '/usr/bin/ssh'
        assert call('history', '--window', '5m')['history']
        assert call('dashboard')['usage']
        call('profiles', 'create', 'test')
        call('profiles', 'switch', 'test')
        call('firewall', 'mode', 'ask')
        call('rules', 'block', '/usr/bin/firefox', '--direction', 'out')
        call('rules', 'allow', '/usr/bin/firefox', '--direction', 'in', '--host', 'lab')
        rule = call('rules')['rules'][0]
        assert rule['inbound'] and not rule['outbound']
        call('limits', 'set', '--up', '5', '--down', '7', '--burst-ms', '200')
        call('quotas', 'add', '--size', '2GB', '--cycle', 'daily', '--action', 'cutoff')
        assert call('quotas')['quotas'][0]['bytes'] == 2_000_000_000
        call('settings', 'set', 'watched_ports', '[22,443]')
        assert call('settings')['settings']['watched_ports'] == [22, 443]
        call('snooze', 'on')
        call('incognito', 'on', '--app', '/usr/bin/git')
        assert call('status')['status']['snoozed']
        call('alerts', 'read', 'all')
        call('firewall', 'off', '--revision', '0', code=5)
        call('apply', '[{"mode":"allow"},{"remove_limit":"/absent"}]', code=5)
        assert call('status')['status']['profile']['mode'] == 'ask'
        events = [json.loads(x) for x in run('watch', '--json', '--count', 2).splitlines()]
        assert len(events) == 2 and all('status' in row and 'alerts' in row and 'flows' in row for row in events)
        assert events[1]['status']['tick']['time'] > events[0]['status']['tick']['time']
        assert call('alerts', '--type', 'ask')['alerts']
        stream = subprocess.Popen([BIN / 'weir', 'watch', '--events-only', '--count', '4', '--json'],
                                  env=env, stdout=subprocess.PIPE, text=True)
        first = json.loads(stream.stdout.readline())
        assert not first['alerts'] and 'flows' not in first and first['status']['snoozed']
        call('firewall', 'mode', 'allow')
        remaining, _ = stream.communicate(timeout=6)
        assert stream.returncode == 0
        events = [entry for line in remaining.splitlines() for entry in json.loads(line)['alerts']]
        assert len([e for e in events if e['kind'] == 'policy']) == 1, events
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0
    proc = start()
    try:
        assert call('limits')['limits'][0]['up_mbps'] == 5
        call('limits', 'remove')
        call('profiles', 'switch', 'Home')
        assert call('quotas')['quotas'] == []
        call('hosts', 'remove', 'lab')
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0
    assert not (root / 'weir.db').exists()
    with sqlite3.connect(root / 'replay.db') as db:
        assert db.execute('pragma integrity_check').fetchone() == ('ok',)
        assert db.execute('pragma journal_mode').fetchone() == ('wal',)
        totals = db.execute('SELECT sum(down),sum(up) FROM traffic GROUP BY resolution').fetchall()
        assert len(totals) == 3 and len(set(totals)) == 1


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='weir-test-') as d:
        verify(Path(d))
    print('Local IPC, replay, TLS, host profiles, policy, streaming and restart checks passed.')
