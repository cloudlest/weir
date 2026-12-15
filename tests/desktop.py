"""Exercise the production SDL lifecycle and asynchronous client against replay."""

import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

BIN = Path(sys.argv[1] if len(sys.argv) > 1 else 'zig-out/bin').absolute()
PNG_MAGIC = bytes.fromhex('89504e470d0a1a0a')


def find_free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def build_env(root):
    env = dict(
        os.environ,
        WEIR_CONFIG_DIR=str(root),
        WEIR_RUN_DIR=str(root),
        SDL_VIDEO_DRIVER='offscreen',
        SDL_RENDER_DRIVER='opengl',
        LIBGL_ALWAYS_SOFTWARE='1',
        EGL_LOG_LEVEL='fatal',
    )
    env.pop('WEIR_TOKEN_FILE', None)
    return env


def write_config(root, port, key):
    conf = root / 'weir.conf'
    conf.write_text(
        f'DbStorageDirectory={root}\n'
        f'RuntimeDirectory={root}\n'
        f'RemoteEnabled=true\n'
        f'RemotePort={port}\n'
        f'RemoteTokenFile={key}\n'
        f'RemoteReadOnly=true\n'
        f'RemoteAllow=127.0.0.1\n'
    )
    return conf


def wait_for_socket(root, daemon):
    for _ in range(400):
        if (root / 'control.sock').exists():
            return
        assert daemon.poll() is None
        time.sleep(0.025)

    raise TimeoutError('daemon startup')


def capture_snapshot(root, host, env):
    target = root / f'{host}.png'
    proc = subprocess.run(
        [BIN / 'weir-gui', '--host', host, '--snapshot', target],
        capture_output=True,
        timeout=20,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr.decode()

    png = target.read_bytes()
    assert png[:8] == PNG_MAGIC and len(png) > 30000

    width, height = struct.unpack('>II', png[16:24])
    assert width >= 840 and height >= 620
    return png


def verify(root):
    env = build_env(root)
    port = find_free_port()
    key = root / 'key'
    conf = write_config(root, port, key)

    subprocess.run([BIN / 'weir', 'keygen', key], check=True, env=env)
    subprocess.run(
        [BIN / 'weir', 'hosts', 'add', 'studio', '127.0.0.1', '--port', str(port), '--token-file', key],
        check=True,
        env=env,
    )

    daemon = subprocess.Popen(
        [BIN / 'weir-daemon', '--config', conf, '--replay', '--seed', '300'],
        stdout=subprocess.DEVNULL,
        env=env,
    )
    try:
        wait_for_socket(root, daemon)

        snapshots = {}
        for host in ['localhost', 'studio']:
            snapshots[host] = capture_snapshot(root, host, env)

            prefs_path = root / 'desktop.json'
            prefs = json.loads(prefs_path.read_text())
            prefs.update(width=900, height=660, dark=True)
            prefs_path.write_text(json.dumps(prefs))

        assert snapshots['studio'] != snapshots['localhost']
    finally:
        daemon.terminate()
        daemon.wait(10)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as name:
        verify(Path(name))
    print('Local and TLS desktop snapshots passed')
