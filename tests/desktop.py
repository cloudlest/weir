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


def verify(root):
    env = dict(os.environ, WEIR_CONFIG_DIR=str(root), WEIR_RUN_DIR=str(root),
               SDL_VIDEO_DRIVER='offscreen', SDL_RENDER_DRIVER='opengl',
               LIBGL_ALWAYS_SOFTWARE='1', EGL_LOG_LEVEL='fatal')
    env.pop('WEIR_TOKEN_FILE', None)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    key = root / 'key'
    conf = root / 'weir.conf'
    conf.write_text(f'''DbStorageDirectory={root}
RuntimeDirectory={root}
RemoteEnabled=true
RemotePort={port}
RemoteTokenFile={key}
RemoteReadOnly=true
RemoteAllow=127.0.0.1
''')
    subprocess.run([BIN / 'weir', 'keygen', key], check=True, env=env)
    subprocess.run([BIN / 'weir', 'hosts', 'add', 'studio', '127.0.0.1', '--port', str(port),
                    '--token-file', key], check=True, env=env)
    daemon = subprocess.Popen([BIN / 'weir-daemon', '--config', conf, '--replay', '--seed', '300'],
                              stdout=subprocess.DEVNULL, env=env)
    try:
        for _ in range(400):
            if (root / 'control.sock').exists():
                break
            assert daemon.poll() is None
            time.sleep(.025)
        else:
            raise TimeoutError('daemon startup')
        for host in ['localhost', 'studio']:
            target = root / (host + '.png')
            proc = subprocess.run([BIN / 'weir-gui', '--host', host, '--snapshot', target],
                                  capture_output=True, timeout=20, env=env)
            assert proc.returncode == 0, proc.stderr.decode()
            png = target.read_bytes()
            assert png[:8] == bytes.fromhex('89504e470d0a1a0a') and len(png) > 30000
            width, height = struct.unpack('>II', png[16:24])
            assert width >= 840 and height >= 620
            prefs = json.loads((root / 'desktop.json').read_text())
            prefs.update(width=900, height=660, dark=True)
            (root / 'desktop.json').write_text(json.dumps(prefs))
        assert (root / 'studio.png').read_bytes() != (root / 'localhost.png').read_bytes()
    finally:
        daemon.terminate()
        daemon.wait(10)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as name:
        verify(Path(name))
    print('Local and TLS desktop snapshots passed')
