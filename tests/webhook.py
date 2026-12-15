"""Exercise webhook delivery with an isolated local HTTP or HTTPS receiver."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time

BIN = Path(sys.argv[1] if len(sys.argv) > 1 else 'zig-out/bin').absolute()


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        payload = self.rfile.read(length)
        self.server.rows.append((self.path, self.headers.get('Authorization'), json.loads(payload)))
        self.send_response(202)
        self.end_headers()

    def log_message(self, *args):
        pass


def generate_self_signed_cert(root):
    cert = root / 'cert.pem'
    key = root / 'key.pem'
    subprocess.run(
        [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
            '-keyout', key, '-out', cert,
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def start_receiver(root, tls):
    server = ThreadingHTTPServer(('127.0.0.1', 0), Receiver)
    server.rows = []
    cert = root / 'cert.pem'

    if tls:
        cert, key = generate_self_signed_cert(root)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)

    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    return server, worker, cert


def write_config(root, port, tls, trusted, cert):
    scheme = 'https' if tls else 'http'
    host = 'localhost' if trusted else '127.0.0.1'

    (root / 'token').write_text('testing-only\n')
    conf = root / 'daemon.conf'
    conf.write_text(
        f'DbStorageDirectory={root}\n'
        f'RuntimeDirectory={root}\n'
        f'WebhookUrl={scheme}://{host}:{port}/events?test=1\n'
        f'WebhookKeyFile={root}/token\n'
        f'CertificateBundle={cert}\n'
        f'AlertLogFile={root}/alerts.ndjson\n'
    )
    return conf


def wait_for_socket(root, proc):
    for _ in range(200):
        if (root / 'control.sock').exists() or proc.poll() is not None:
            return
        time.sleep(0.01)


def wait_for_policy_event(server, trusted):
    for step in range(200):
        if any(row[2]['kind'] == 'policy' for row in server.rows):
            return
        time.sleep(0.01)
        if not trusted and step > 40:
            return


def verify(root, tls, trusted):
    root.mkdir()
    server, worker, cert = start_receiver(root, tls)
    conf = write_config(root, server.server_port, tls, trusted, cert)

    proc = subprocess.Popen(
        [BIN / 'weir-daemon', '--config', conf, '--replay'],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_socket(root, proc)
        subprocess.run(
            [BIN / 'weir', 'firewall', 'mode', 'ask', '--run-dir', root],
            check=True,
            capture_output=True,
        )
        wait_for_policy_event(server, trusted)
    finally:
        proc.terminate()
        stdout, stderr = proc.communicate(timeout=12)
        server.shutdown()
        worker.join()
        server.server_close()

    assert proc.returncode == 0, stderr
    assert b'testing-only' not in stdout + stderr

    file_log = (root / 'alerts.ndjson').read_bytes()
    assert stdout == file_log and b'"kind":"policy"' in file_log, (stdout, stderr)

    if trusted:
        assert server.rows, stderr
        assert all(path == '/events?test=1' and token == 'Bearer testing-only' for path, token, _ in server.rows)
        assert [row[2] for row in server.rows] == [json.loads(line) for line in stdout.splitlines()], stderr
    else:
        assert not server.rows and b'CertificateOrTlsFailure' in stderr, (server.rows, stderr)


if __name__ == '__main__':
    cases = [('http', False, True), ('https', True, True), ('mismatch', True, False)]
    with tempfile.TemporaryDirectory(prefix='weir-delivery-') as directory:
        for mode, secure, valid in cases:
            verify(Path(directory) / mode, secure, valid)
    print('Log parity, local HTTP, trusted HTTPS and certificate mismatch checks passed.')
