"""Build a disposable initramfs and exercise the installed Linux binaries on loopback only."""
import argparse
import io
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


def archive(busybox, binaries, init, extras):
    out = io.BytesIO()
    seen = set()

    def put(name, data=b'', mode=stat.S_IFREG | 0o755):
        name = name.lstrip('/')
        if name in seen:
            return
        if '/' in name:
            put(name.rsplit('/', 1)[0], mode=stat.S_IFDIR | 0o755)
        seen.add(name)
        fields = (len(seen), mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0)
        out.write(b'070701' + b''.join(b'%08x' % n for n in fields))
        out.write(name.encode() + b'\0')
        out.write(bytes(-out.tell() % 4))
        out.write(data)
        out.write(bytes(-out.tell() % 4))

    def executable(name, path):
        put(name, path.read_bytes())
        result = subprocess.run(['ldd', path], text=True, capture_output=True)
        for library in re.findall(r'(/[^\s]+)', result.stdout):
            put(library, Path(library).read_bytes())

    for sub in ['proc', 'sys', 'dev', 'run', 'var', 'tmp', 'etc', 'root']:
        put(sub, mode=stat.S_IFDIR | 0o755)
    put('etc/passwd', b'root:x:0:0:root:/root:/bin/sh\n')
    put('etc/group', b'root:x:0:\nweir:x:1000:\n')
    executable('bin/busybox', busybox)
    put('bin/sh', b'busybox', stat.S_IFLNK | 0o777)
    for name in ['weir', 'weir-daemon']:
        executable('bin/' + name, binaries / name)
    for file in extras:
        executable('bin/' + file.name, file)
    put('init', init.read_bytes())
    put('TRAILER!!!')
    return out.getvalue()


def run():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=shutil.which('qemu-system-x86_64'))
    ap.add_argument('--firmware')
    ap.add_argument('--kernel', type=Path, default=Path('/usr/lib/modules') / os.uname().release / 'vmlinuz')
    ap.add_argument('--busybox', type=Path, default=shutil.which('busybox'))
    ap.add_argument('--bin', type=Path, default=Path('zig-out/bin'))
    ap.add_argument('--init', type=Path, default=Path(__file__).with_name('linux_guest.sh'))
    ap.add_argument('--extra', type=Path, action='append', default=[])
    ap.add_argument('--tcg', action='store_true')
    args = ap.parse_args()
    if not args.qemu or not args.busybox:
        ap.error('install QEMU and BusyBox or provide --qemu and --busybox')
    image = archive(args.busybox, args.bin, args.init, args.extra)
    fd = os.memfd_create('weir-guest')
    with os.fdopen(fd, 'wb') as file:
        file.write(image)
        file.flush()
        machine = ['-accel', 'tcg', '-cpu', 'max'] if args.tcg else ['-accel', 'kvm', '-cpu', 'host']
        cmd = [args.qemu, *machine, '-m', '768', '-smp', '2', '-nographic', '-no-reboot', '-nodefaults',
               '-serial', 'stdio', '-nic', 'none', '-kernel', args.kernel, '-initrd', f'/proc/self/fd/{fd}',
               '-append', 'console=ttyS0 quiet panic=-1 random.trust_cpu=on']
        if args.firmware:
            cmd.extend(['-L', args.firmware])
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, pass_fds=(fd,))
        text = result.stdout.decode(errors='replace').replace('\r', '')
        print(text)
        if result.returncode or 'WEIR_GUEST_PASS' not in text:
            sys.exit(1)


if __name__ == '__main__':
    run()
