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

BASE_DIRS = ['proc', 'sys', 'dev', 'run', 'var', 'tmp', 'etc', 'root']
KERNEL_CMDLINE = 'console=ttyS0 quiet panic=-1 random.trust_cpu=on'


class CpioArchive:
    def __init__(self):
        self.out = io.BytesIO()
        self.seen = set()

    def put(self, name, data=b'', mode=stat.S_IFREG | 0o755):
        name = name.lstrip('/')
        if name in self.seen:
            return
        if '/' in name:
            self.put(name.rsplit('/', 1)[0], mode=stat.S_IFDIR | 0o755)

        self.seen.add(name)
        fields = (len(self.seen), mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0)
        self.out.write(b'070701' + b''.join(b'%08x' % n for n in fields))
        self.out.write(name.encode() + b'\0')
        self.out.write(bytes(-self.out.tell() % 4))
        self.out.write(data)
        self.out.write(bytes(-self.out.tell() % 4))

    def add_executable(self, name, path):
        self.put(name, path.read_bytes())
        result = subprocess.run(['ldd', path], text=True, capture_output=True)
        for library in re.findall(r'(/[^\s]+)', result.stdout):
            self.put(library, Path(library).read_bytes())

    def finish(self):
        self.put('TRAILER!!!')
        return self.out.getvalue()


def archive(busybox, binaries, init, extras):
    cpio = CpioArchive()

    for directory in BASE_DIRS:
        cpio.put(directory, mode=stat.S_IFDIR | 0o755)

    cpio.put('etc/passwd', b'root:x:0:0:root:/root:/bin/sh\n')
    cpio.put('etc/group', b'root:x:0:\nweir:x:1000:\n')

    cpio.add_executable('bin/busybox', busybox)
    cpio.put('bin/sh', b'busybox', stat.S_IFLNK | 0o777)

    for name in ['weir', 'weir-daemon']:
        cpio.add_executable(f'bin/{name}', binaries / name)
    for extra in extras:
        cpio.add_executable(f'bin/{extra.name}', extra)

    cpio.put('init', init.read_bytes())
    return cpio.finish()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', default=shutil.which('qemu-system-x86_64'))
    parser.add_argument('--firmware')
    parser.add_argument('--kernel', type=Path, default=Path('/usr/lib/modules') / os.uname().release / 'vmlinuz')
    parser.add_argument('--busybox', type=Path, default=shutil.which('busybox'))
    parser.add_argument('--bin', type=Path, default=Path('zig-out/bin'))
    parser.add_argument('--init', type=Path, default=Path(__file__).with_name('linux_guest.sh'))
    parser.add_argument('--extra', type=Path, action='append', default=[])
    parser.add_argument('--tcg', action='store_true')

    args = parser.parse_args()
    if not args.qemu or not args.busybox:
        parser.error('install QEMU and BusyBox or provide --qemu and --busybox')
    return args


def build_qemu_cmd(args, fd):
    machine = ['-accel', 'tcg', '-cpu', 'max'] if args.tcg else ['-accel', 'kvm', '-cpu', 'host']
    cmd = [
        args.qemu,
        *machine,
        '-m', '768',
        '-smp', '2',
        '-nographic',
        '-no-reboot',
        '-nodefaults',
        '-serial', 'stdio',
        '-nic', 'none',
        '-kernel', args.kernel,
        '-initrd', f'/proc/self/fd/{fd}',
        '-append', KERNEL_CMDLINE,
    ]
    if args.firmware:
        cmd.extend(['-L', args.firmware])
    return cmd


def run():
    args = parse_args()
    image = archive(args.busybox, args.bin, args.init, args.extra)

    fd = os.memfd_create('weir-guest')
    with os.fdopen(fd, 'wb') as file:
        file.write(image)
        file.flush()

        cmd = build_qemu_cmd(args, fd)
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, pass_fds=(fd,))

        text = result.stdout.decode(errors='replace').replace('\r', '')
        print(text)
        if result.returncode or 'WEIR_GUEST_PASS' not in text:
            sys.exit(1)


if __name__ == '__main__':
    run()
