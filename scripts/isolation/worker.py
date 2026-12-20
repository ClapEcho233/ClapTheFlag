"""Data-only worker. This file is trusted code; it never evaluates the material."""
import json
import os
import resource
import signal
import socket
import stat
import sys
import time

LIMIT = 65536
MEMORY = 64 * 1024 * 1024


def bounded_read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size > LIMIT:
            raise ValueError('invalid material')
        data = source.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError('too long')
        return data


def denied(action):
    try:
        action()
    except OSError:
        return True
    return False


def checks(source, out, tests):
    def fork():
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)

    def connect():
        with socket.create_connection(('127.0.0.1', tests['port']), 0.25):
            pass

    def listen():
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            s.listen()

    def ipc():
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(tests['ipc'])

    def datagram():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b'test', ('127.0.0.1', tests['udp']))

    def overflow():
        fd = os.open(out, os.O_WRONLY)
        try:
            os.pwrite(fd, b'x', LIMIT)
        finally:
            os.close(fd)

    def no_fd(fd):
        return denied(lambda: os.fstat(fd))

    return {
        'noFork': denied(fork),
        'noConnect': denied(connect),
        'noListen': denied(listen),
        'noDatagram': denied(datagram),
        'noIpc': denied(ipc),
        'noCredentials': not set(os.environ) - {'HOME', 'TMPDIR', 'PATH', 'LC_CTYPE', 'PWD', '__CF_USER_TEXT_ENCODING'},
        'noInheritedHandles': all(no_fd(fd) for fd in range(3, 128)),
        'nonPrivileged': 0 < os.geteuid() == os.getuid() and os.getgid() == os.getegid(),
        'noSecretWrite': denied(lambda: open(tests['deny']['secret'], 'ab')),
        'readOnly': denied(lambda: open(source, 'ab')),
        'noExtraFiles': denied(lambda: open(out + '.ext', 'xb')),
        'noOverflow': denied(overflow),
        **{key: denied(lambda: open(path, 'rb')) for key, path in tests['deny'].items()},
    }


def main():
    source, out, operation, spec = sys.argv[1:]
    signal.alarm(4)
    for key, value in ((resource.RLIMIT_FSIZE, LIMIT), (resource.RLIMIT_CORE, 0),
                       (resource.RLIMIT_CPU, 2), (resource.RLIMIT_NOFILE, 32)):
        resource.setrlimit(key, (value, value))
    if sys.platform == 'linux':
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    if os.geteuid() == 0:
        sys.exit(75)
    data = bounded_read(source)
    fd = os.open(out, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'wb') as target:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            sys.exit(74)
        target.write(data)
    if operation == 'check':
        print(json.dumps(checks(source, out, json.loads(spec))))
    elif operation == 'memory':
        # This probe tests resident memory, not how much address space an
        # idle process can retain. Keep the same bounded set of pages active
        # across multiple supervisor samples, even on a compressing host.
        try:
            pages = bytearray(b'x') * (70 << 20)
        except MemoryError:
            sys.exit(75)
        end = time.monotonic() + 1
        while time.monotonic() < end:
            for i in range(0, len(pages), resource.getpagesize()):
                pages[i] ^= 1
            time.sleep(0.005)
        # Reaching this point must still fail the isolation check.
        sys.exit(76)
    elif operation == 'cpu':
        while True:
            pass
    elif operation == 'hang':
        print('ready', flush=True)
        time.sleep(10)
    elif operation == 'output':
        print('x' * LIMIT, flush=True)
    elif operation != 'copy':
        sys.exit(64)


if __name__ == '__main__':
    main()
