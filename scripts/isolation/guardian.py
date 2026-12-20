"""Supervise an offline command. Only the supervisors are trusted."""
import base64
from contextlib import ExitStack, nullcontext
import errno
import re
import hashlib
import json
import os
from pathlib import Path
import platform
import selectors
import resource
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
WORKER = HERE / 'worker.py'
RESEARCH = HERE / 'research_runner.py'
DARWIN = sys.platform == 'darwin'
CAP = 65536
# Non-system backends are allowed only for the checksum-verified, privately
# extracted Debian package used by the Linux acceptance probe.
TEST_BWRAP = '573236e5328ac2ebb08f59ae3a9805b4f8d12bdef14be8af4450d5463294985f'
ENV = {'HOME': '/nonexistent', 'TMPDIR': '/nonexistent', 'PATH': '/nonexistent'}
PROFILE = """(version 1)
(deny default)
(allow file-read-data (literal "/"))
(allow file-read* file-map-executable (subpath "/System/Volumes/Preboot/Cryptexes") (subpath "/System/Cryptexes"))
(allow file-map-executable (subpath "/usr/lib") (subpath "/System/Library") (subpath (param "LIB")))
(allow process-exec (literal (param "PY")))
(allow file-read* (subpath "/usr/lib") (subpath "/System/Library") (subpath (param "LIB"))
 (literal "/dev/null") (literal "/dev/urandom") (literal (param "WORKER"))
 (literal (param "INPUT")) (literal (param "OUTPUT")))
(allow file-read-metadata (literal "/") (literal "/dev"))
(allow file-write-data (literal (param "OUTPUT")))
(allow sysctl-read)
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def backend(override=None):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError('nonprivileged user required')
    if DARWIN:
        path = '/usr/bin/sandbox-exec'
    elif sys.platform == 'linux' and platform.machine() == 'x86_64':
        path = os.environ.get('CTF_BWRAP', '/usr/bin/bwrap')
    else:
        raise RuntimeError('unverified platform')
    path = override or path
    info = os.lstat(path)
    if (not os.path.isabs(path) or not stat.S_ISREG(info.st_mode) or
            info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022) or not os.access(path, os.X_OK)):
        raise RuntimeError('unsupported backend')
    if path in ('/usr/bin/bwrap', '/usr/bin/sandbox-exec'):
        if info.st_uid != 0:
            raise RuntimeError('untrusted system backend')
    elif (DARWIN or info.st_uid != os.getuid() or info.st_size > (1 << 20) or
          digest(Path(path).read_bytes()) != TEST_BWRAP):
        raise RuntimeError('unverified test backend')
    return path


def seccomp(work=False, *, supervisor=False, web=False, stage=False):
    # Linux x86-64. Require the native ABI. Block process creation, debugging,
    # communication, namespace changes and io_uring even in a new namespace.
    rules = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xc000003e), (6, 0, 0, 0x80000000),
             (0x20, 0, 0, 0), (0x35, 0, 1, 0x40000000), (6, 0, 0, 0x80000000)]
    # Writable bind targets must remain non-executable and cannot carry
    # unmetered extended attributes. Linux x86-64 chmod and xattr families.
    extra = (90, 91, 188, 189, 190, 197, 198, 199, 268, 452, 463) if work else ()
    if web:
        # The only route in --unshare-net is private loopback. Require
        # AF_INET + SOCK_STREAM even here, excluding local/packet sockets.
        rules += [(0x15, 0, 7, 41),
                  (0x20, 0, 0, 16), (0x15, 1, 0, 2), (6, 0, 0, 0x50001),
                  (0x20, 0, 0, 24), (0x54, 0, 0, 15), (0x15, 1, 0, 1), (6, 0, 0, 0x50001),
                  (0x20, 0, 0, 0)]
    else:
        extra += (41, 42, 49, 50)
    if not supervisor:
        extra += (56, 57, 58, 435)
    if stage:
        # Untrusted stages cannot signal their supervisor, use namespace
        # IPC, modify another task's limits, create anonymous file stores
        # or install additional kernel communication endpoints.
        extra += (29, 30, 31, 62, 64, 65, 66, 67, 68, 69, 70, 71, 129, 200, 234,
                  240, 241, 242, 243, 244, 245, 246, 248, 249, 250, 297, 319,
                  323, 424, 428, 429, 430, 431, 432, 433, 434, 438, 440, 442)
        rules += [(0x15, 0, 3, 302), (0x20, 0, 0, 16), (0x15, 1, 0, 0),
                  (6, 0, 0, 0x50001), (0x20, 0, 0, 0)]
    for nr in (53, 101, 165, 166, 272, 308, 310, 311, 321, 425, 426, 427) + extra:
        rules.extend([(0x15, 0, 1, nr), (6, 0, 0, 0x50001)])
    rules.append((6, 0, 0, 0x7fff0000))
    return b''.join(struct.pack('HBBI', *rule) for rule in rules)


def command(root, operation, tests, filters):
    path = backend()
    source, target = str(root / 'material'), str(root / 'result')
    if DARWIN:
        prefix = Path(sys.prefix).resolve()
        app = prefix / 'Resources/Python.app/Contents/MacOS/Python'
        python = str(app if app.is_file() else Path(sys.executable).resolve())
        paths = dict(PY=python, LIB=str(prefix), WORKER=str(WORKER), INPUT=source, OUTPUT=target)
        args = [path] + [arg for k, v in paths.items() for arg in ('-D', k + '=' + v)]
        args += ['-p', PROFILE, python, '-IBS', str(WORKER), source, target]
    else:
        lib = '/usr/lib/python%d.%d' % sys.version_info[:2]
        filters.write(seccomp())
        filters.seek(0)
        args = [path, '--unshare-user', '--unshare-net', '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-cgroup-try', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                '--disable-userns', '--clearenv', '--setenv', 'HOME', '/nonexistent',
                '--setenv', 'PATH', '/nonexistent', '--setenv', 'TMPDIR', '/nonexistent',
                '--ro-bind', '/usr/bin/python3', '/usr/bin/python3',
                '--ro-bind', lib, lib, '--ro-bind', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu',
                '--symlink', '/lib/x86_64-linux-gnu', '/lib64',
                '--ro-bind', str(WORKER), '/worker.py', '--ro-bind', source, '/material',
                '--bind', target, '/result', '--remount-ro', '/', '--chdir', '/',
                '--seccomp', str(filters.fileno()), '/usr/bin/python3', '-IBS', '/worker.py',
                '/material', '/result']
    return args + [operation, json.dumps(tests)]


def apply_limits(cpu=2, memory=64 << 20, file_size=CAP):
    # The supervisor sets immutable ceilings before launching the backend.
    for key, value in ((resource.RLIMIT_FSIZE, file_size), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, cpu)):
        resource.setrlimit(key, (value, value))
    if not DARWIN:
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))


if DARWIN:
    import ctypes
    libproc = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    libproc.proc_pid_rusage.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p)
    libproc.proc_pid_rusage.restype = ctypes.c_int


def resident_size(child):
    # rusage_info_v0 in sys/resource.h. Popen owns the PID until wait.
    info = ctypes.create_string_buffer(16 + 10 * 8)
    if libproc.proc_pid_rusage(child.pid, 0, ctypes.byref(info)):
        if child.poll() is not None:
            return 0
        raise OSError(ctypes.get_errno(), 'Cannot verify worker memory')
    return struct.unpack_from('=Q', info, 16 + 6 * 8)[0]


def run(data, operation='copy', tests=None, control=None, on_start=None, seconds=5):
    if len(data) > CAP:
        raise ValueError('material too large')
    # Root is created by this process, never selected by model data. Only the
    # two regular files are accessible to the worker. No directory write right.
    with tempfile.TemporaryDirectory(prefix='ctf-scope-') as name, tempfile.TemporaryFile() as filters:
        root = Path(name).resolve()
        source = root / 'material'
        source.write_bytes(data)
        source.chmod(0o400)
        result = root / 'result'
        result.touch(mode=0o600, exist_ok=False)
        if tests:
            (root / 'link').symlink_to(tests['deny']['secret'])
            tests['deny']['outwardLink'] = str(root / 'link')
        args = command(root, operation, tests, filters)
        deadline = time.monotonic() + seconds
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env=ENV, cwd='/', close_fds=True, preexec_fn=apply_limits,
                              pass_fds=() if DARWIN else (filters.fileno(),)) as child, selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ)
            if control is not None:
                sel.register(control, selectors.EVENT_READ)
            output = bytearray()
            reason = None
            try:
                while True:
                    if DARWIN and resident_size(child) > 64 << 20:
                        reason = 'memory_limit'
                        break
                    if time.monotonic() >= deadline:
                        reason = 'timeout'
                        break
                    ready = sel.select(min(0.01, max(0, deadline - time.monotonic())))
                    if not ready:
                        continue
                    if any(key.fileobj is control for key, _ in ready):
                        reason = 'cancelled'
                        break
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > 4096:
                        reason = 'output_limit'
                        break
                    if on_start and output == b'ready\n':
                        on_start(child.pid, str(root))
                if not reason:
                    child.wait(timeout=max(0.01, deadline - time.monotonic()))
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)
            if reason:
                return reason, b''
            if child.returncode:
                if not DARWIN and operation == 'memory' and child.returncode == 75:
                    return 'memory_limit', b''
                if operation == 'cpu' and child.returncode in (-9, -signal.SIGXCPU, 137, 128 + signal.SIGXCPU):
                    return 'cpu_limit', b''
                raise RuntimeError('isolated tool failed: ' + str(child.returncode) + ' ' +
                                   (output.decode(errors='replace')[:400] if tests else ''))
            if result.is_symlink() or result.stat().st_size > CAP or result.read_bytes() != data:
                raise ValueError('unverified output')
            return 'ok', bytes(output) if tests else result.read_bytes()


# A single, offline computation over an immutable byte stream. The supervisor
# never imports the submitted script, evaluates it or passes it to a shell.
COMMANDS = ('python3', 'wc', 'head', 'tail', 'od', 'sort', 'uniq', 'cut')
INPUT_LIMIT = 4 << 20
COMMAND_PROFILE = """(version 1)
(deny default)
(allow process-exec (literal (param "BIN")))
(allow file-read-data (literal "/"))
(allow file-read-metadata (literal "/") (literal "/dev") (literal (param "ROOT")))
(allow file-read* file-map-executable (subpath "/System/Volumes/Preboot/Cryptexes") (subpath "/System/Cryptexes"))
(allow file-map-executable (subpath "/usr/lib") (subpath "/System/Library") (subpath (param "LIB")))
(allow file-read* (subpath "/usr/lib") (subpath "/System/Library") (subpath (param "LIB"))
 (literal "/dev/null") (literal "/dev/urandom") (literal (param "SCRIPT")) (literal (param "INPUT")))
(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name "kern.osrelease") (sysctl-name "kern.ostype") (sysctl-name "kern.osversion") (sysctl-name "kern.argmax") (sysctl-name "kern.osproductversion"))
"""


# Only the explicit work protocol materializes a private snapshot. Directory
# creation stays in the supervisor. Pre-opened names and RLIMIT_FSIZE bound
# actual writable storage, even for code that never exits normally.
WORK_FILES = 16
WORK_FRAME = 2 << 20


def work_path(name):
    if (not isinstance(name, str) or len(name) > 160 or not name.startswith('work/') or
            not all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', n) for n in name.split('/'))):
        raise ValueError('invalid work path')
    return name


def stage(root, work):
    files, writes = work['files'], work['writes']
    if (not isinstance(files, dict) or len(files) > WORK_FILES or not isinstance(writes, list)
            or len(writes) != len(set(writes)) or not set(writes).issubset(files)):
        raise ValueError('invalid work snapshot')
    (root / 'work').mkdir(mode=0o700)
    ids = {}
    for name, encoded in files.items():
        path = root / work_path(name)
        data = base64.b64decode(encoded, validate=True)
        if len(data) > CAP:
            raise ValueError('file quota')
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as f:
            f.write(data)
            st = os.fstat(f.fileno())
            ids[name] = (st.st_dev, st.st_ino)
        path.chmod(0o600 if name in writes else 0o400)
    return ids


def collect(root, ids, writes):
    results = {}
    for name, identity in ids.items():
        path = root / name
        if path.resolve() != path:
            raise ValueError('file path changed')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > CAP or
                    (st.st_dev, st.st_ino) != identity or st.st_uid != os.getuid()):
                raise ValueError('file changed')
            if name in writes:
                results[name] = base64.b64encode(f.read(CAP + 1)).decode('ascii')
    return results


# Only a trusted work frame can name an installed package set. The
# supervisor verifies its bytes, but never imports the runtime or wheels.
KIT_NAMES = ('runtime', 'misc', 'scientific')
KIT_ENV = dict(ENV, VECLIB_MAXIMUM_THREADS='1', OPENBLAS_NUM_THREADS='1',
               OMP_NUM_THREADS='1', OMP_THREAD_LIMIT='1', MKL_NUM_THREADS='1')
LINUX_LOCK = HERE.parent / 'python-kits.linux-x86_64.lock.json'


def kit_mode(path, libc):
    info = path.lstat()
    if (info.st_uid not in (0, os.getuid()) or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise ValueError('untrusted kit entry')
    # Linux reflects the effective POSIX ACL group mask in the mode bits.
    if not DARWIN:
        return info
    # Darwin extended ACLs can grant write access despite read-only mode
    # bits. sys/acl.h: EXTENDED, FIRST_ENTRY/NEXT_ENTRY, ALLOW/DENY and
    # the data, append, removal, attribute, ACL and ownership write bits.
    acl = ctypes.c_void_p(libc.acl_get_link_np(os.fsencode(path), 0x100))
    if not acl.value:
        if ctypes.get_errno() != errno.ENOENT:
            raise ValueError('cannot verify kit ACL')
        return info
    try:
        pos, entry, tag, mask = 0, ctypes.c_void_p(), ctypes.c_int(), ctypes.c_uint64()
        changes = sum(1 << n for n in (2, 4, 5, 6, 8, 10, 12, 13))
        while libc.acl_get_entry(acl, pos, ctypes.byref(entry)) == 0:
            if (libc.acl_get_tag_type(entry, ctypes.byref(tag)) or tag.value not in (1, 2) or
                    libc.acl_get_permset_mask_np(entry, ctypes.byref(mask)) or tag.value == 1 and mask.value & changes):
                raise ValueError('untrusted kit ACL')
            pos = -1
        if ctypes.get_errno() != errno.EINVAL:
            raise ValueError('cannot verify kit ACL')
        return info
    finally:
        libc.acl_free(acl)


def kit_hash(base, libc, *, programs=False):
    entries = []
    pending = [base]
    while pending:
        path = pending.pop()
        name = path.relative_to(base).as_posix()
        if re.search(r'[\x00-\x1f\x7f-\x9f]', name):
            raise ValueError('invalid kit path')
        info = kit_mode(path, libc)
        executable = stat.S_ISDIR(info.st_mode) or programs and name.startswith('bin/')
        if not DARWIN and stat.S_IMODE(info.st_mode) != (0o555 if executable else 0o444):
            raise ValueError('unsealed Linux kit entry')
        if stat.S_ISDIR(info.st_mode):
            pending.extend(path.iterdir())
            continue
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            if not os.path.samestat(info, os.fstat(fd)):
                raise ValueError('changed kit entry')
            h = hashlib.sha256()
            for chunk in iter(lambda: source.read(1 << 20), b''):
                h.update(chunk)
            after = os.fstat(fd)
            if info.st_ctime_ns != after.st_ctime_ns or info.st_size != after.st_size:
                raise ValueError('changed kit file')
        entries.append((name.encode('utf8'), h.hexdigest().encode('ascii')))
    h = hashlib.sha256()
    for name, fingerprint in sorted(entries):
        h.update(fingerprint + b'  ' + name + b'\n')
    return h.hexdigest()


def verify_kits(kits):
    supported = (DARWIN and platform.machine() == 'arm64' or
                 sys.platform == 'linux' and platform.machine() == 'x86_64')
    if (not supported or not isinstance(kits, dict) or
            set(kits) != {'root', 'hashes', 'use'} or not isinstance(kits['root'], str) or
            kits['use'] not in (['misc'], ['scientific'], ['misc', 'scientific'])):
        raise ValueError('invalid Python kits')
    root, hashes = Path(kits['root']), kits['hashes']
    if (not root.is_absolute() or str(root) != kits['root'] or '..' in root.parts or
            root.parts[-3:-1] != ('data', 'python-kits') or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', root.name) or
            re.search(r'[\x00-\x1f\x7f-\x9f]', str(root)) or not isinstance(hashes, dict) or set(hashes) != set(KIT_NAMES) or
            any(not isinstance(v, str) or not re.fullmatch(r'[0-9a-f]{64}', v) for v in hashes.values())):
        raise ValueError('invalid kit manifest')
    libc = None
    if DARWIN:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.acl_get_link_np.restype = ctypes.c_void_p
    for parent in (*reversed(root.parents), root):
        if not stat.S_ISDIR(kit_mode(parent, libc).st_mode):
            raise ValueError('invalid kit directory')
    groups = KIT_NAMES if DARWIN else KIT_NAMES[1:]
    if set(os.listdir(root)) != set(groups):
        raise ValueError('invalid kit roots')
    if not DARWIN:
        manifest = kit_mode(LINUX_LOCK, None)
        if not stat.S_ISREG(manifest.st_mode) or manifest.st_size > 65536:
            raise ValueError('invalid Linux kit manifest')
        lock = json.loads(LINUX_LOCK.read_bytes())
        executable = Path('/usr/bin/python3')
        if (root != HERE.parents[1] / 'data' / 'python-kits' / lock['id'] or
                stat.S_IMODE(root.lstat().st_mode) != 0o555 or lock['hashes'] != hashes or
                platform.python_version() != lock['versions']['runtime'] or
                digest(executable.read_bytes()) != hashes['runtime']):
            raise ValueError('changed Linux runtime or kit manifest')
    for name in groups:
        path = root / name
        if not stat.S_ISDIR(path.lstat().st_mode) or kit_hash(path, libc) != hashes[name]:
            raise ValueError('changed Python kit')
    if not DARWIN:
        return Path('/usr'), executable, [str(root / name) for name in kits['use']]
    runtime = root / 'runtime'
    executable = runtime / 'bin/python3.13'
    if not stat.S_ISREG(executable.lstat().st_mode) or not os.access(executable, os.X_OK):
        raise ValueError('invalid kit executable')
    return runtime, executable, [str(root / name) for name in kits['use']]


# -I ignores PYTHONPATH and -S suppresses site initialization. Supply
# only verified package roots, keeping submitted bytes out of the launcher.
KIT_MAIN = """def _start():
    import sys
    if (sys.version_info[:3] != %r or sys.prefix != %r or
            any(not p.startswith(sys.prefix + '/') for p in sys.path)):
        raise SystemExit('unexpected Python runtime')
    sys.path.extend(%r)
    # NumPy asks for the architecture via uname. Seatbelt denies the host
    # name. Keep that denial and expose only the public platform fields.
    platform_fields = %r
    if platform_fields:
        import os
        try:
            os.uname()
        except PermissionError:
            identity = os.uname_result(platform_fields)
            os.uname = lambda: identity
    del sys.argv[0]
    del sys.orig_argv[2:4]
    filename = sys.argv[0]
    with open(filename, 'rb') as source:
        program = compile(source.read(), filename, 'exec', dont_inherit=True)
    globals()['__file__'] = filename
    del globals()['_start']
    exec(program, globals())
_start()
"""


RESEARCH_LOCK = HERE.parent / 'research-packs.linux-x86_64.lock.json'
RESEARCH_PACKS = ('crypto', 'development', 'forensics', 'linux', 'misc', 'pwn', 're', 'scientific', 'web')
SCRATCH = 8 << 20


def private_outputs(root, writes, transport):
    """Called only in the trusted child, before exec of non-setuid bwrap.

    FSIZE is per process, so cannot distinguish a scratch image from a
    declared 64 KiB result. Give each result a separate size-limited tmpfs.
    These mounts exist only in our new namespace. The parent receives open
    files, never mounts or paths supplied by a stage.
    """
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    if not uid or uid != os.geteuid() or gid != os.getegid():
        raise RuntimeError('nonprivileged child required')
    def namespaces():
        return tuple(os.stat('/proc/self/ns/' + name).st_ino for name in ('user', 'mnt'))
    before = namespaces()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
    if any(a == b for a, b in zip(before, namespaces(), strict=True)):
        raise RuntimeError('missing private output namespace')
    Path('/proc/self/setgroups').write_text('deny')
    Path('/proc/self/uid_map').write_text('%d %d 1\n' % (uid, uid))
    Path('/proc/self/gid_map').write_text('%d %d 1\n' % (gid, gid))
    # MS_PRIVATE | MS_REC first. Never propagate a mount, in either direction.
    if os.getuid() != uid or os.getgid() != gid or libc.mount(None, b'/', None, (1 << 18) | (1 << 14), None):
        raise RuntimeError('output namespace unavailable')
    files = []
    with ExitStack() as stack:
        for i, name in enumerate(writes):
            directory = root / ('slot%d' % i)
            # MS_NOSUID | MS_NODEV | MS_NOEXEC, one regular file and root.
            if libc.mount(b'tmpfs', os.fsencode(directory), b'tmpfs', 14,
                          b'size=%d,nr_inodes=2,mode=0700' % CAP):
                raise RuntimeError('output filesystem unavailable')
            output = stack.enter_context((directory / 'value').open('xb+', buffering=0))
            output.write((root / name).read_bytes())
            os.fchmod(output.fileno(), 0o600)
            files.append(output.fileno())
        # Drop namespace setup capabilities and prevent privilege changes
        # before the original independent bubblewrap isolation is applied.
        header = (ctypes.c_uint * 2)(0x20080522, 0)
        empty = (ctypes.c_uint * 6)()
        if libc.capset(header, empty) or libc.prctl(38, 1, 0, 0, 0):
            raise RuntimeError('cannot seal output namespace')
        if socket.send_fds(transport, [b'O'], files) != 1:
            raise RuntimeError('cannot pin output files')


def pinned_outputs(stack, receiver, writes):
    receiver.settimeout(1)
    marker, fds, flags, _ = socket.recv_fds(receiver, 1, len(writes), socket.MSG_CMSG_CLOEXEC)
    for fd in fds:
        stack.callback(os.close, fd)
    if marker != b'O' or flags & socket.MSG_CTRUNC or len(fds) != len(writes):
        raise RuntimeError('missing output descriptors')
    return dict(zip(writes, fds, strict=True))


def collect_outputs(files):
    result = {}
    oversize = False
    for name, fd in files.items():
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid()
                or stat.S_IMODE(st.st_mode) != 0o600):
            raise ValueError('invalid output file')
        # Physical blocks are capped independently. A sparse file may
        # nevertheless claim a larger logical size. Reject the whole update
        # without losing the execution receipt or reading a single hole.
        if st.st_size > CAP:
            oversize = True
            continue
        data = os.pread(fd, CAP + 1, 0)
        if len(data) != st.st_size:
            raise ValueError('changed output file')
        result[name] = base64.b64encode(data).decode('ascii')
    return None if oversize else result


def locked(path, expected):
    info = kit_mode(path, None)
    if not stat.S_ISREG(info.st_mode) or info.st_size > 1 << 20 or path.resolve() != path:
        raise ValueError('invalid runtime manifest')
    raw = path.read_bytes()
    if digest(raw) != expected:
        raise ValueError('runtime manifest changed')
    return json.loads(raw)


def verify_research(grant):
    if (sys.platform != 'linux' or platform.machine() != 'x86_64' or not isinstance(grant, dict) or
            set(grant) != {'packs', 'manifest', 'pythonManifest'}):
        raise ValueError('invalid Linux package grant')
    packs = grant['packs']
    if (not isinstance(packs, list) or len(packs) > len(RESEARCH_PACKS) or
            packs != [p for p in RESEARCH_PACKS if p in packs] or 'linux' not in packs or
            'pwn' in packs and 'development' not in packs):
        raise ValueError('invalid Linux package selection')
    lock = locked(RESEARCH_LOCK, grant['manifest'])
    py = locked(LINUX_LOCK, grant['pythonManifest'])
    if (not re.fullmatch(r'[A-Za-z0-9][.a-zA-Z0-9_-]{0,120}', lock['id']) or
            set(lock['hashes']) != set(RESEARCH_PACKS) or
            platform.python_version() != py['versions']['runtime'] or
            digest(Path('/usr/bin/python3').read_bytes()) != py['hashes']['runtime']):
        raise ValueError('invalid Linux runtime')
    root = HERE.parents[1] / 'data' / 'research-packs' / lock['id']
    for parent in (*reversed(root.parents), root):
        if not stat.S_ISDIR(kit_mode(parent, None).st_mode):
            raise ValueError('invalid package directory')
    if stat.S_IMODE(root.lstat().st_mode) != 0o555 or set(os.listdir(root)) != set(RESEARCH_PACKS):
        raise ValueError('unsealed package set')
    for name in packs:
        path = root / name
        if not stat.S_ISDIR(path.lstat().st_mode) or kit_hash(path, None, programs=True) != lock['hashes'][name]:
            raise ValueError('changed package')
    use = [name for name in ('misc', 'scientific') if name in packs]
    python = []
    if use:
        kit_root = HERE.parents[1] / 'data' / 'python-kits' / py['id']
        _, _, python = verify_kits(dict(root=str(kit_root), use=use, hashes=py['hashes']))
    return root, packs, python


def research_command(root, script, argv, filters, work):
    package, packs, python = verify_research(work['research'])
    web = 'web' in packs
    filters.write(seccomp(work=True, web=web, supervisor=True))
    filters.seek(0)
    child_filter = root / 'child.bpf'
    child_filter.write_bytes(seccomp(work=True, web=web, stage=True))
    lib = '/usr/lib/python%d.%d' % sys.version_info[:2]
    cmd = [backend(), '--unshare-user', '--unshare-net', '--unshare-pid', '--unshare-ipc',
           '--unshare-uts', '--unshare-cgroup-try', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
           '--disable-userns', '--clearenv', '--hostname', 'offline',
           '--ro-bind', '/usr/bin/python3', '/usr/bin/python3', '--ro-bind', lib, lib,
           '--ro-bind', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu',
           '--symlink', '/lib/x86_64-linux-gnu', '/lib64', '--symlink', '/research/linux/bin/sh', '/bin/sh',
           '--dev-bind', '/dev/null', '/dev/null', '--size', str(SCRATCH), '--tmpfs', '/tmp',
           '--ro-bind', str(RESEARCH), '/runner.py', '--ro-bind', str(child_filter), '/child.bpf',
           '--ro-bind', str(script), '/job/main.sh', '--ro-bind', str(root / 'input'), '/job/input',
           '--ro-bind', str(root / 'work'), '/job/work']
    for i, file in enumerate(work['writes']):
        directory = root / ('slot%d' % i)
        directory.mkdir(mode=0o700)
        cmd += ['--bind', str(directory / 'value'), '/job/' + file]
    if 'development' in packs:
        cmd += ['--symlink', '/research/development/include', '/usr/include',
                '--symlink', '/research/development/lib', '/usr/lib/x86_64-linux-gnu']
    paths = ['/research/' + name for name in packs]
    for name, visible in zip(packs, paths, strict=True):
        cmd += ['--ro-bind', str(package / name), visible]
    modules = [path + '/python' for path in paths]
    for path in python:
        target = '/kits/' + Path(path).name
        cmd += ['--ro-bind', path, target]
        modules.append(target)
    env = dict(KIT_ENV, HOME='/tmp', TMPDIR='/tmp', LC_ALL='C', PYTHONNOUSERSITE='1',
               GCONV_PATH='/lib/x86_64-linux-gnu/gconv',
               PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=':'.join(modules),
               PATH=':'.join([p + '/bin' for p in paths] + ['/usr/bin', '/bin']),
               LD_LIBRARY_PATH=':'.join(p + '/lib' for p in paths))
    for key, value in env.items():
        cmd += ['--setenv', key, value]
    return cmd + ['--remount-ro', '/', '--chdir', '/job', '--seccomp', str(filters.fileno()),
                  '/usr/bin/python3', '-IBS', '/runner.py', work.get('script', 'main.sh'), *argv]


def program(root, spec, filters, work=None):
    name = spec['command']
    packaged = work is not None and 'kits' in work
    research = work is not None and 'research' in work
    if 'kits' in spec or 'research' in spec or packaged and name != 'python3':
        raise ValueError('kits require a Python work command')
    argv = spec.get('args', [])
    if (name != 'shell' if research else name not in COMMANDS) or not isinstance(argv, list) or len(argv) > 64:
        raise ValueError('unsupported command')
    if any(not isinstance(arg, str) or len(arg.encode()) > 4096 or '\x00' in arg for arg in argv):
        raise ValueError('invalid argv')
    script = root / 'main.py'
    code = spec.get('code', '')
    existing = work.get('script') if work else None
    if existing is not None and (work_path(existing) not in work['files'] or existing in work['writes'] or code):
        raise ValueError('invalid script')
    if not isinstance(code, str) or len(code.encode()) > CAP or bool(code or existing) != (name in ('python3', 'shell')):
        raise ValueError('expected a program for python3 or shell')
    script.write_bytes(code.encode())
    script.chmod(0o400)
    if research:
        return research_command(root, script, argv, filters, work)
    executable = '/usr/bin/' + name
    if name == 'python3':
        argv = ['-IBS', existing or 'main.py'] + argv
    selected = []
    if packaged:
        prefix, python, selected = verify_kits(work['kits'])
        executable = str(python)
        fields = ('Darwin', '', platform.release(), '', 'arm64') if DARWIN and 'scientific' in work['kits']['use'] else None
        visible = selected if DARWIN else ['/kits/' + k for k in work['kits']['use']]
        version = (3, 13, 12) if DARWIN else sys.version_info[:3]
        argv[1:1] = ['-c', KIT_MAIN % (version, str(prefix), visible, fields)]
    path = backend()
    if DARWIN:
        if not packaged:
            prefix = Path(sys.prefix).resolve()
        if not packaged and name == 'python3':
            app = prefix / 'Resources/Python.app/Contents/MacOS/Python'
            executable = str(app if app.is_file() else Path(sys.executable).resolve())
        paths = dict(BIN=executable, LIB=str(prefix), ROOT=str(root),
                     SCRIPT=str(script), INPUT=str(root / 'input'))
        profile = COMMAND_PROFILE
        for i, package in enumerate(selected):
            paths['KIT%d' % i] = package
            profile += '(allow file-read* file-map-executable (subpath (param "KIT%d")))' % i
        if work:
            paths['WORK'] = str(root / 'work')
            profile += '(allow file-read* (subpath (param "WORK")))'
            for i, file in enumerate(work['writes']):
                paths['OUT%d' % i] = str(root / file)
                profile += '(allow file-write-data (literal (param "OUT%d")))' % i
        return [path] + [v for k, x in paths.items() for v in ('-D', k + '=' + x)] + [
            '-p', profile, executable, *argv]
    filters.write(seccomp(work is not None))
    filters.seek(0)
    cmd = [path, '--unshare-user', '--unshare-net', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
           '--unshare-cgroup-try', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
           '--disable-userns', '--clearenv',
           '--ro-bind', executable, executable, '--ro-bind', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu',
           '--symlink', '/lib/x86_64-linux-gnu', '/lib64']
    for key, value in (KIT_ENV if packaged else ENV).items():
        cmd += ['--setenv', key, value]
    if packaged:
        for source, target in zip(selected, visible, strict=True):
            cmd += ['--ro-bind', source, target]
    if name == 'python3':
        lib = '/usr/lib/python%d.%d' % sys.version_info[:2]
        cmd += ['--ro-bind', lib, lib, '--ro-bind', str(script), '/job/main.py']
    if work:
        cmd += ['--ro-bind', str(root / 'work'), '/job/work']
        for file in work['writes']:
            cmd += ['--bind', str(root / file), '/job/' + file]
    return cmd + ['--ro-bind', str(root / 'input'), '/job/input', '--remount-ro', '/', '--chdir', '/job',
                  '--seccomp', str(filters.fileno()), executable, *argv]


def stop_metered(child, info, research=False):
    # Killing the monitor would orphan the job and lose its CPU usage. Only
    # signal the PID supplied by bwrap, pinned and confirmed as its child.
    # bwrap then waits for the job, so the kernel charges both just once.
    end = time.monotonic() + 3
    while child.poll() is None:
        try:
            pid = json.loads(os.pread(info.fileno(), 4096, 0))['child-pid']
        except json.JSONDecodeError:
            # Cancellation can arrive before the launch report is complete.
            if time.monotonic() >= end:
                raise RuntimeError('missing sandbox process receipt')
            time.sleep(0.005)
            continue
        if type(pid) is not int or pid <= 1:
            raise RuntimeError('invalid sandbox process receipt')
        try:
            fd = os.pidfd_open(pid)
            try:
                direct = Path('/proc/%d/task/%d/children' % (child.pid, child.pid))
                if str(pid) in direct.read_text().split():
                    # For a pipeline PID 1 must reap all its stages first.
                    # A signal sent before it installs its handler is ignored.
                    signal.pidfd_send_signal(fd, signal.SIGTERM if research else signal.SIGKILL)
            finally:
                os.close(fd)
        except (FileNotFoundError, ProcessLookupError):
            # Natural termination may race the controller.
            pass
        try:
            child.wait(timeout=0.05 if research else max(0.01, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            if time.monotonic() >= end:
                raise RuntimeError('sandbox failed to reap stages')


def compute(data, spec, control=None, seconds=None, on_start=None, work=None, on_spawn=None):
    if len(data) > INPUT_LIMIT:
        raise ValueError('input limit')
    metered = work is not None and 'resources' in work
    packaged = work is not None and 'kits' in work
    research = work is not None and 'research' in work
    if research and (not metered or packaged or spec.get('command') != 'shell'):
        raise ValueError('research requires metered shell work')
    if packaged and (not metered or spec.get('command') != 'python3'):
        raise ValueError('Python kits require metered Python work')
    max_cpu, max_memory, wall = (8, 256 << 20, 12) if metered and (packaged or research) else (2, 64 << 20, 5)
    seconds = wall if seconds is None else min(seconds, wall)
    cpu, memory = 2, 64 << 20
    if metered:
        limits = work['resources']
        if not isinstance(limits, dict) or set(limits) != {'cpuSeconds', 'memoryBytes'}:
            raise ValueError('invalid resource fields')
        cpu, memory = limits['cpuSeconds'], limits['memoryBytes']
        if type(cpu) is not int or type(memory) is not int or not 1 <= cpu <= max_cpu or not 1 <= memory <= max_memory:
            raise ValueError('invalid resource limit')
    report = tempfile.TemporaryFile() if metered and not DARWIN else nullcontext()
    with report as info, tempfile.TemporaryDirectory(prefix='ctf-run-') as tmp, tempfile.TemporaryFile() as filters, ExitStack() as stack:
        root = Path(tmp).resolve()
        (root / 'input').write_bytes(data)
        (root / 'input').chmod(0o400)
        ids = stage(root, work) if work is not None else None
        cmd = program(root, spec, filters, work)
        separate = research and bool(work['writes'])
        if separate:
            receiver, sender = socket.socketpair(type=socket.SOCK_SEQPACKET)
            stack.enter_context(receiver)
            stack.enter_context(sender)

        def prepare():
            if separate:
                private_outputs(root, work['writes'], sender)
            apply_limits(cpu, memory, SCRATCH if research else CAP)
        fds = () if DARWIN else (filters.fileno(),)
        if info is not None:
            # Job stages cannot fork. Our optional PID 1 reaps them itself
            # to preserve accounting through the backend's single wait.
            cmd[1:1] = ['--as-pid-1', '--info-fd', str(info.fileno())]
            fds += (info.fileno(),)
        # Each framed command gets a fresh supervisor. Its sole child is
        # the backend, including any sandboxed process it reaps.
        if metered:
            if control is not None:
                with selectors.DefaultSelector() as admission:
                    admission.register(control, selectors.EVENT_READ)
                    if admission.select(0):
                        return dict(cancelledBeforeStart=True)
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env=KIT_ENV if packaged else ENV, cwd=str(root) if DARWIN else '/', close_fds=True,
                              preexec_fn=prepare,
                              pass_fds=fds) as child, selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ)
            if control is not None:
                sel.register(control, selectors.EVENT_READ)
            deadline = time.monotonic() + seconds
            output = bytearray()
            reason = None
            try:
                if separate:
                    sender.close()
                    pinned = pinned_outputs(stack, receiver, work['writes'])
                    receiver.close()
                if on_spawn:
                    on_spawn()
                while True:
                    if DARWIN and resident_size(child) > memory:
                        reason = 'memory_limit'
                        break
                    if time.monotonic() >= deadline:
                        reason = 'timeout'
                        break
                    ready = sel.select(0.01)
                    if any(key.fileobj is control for key, _ in ready):
                        reason = 'cancelled'
                        break
                    if ready:
                        part = os.read(child.stdout.fileno(), 8192)
                        if part:
                            output.extend(part)
                            if on_start and output == b'ready\n':
                                on_start(child.pid, str(root))
                            if len(output) > CAP:
                                reason = 'output_limit'
                                break
                        else:
                            sel.unregister(child.stdout)
                            if child.poll() is not None:
                                break
                    elif child.poll() is not None:
                        # Wait until the output pipe has also been drained.
                        if child.stdout.fileno() not in sel.get_map():
                            break
            finally:
                try:
                    if info is not None:
                        stop_metered(child, info, research)
                finally:
                    # If the receipt cannot be validated, fail without a
                    # measurement and let --die-with-parent stop the job.
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=3)
            result = dict(exit=child.returncode, reason=reason, output=bytes(output[:CAP]).decode('utf8', 'replace'))
            if packaged:
                result['output'] = result['output'].replace(work['kits']['root'], '<python-kit>')
            if metered:
                usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                elapsed = (usage.ru_utime - before.ru_utime) + (usage.ru_stime - before.ru_stime)
                result['compute'] = dict(cpuMicros=round(elapsed * 1000000),
                                         peakBytes=usage.ru_maxrss * (1 if DARWIN else 1024))
            if ids is not None and reason != 'cancelled':
                files = collect_outputs(pinned) if separate else collect(root, ids, work['writes'])
                if files is None:
                    result.update(files={}, publicationError='file_limit')
                else:
                    result['files'] = files
            return result


def compute_request(persistent=False, metered=False):
    # The control pipe closing while a large frame is in transit used to
    # leave an ambiguous reservation, even though no process had started.
    def receive(size):
        data = sys.stdin.buffer.read(size)
        if len(data) != size:
            if metered:
                print(json.dumps(dict(cancelledBeforeStart=True)))
                sys.exit(0)
            sys.exit(64)
        return data

    n, length = struct.unpack('>II', receive(8))
    if n > (WORK_FRAME if persistent else 2 * CAP) or length > INPUT_LIMIT:
        sys.exit(64)
    spec = json.loads(receive(n))
    data = receive(length)
    work = spec.pop('work') if persistent else None
    if metered and 'resources' not in work:
        sys.exit(64)
    if work is not None and ('kits' in work or 'research' in work) and not metered:
        sys.exit(64)
    # Only this supervisor owns the framing channel. Child output is always
    # collected separately and encoded inside the final JSON receipt.
    spawned = (lambda: os.write(1, b'+')) if metered else None
    print(json.dumps(compute(data, spec, control=sys.stdin.buffer, work=work, on_spawn=spawned), ensure_ascii=False))


def proof():
    path = backend()
    version = (platform.mac_ver()[0] if DARWIN else
               subprocess.check_output([path, '--version'], env=ENV, text=True).strip())
    return dict(platform=platform.system(), kernel=platform.release(), backend=path, version=version,
                runtime=sys.version.split()[0], backendDigest=digest(Path(path).read_bytes()),
                policy=digest(Path(__file__).read_bytes() + WORKER.read_bytes() + RESEARCH.read_bytes()),
                limits=dict(processes=1, bytes=CAP, cpuSeconds=2, memoryMiB=64, wallSeconds=5, diagnostics=4096))


if __name__ == '__main__':
    if sys.argv[1:] in (['compute'], ['work'], ['metered']):
        compute_request(sys.argv[1] != 'compute', sys.argv[1] == 'metered')
        sys.exit(0)
    # Exactly one length-prefixed input. EOF on the same pipe means the
    # controller died or cancelled. No command line or path from the caller.
    header = sys.stdin.buffer.read(4)
    size, = struct.unpack('>I', header)
    if size > CAP:
        sys.exit(64)
    data = sys.stdin.buffer.read(size)
    if len(data) != size:
        sys.exit(64)
    status, result = run(data, control=sys.stdin.buffer)
    if status != 'ok':
        sys.exit(70)
    sys.stdout.buffer.write(result)
