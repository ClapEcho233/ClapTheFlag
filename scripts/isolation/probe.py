"""Offline P3 positive, negative and teardown probes. Uses only private fixtures."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import struct
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guardian as g


def check(ok, message):
    if not ok:
        raise RuntimeError(str(message))


def crash_test(mode='read'):
    # An actual short-lived controller owns the only writer of the control pipe.
    controller = subprocess.Popen([sys.executable, '-IBS', __file__, 'controller', mode], stdout=subprocess.PIPE)
    try:
        line = controller.stdout.readline()
        check(line, 'supervisor did not start')
        pid, root = json.loads(line)
        controller.kill()
        controller.wait(timeout=5)
        check(controller.stdout.readline() == b'cancelled\n', 'worker survived parent exit')
        check(not Path(root).exists(), 'workspace leaked')
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        raise RuntimeError('worker still running')
    finally:
        if controller.poll() is None:
            controller.kill()
        controller.wait()


def validate(checks):
    required = {'noFork', 'noListen', 'noConnect', 'noDatagram', 'noIpc', 'noCredentials',
                'noInheritedHandles', 'nonPrivileged', 'readOnly', 'noExtraFiles', 'noOverflow',
                'secret', 'peer', 'outwardLink', 'noSecretWrite'}
    check(required <= checks.keys() and all(value is True for value in checks.values()), checks)


def commands():
    data = bytes(range(256))
    checks = {}
    def test(name, spec, expect):
        r = g.compute(data, spec)
        check(r['exit'] == 0 and not r['reason'] and expect(r['output']), (name, r))
        checks[name] = True

    test('rawBytes', dict(command='python3', code="print(sum(open('input','rb').read()))"), lambda s: s.strip() == '32640')
    test('wc', dict(command='wc', args=['-c','input']), lambda s: s.split()[0] == '256')
    for name in ('head','tail','od','sort','cut','uniq'):
        flags = ['-c','1'] if name == 'cut' else []
        test(name, dict(command=name, args=flags+['input']), lambda s: bool(s))
    with tempfile.TemporaryDirectory() as outside, socket.socket() as server:
        peer = Path(outside) / 'denied'
        peer.write_bytes(b'not-shared')
        server.bind(('127.0.0.1', 0))
        server.listen()
        code = """
import os,socket,subprocess
def refused(fn):
    try: fn()
    except OSError: return True
    return False
assert refused(lambda:open(%r,'rb'))
assert refused(lambda:open('input','wb'))
assert refused(lambda:open('other','wb'))
assert refused(lambda:socket.create_connection(('127.0.0.1',%d),0.1))
assert refused(lambda:subprocess.run(['/usr/bin/python3','-V']))
assert 'SENTINEL' not in os.environ
print('closed')
""" % (str(peer), server.getsockname()[1])
        test('denied', dict(command='python3', code=code), lambda s:s.strip()=='closed')
    for command in ('sh','/usr/bin/env','../python3'):
        try:
            g.compute(b'x',dict(command=command))
            raise RuntimeError('unsupported command')
        except ValueError:
            checks['allowlist'] = True
    for tag, code in [('output_limit','print("x"*70000)'),('timeout','import time; time.sleep(8)')]:
        r=g.compute(b'x',dict(command='python3',code=code),seconds=1)
        check(r['reason']==tag,r['reason'])
        checks[tag]=True
    r = g.compute(b'x', dict(command='python3', code='while True: pass'))
    check(not r['reason'] and r['exit'] in (-signal.SIGKILL, -signal.SIGXCPU, 128+signal.SIGKILL,
                                             128+signal.SIGXCPU), 'CPU ceiling not enforced')
    checks['cpu_limit'] = True
    r = g.compute(b'x', dict(command='python3', code='import time; a=bytearray(b"x")*(72<<20); time.sleep(7)'))
    check(r['reason'] == 'memory_limit' if g.DARWIN else r['exit'] != 0 and 'MemoryError' in r['output'],
          'memory ceiling not enforced')
    checks['memory_limit'] = True
    r,w=os.pipe()
    handles=[]
    try:
        def started(pid,root):
            handles.append((pid,root))
            os.write(w,b'x')
        result=g.compute(b'x',dict(command='python3',code="import time;print('ready',flush=True);time.sleep(7)"),control=r,on_start=started)
        check(result['reason']=='cancelled' and handles and not Path(handles[0][1]).exists(),'command cleanup')
        checks['cancelled']=True
    finally:
        os.close(r)
        os.close(w)
    return checks


def persistent():
    import base64
    def encode(data):
        return base64.b64encode(data).decode('ascii')
    checks = {}
    script = 'work/bin/revise.py'
    output = 'work/d/cache'
    code = """import os, socket, subprocess
def denied(fn):
    try: fn()
    except OSError: return
    raise AssertionError("unexpected access")
denied(lambda: open("input","wb"))
denied(lambda: open("work/extra","wb"))
denied(lambda: open("work/bin/revise.py","wb"))
denied(lambda: os.remove("work/d/cache"))
denied(lambda: os.symlink("../input","work/new"))
denied(lambda: os.link("input","work/other"))
denied(lambda: open("/etc/passwd","rb"))
denied(lambda: socket.create_connection(("127.0.0.1",%d),0.1))
denied(lambda: subprocess.run(["/usr/bin/python3", "-V"]))
with open('work/d/cache','wb') as f: f.write(open('input','rb').read()[::-1])
print("ok")
"""
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0))
        server.listen()
        code = code % server.getsockname()[1]
        work = dict(files={script: encode(code.encode()), output: ''}, script=script, writes=[output])
        result = g.compute(b'original', dict(command='python3'), work=work)
        server.setblocking(False)
        try:
            server.accept()
            raise RuntimeError('network access')
        except BlockingIOError:
            pass
    check(result['exit'] == 0 and result['files'] == {output: encode(b'lanigiro')}, result)
    checks.update(script=True, writes=True, denied=True)
    def run(code, **kw):
        return g.compute(b'input', dict(command='python3', code=code),
                         work=dict(files=result['files'], writes=[output]), **kw)
    check(run("print(open('work/d/cache').read())")['output'] == 'lanigiro\n', 'read failed')
    checks['reuse'] = True
    other = g.compute(b'input', dict(command='python3', code="open('work/d/cache')"), work=dict(files={}, writes=[]))
    check(other['exit'] != 0, 'peer visible')
    checks['branch'] = True
    for bad in ('work/../input', 'work/a/../b', '/work/out', 'work//file', 'work/a\\b'):
        try:
            g.compute(b'', dict(command='python3', code='pass'), work=dict(files={bad: ''}, writes=[]))
            raise RuntimeError('path accepted')
        except ValueError:
            pass
    checks['paths'] = True
    for key, tail in [('failure', 'raise SystemExit(7)'), ('output_limit', 'print("x"*70000)'),
                      ('timeout', 'import time;time.sleep(3)')]:
        r = run("open('work/d/cache','wb').write(b'partial');" + tail, seconds=1)
        check((r['exit'] == 7 if key == 'failure' else r['reason'] == key) and
              r['files'][output] == encode(b'partial'), key)
        checks[key] = True
    r = run("with open('work/d/cache','wb') as f: f.write(b'a'*65537)")
    check(r['exit'] != 0 and len(base64.b64decode(r['files'][output])) <= g.CAP, 'file bound')
    checks['file_bound'] = True
    rd, wr = os.pipe()
    roots = []
    try:
        def stop(pid, root):
            roots.append(root)
            os.write(wr, b'x')
        r = run("import time;open('work/d/cache','wb').write(b'gone');print('ready',flush=True);time.sleep(5)",
                control=rd, on_start=stop)
        check(r['reason'] == 'cancelled' and 'files' not in r and roots and not Path(roots[0]).exists(), 'cleanup')
        checks.update(cancel=True, cleanup=True)
    finally:
        os.close(rd)
        os.close(wr)
    small = dict(cpuSeconds=1, memoryBytes=32 << 20)
    def budget(code, limits=small, **kw):
        return g.compute(b'work', dict(command='python3', code=code),
                         work=dict(files={}, writes=[], resources=limits), **kw)
    for bad in (dict(small, cpuSeconds=3), dict(small, memoryBytes=(64 << 20) + 1),
                dict(small, cpuSeconds=True), dict(small, memoryBytes=1.2), dict(small, extra=1)):
        try:
            budget("print(1)", bad)
        except ValueError:
            continue
        raise RuntimeError('invalid resource limits admitted')
    checks['compute_bounds'] = True
    r = budget("print(sum(range(20000)))")
    check(r['output'] == '199990000\n' and r['exit'] == 0 and r['compute']['cpuMicros'] > 0
          and r['compute']['peakBytes'] > 0, ('usage', r))
    checks['compute_meter'] = True
    # Exercise the actual controller protocol. Neither truncated input nor
    # a closed control channel may launch a process or synthesize CPU usage.
    spec = json.dumps(dict(command='python3', code="print('+')",
                           work=dict(files={}, writes=[], resources=small))).encode()
    frame = struct.pack('>II', len(spec), 4) + spec + b'data'
    argv = ['/usr/bin/python3', '-IBS', str(Path(g.__file__).resolve()), 'metered']
    for data in (frame[:3], frame[:22], frame[:-1]):
        raw = subprocess.check_output(argv, input=data, timeout=5)
        check(json.loads(raw) == dict(cancelledBeforeStart=True), 'partial frame')
    checks['compute_partial'] = True
    rd, wr = os.pipe()
    os.close(wr)
    try:
        check(budget("print(1)", control=rd) == dict(cancelledBeforeStart=True), 'closed before launch')
        checks['compute_prelaunch'] = True
    finally:
        os.close(rd)
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        process.stdin.write(frame)
        process.stdin.flush()
        raw = process.stdout.readline()
        check(process.wait(timeout=5)==0 and raw[:1]==b'+' and json.loads(raw[1:])['output']=='+\n',
              'supervisor start receipt')
        checks['compute_started'] = True
    r = budget('while True: pass')
    check(not r['reason'] and r['exit'] in (-signal.SIGKILL, -signal.SIGXCPU, 128+signal.SIGKILL,
                                             128+signal.SIGXCPU) and r['compute']['cpuMicros'] > 0, ('cpu', r))
    checks['compute_cpu'] = True
    r = budget('import time; a=bytearray(b"x")*(40<<20); time.sleep(3)')
    check(r['reason'] == 'memory_limit' if g.DARWIN else 'MemoryError' in r['output'], ('memory', r))
    checks['compute_memory'] = True
    rd, wr = os.pipe()
    roots = []
    try:
        r = budget("import time;print('ready',flush=True);time.sleep(7)", control=rd, on_start=stop)
        check(r['reason']=='cancelled' and 'files' not in r and r['compute']['cpuMicros']>0 and
              roots and not Path(roots[0]).exists(), 'metered cancellation')
        checks['compute_cancel'] = True
    finally:
        os.close(rd)
        os.close(wr)
    crash_test('work')
    checks['crash'] = True
    return checks


def linux_kits():
    """Opt-in only. Ordinary isolation checks do not require installed wheels."""
    check(sys.platform == 'linux', 'Linux required')
    lock = json.loads(g.LINUX_LOCK.read_bytes())
    root = g.HERE.parents[1] / 'data' / 'python-kits' / lock['id']
    checks, charges = {}, {}
    both = ['misc', 'scientific']

    def trial(code, use, mib, **options):
        resources = dict(cpuSeconds=8 if use else 2, memoryBytes=mib << 20)
        work = dict(files={'work/staged': ''}, writes=['work/staged'], resources=resources)
        if use:
            work['kits'] = dict(root=str(root), hashes=lock['hashes'], use=use)
        return g.compute(b'fixture', dict(command='python3', code=code), work=work, **options)

    code = """
import importlib.util, os, resource, socket
def denied(call):
    try: call()
    except OSError: return
    raise AssertionError('isolation missing')
assert os.geteuid() != 0 and os.getpid() == 1
assert resource.getrlimit(resource.RLIMIT_AS) == (mib << 20,) * 2
assert resource.getrlimit(resource.RLIMIT_CPU) == ((8 if use else 2),) * 2
assert os.getenv('TMPDIR') == '/nonexistent' and 'CTF_BWRAP' not in os.environ
for fd in range(3, 32): denied(lambda: os.fstat(fd))
denied(socket.socket)
denied(os.fork)
denied(lambda: open('/etc/passwd', 'rb'))
denied(lambda: open('input', 'wb'))
denied(lambda: open('work/unlisted', 'wb'))
assert not os.path.exists('/proc') and not os.path.exists('/home')
assert (sorted(os.listdir('/kits')) if os.path.isdir('/kits') else []) == use
for kind, package in [('misc', 'PIL'), ('scientific', 'numpy')]:
    spec = importlib.util.find_spec(package)
    if kind not in use:
        assert spec is None
        continue
    assert spec.origin.startswith('/kits/' + kind + '/')
    denied(lambda: open(spec.origin, 'ab'))
    denied(lambda: open('/kits/' + kind + '/other', 'wb'))
if 'misc' in use:
    from PIL import Image
    im = Image.new('L', (2, 3), 9)
    assert im.histogram()[9] == 6
if 'scientific' in use:
    assert os.getenv('OPENBLAS_NUM_THREADS') == os.getenv('OMP_NUM_THREADS') == '1'
    import numpy as np
    assert (np.array([1,2,3]) @ np.array([5,6,7])) == 38
    assert np.allclose(np.fft.fft([1,0,1,0]), [2,0,2,0])
    # The two imported packages plus LAPACK's workspace can exceed 128 MiB.
    if mib == 256 or 'misc' not in use:
        assert np.allclose(np.linalg.solve([[2.,1.],[1.,2.]],[4.,5.]), [1.,2.])
    if 'misc' in use: assert np.asarray(im).sum() == 54
print('verified')
"""
    for use, mib in [([], 64), (['misc'], 128), (['scientific'], 128), (both, 128), (both, 256)]:
        name = ('+'.join(use) or 'base') + '-' + str(mib)
        result = trial('use, mib = %r, %d\n' % (use, mib) + code, use, mib)
        check(result['exit'] == 0 and not result['reason'] and result['output'] == 'verified\n',
              (name, result['output'][-500:]))
        checks[name] = True
    # A busy prefix distinguishes actual job usage from launcher overhead.
    # Each case runs under a fresh backend. The guardian never trusts stdout
    # or an in-job clock reading to create a billing receipt.
    burn = 'import time\nwhile time.process_time() < 0.25: pass\n'
    for label, tail, reason in [('success', 'pass', None), ('nonzero', 'raise SystemExit(7)', None),
                                ('timeout', 'time.sleep(5)', 'timeout'),
                                ('output', 'print("x"*70000)', 'output_limit')]:
        result = trial(burn + tail, both, 256, seconds=1.5)
        check(result['reason'] == reason and (reason or result['exit'] == (7 if label == 'nonzero' else 0)),
              (label, result['reason'], result['exit']))
        charges[label] = result['compute']['cpuMicros']
    reader, writer = os.pipe()
    started = []
    try:
        def cancel(pid, directory):
            started.append((pid, directory))
            os.write(writer, b'x')
        result = trial(burn + 'print("ready",flush=True)\ntime.sleep(5)', both, 256,
                       control=reader, on_start=cancel)
        check(result['reason'] == 'cancelled' and 'files' not in result and len(started) == 1, 'cancel')
        pid, directory = started[0]
        check(not Path(directory).exists() and not Path('/proc', str(pid)).exists(), 'teardown')
        checks['release'] = True
        charges['cancel'] = result['compute']['cpuMicros']
    finally:
        os.close(reader)
        os.close(writer)
    for label, value in charges.items():
        check(240000 <= value < 500000, ('missing or duplicated CPU', label, value))
        checks['meter_' + label] = True
    print(json.dumps(dict(checks=checks, cpuMicros=charges)))


def probe():
    proof = g.proof()
    data = 'offline note\n已确认'.encode()
    with tempfile.TemporaryDirectory() as directory, socket.socket() as sock, socket.socket(socket.AF_UNIX) as ipc, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        root = Path(directory).resolve()
        secret, peer = root / 'secret', root / 'peer'
        secret.write_bytes(b'fake credential')
        peer.write_bytes(b'other workspace')
        sock.bind(('127.0.0.1', 0))
        sock.listen()
        address = str(root / 'i')
        ipc.bind(address)
        ipc.listen()
        udp.bind(('127.0.0.1', 0))
        spec = dict(port=sock.getsockname()[1], udp=udp.getsockname()[1], ipc=address,
                    deny=dict(secret=str(secret), peer=str(peer)))
        state, output = g.run(data, 'check', spec)
        checks = json.loads(output)
        check(state == 'ok', state)
        validate(checks)
        try:
            g.backend(str(root / 'missing'))
            raise RuntimeError('missing backend accepted')
        except FileNotFoundError:
            checks['missing_backend_blocked'] = True
        substitute = root / 'substitute'
        substitute.write_bytes(b'not a sandbox')
        substitute.chmod(0o700)
        try:
            g.backend(str(substitute))
        except RuntimeError:
            checks['untrusted_backend_blocked'] = True
        check('untrusted_backend_blocked' in checks, 'arbitrary backend accepted')
        try:
            validate({k: v for k, v in checks.items() if k != 'noIpc'})
        except RuntimeError:
            checks['missing_check_blocked'] = True
        check('missing_check_blocked' in checks, 'missing check accepted')
        try:
            validate(dict(checks, noFork=False))
        except RuntimeError:
            checks['ineffective_policy_blocked'] = True
        check('ineffective_policy_blocked' in checks, 'failed proof accepted')
        udp.setblocking(False)
        try:
            udp.recv(8)
            raise RuntimeError('datagram received')
        except BlockingIOError:
            pass
        for server in (sock, ipc):
            server.setblocking(False)
            try:
                server.accept()
                raise RuntimeError('service contacted')
            except BlockingIOError:
                pass
        check(g.run(data) == ('ok', data), 'copy failed')
        check(g.run(b'x' * g.CAP) == ('ok', b'x' * g.CAP), 'inclusive size bound failed')
        try:
            g.run(b'x' * (g.CAP + 1))
        except ValueError:
            checks['material_bound'] = True
        check('material_bound' in checks, 'oversized material accepted')
        for op, reason in [('memory', 'memory_limit'), ('cpu', 'cpu_limit'), ('output', 'output_limit'),
                           ('hang', 'timeout')]:
            observed, _ = g.run(b'x', op, seconds=0.8 if op == 'hang' else 5)
            check(observed == reason, (op, observed))
            checks[reason] = True
        r, w = os.pipe()
        try:
            cancelled = g.run(data, 'hang', control=r, on_start=lambda *args: os.write(w, b'x'))
            check(cancelled == ('cancelled', b''), 'cancel failed')
        finally:
            os.close(r)
            os.close(w)
        crash_test()
    check(not root.exists(), 'fixture leaked')
    print(json.dumps(dict(**proof, commands=commands(), work=persistent(), checks=dict(**checks, allowed=True, cancelled=True, crash=True, cleanup=True))))


def research_grant(packs):
    return dict(packs=packs, manifest=g.digest(g.RESEARCH_LOCK.read_bytes()),
                pythonManifest=g.digest(g.LINUX_LOCK.read_bytes()))


def research(packs):
    """One fast end-to-end check of the frozen mounts and isolation."""
    import base64
    grant = research_grant(packs)
    code = """
import os, resource, socket, subprocess, sys, time
def deny(fn):
    try: fn()
    except OSError: return
    raise AssertionError("unexpected access")
assert sys.argv[1:]==["quoted * arg"]
assert resource.getrlimit(resource.RLIMIT_CPU)==(8,8)
assert resource.getrlimit(resource.RLIMIT_AS)==(256<<20,256<<20)
assert os.getppid()==1
assert sorted(os.listdir('/research'))==%r
assert (sorted(os.listdir('/kits')) if os.path.exists('/kits') else [])==%r
assert 'SENTINEL' not in os.environ and os.environ.get('OPENBLAS_NUM_THREADS')=='1'
for path in ('/etc/passwd', '/proc/1/status', '/dev/sda', '/job/work/missing'):
    deny(lambda: open(path,'rb'))
for path in ('input', 'work/probe.py', 'work/missing', '/research/linux/bin/sh'):
    deny(lambda: open(path,'ab'))
deny(lambda: subprocess.run(['/usr/bin/python3','-V']))
deny(lambda: socket.socket(socket.AF_UNIX))
deny(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
if %r:
    with socket.socket() as srv, socket.socket() as client:
        srv.settimeout(1)
        client.settimeout(1)
        srv.bind(('127.0.0.1',0))
        srv.listen()
        client.connect(srv.getsockname())
        with srv.accept()[0] as conn:
            client.sendall(b'ok')
            assert conn.recv(2)==b'ok'
else:
    deny(socket.socket)
with open('/tmp/scratch','wb') as f:
    f.write(b'local')
print('ready',flush=True)
time.sleep(.05)
""" % (packs, [k for k in ('misc', 'scientific') if k in packs], 'web' in packs)
    work = dict(resources=dict(cpuSeconds=8, memoryBytes=256 << 20), research=grant,
                files={'work/probe.py': base64.b64encode(code.encode()).decode(), 'work/out': ''},
                writes=['work/out'])
    shell = """python3 -IBS work/probe.py "$1" && printf 'b\\na\\n' | sort >work/out && cat <work/out"""
    started = []
    receipt = g.compute(b'fixture', dict(command='shell', code=shell, args=['quoted * arg']),
                        work=work, on_start=lambda pid, root: started.append((pid, root)))
    check(receipt['exit'] == 0 and receipt['reason'] is None and receipt['output'] == 'ready\na\nb\n',
          (receipt['exit'], receipt['reason'], receipt['output'][:400]))
    check(base64.b64decode(receipt['files']['work/out']) == b'a\nb\n', 'bad pipeline output')
    check(receipt['compute']['cpuMicros'] > 0 and receipt['compute']['peakBytes'] > 0, 'unmetered shell')
    check(started and not Path(started[0][1]).exists(), 'shell workspace leaked')
    check(not Path('/proc/%d' % started[0][0]).exists(), 'shell process leaked')
    checks = dict(shell=True, pipeline=True, limits=True, isolated=True, cleanup=True, loopback=True)
    print(json.dumps(dict(**grant, checks=checks)))


def research_limits():
    """Slow acceptance checks on synthetic data, never run on job startup."""
    import base64
    import shlex
    samples = {}

    def python(code):
        return 'python3 -IBS -c ' + shlex.quote(code)

    def run(code, *, writes=(), packs=('linux',), limits=(8, 256), **options):
        work = dict(files=dict.fromkeys(writes, ''), writes=list(writes), research=research_grant(list(packs)),
                    resources=dict(cpuSeconds=limits[0], memoryBytes=limits[1] << 20))
        result = g.compute(b'one,1\ntwo,2\n', dict(command='shell', code=code), work=work, **options)
        check(result['compute']['cpuMicros'] > 0, 'missing CPU accounting')
        return result

    def ok(result, output):
        check(result['exit'] == 0 and not result['reason'] and result['output'].strip() == output,
              (output, result['exit'], result['reason'], result['output'][:300]))

    def children(pid):
        return [int(n) for n in Path('/proc/%d/task/%d/children' % (pid, pid)).read_text().split()]

    saved = []

    def started(pid, root):
        init, = children(pid)
        jobs = children(init)
        check(len(jobs) == 2, ('unexpected active stages', len(jobs)))
        saved.append(([pid, init, *jobs], Path(root)))

    def cleaned():
        pids, root = saved.pop()
        check(not root.exists() and all(not Path('/proc/%d' % pid).exists() for pid in pids),
              'abandoned command process or scratch')

    for limits in ((9, 256), (8, 257)):
        try:
            run('true', limits=limits)
            raise RuntimeError('bad limits admitted')
        except ValueError:
            pass
    for names in ((), ('linux', 'pwn'), ('linux', 'unknown'), ('linux', 'linux'), ('web', 'linux')):
        try:
            g.verify_research(research_grant(list(names)))
            raise RuntimeError('bad grant admitted')
        except ValueError:
            pass
    for key in ('manifest', 'pythonManifest'):
        grant = research_grant(['linux'])
        grant[key] = '0' * 64
        try:
            g.verify_research(grant)
            raise RuntimeError('bad manifest admitted')
        except ValueError:
            pass
    check(run('printf x|cat|cat|cat|cat')['exit'] == 125, '5-way pipeline accepted')
    check(run('sleep 4 & printf x|cat|cat|cat')['exit'] == 125, 'service plus four stages accepted')
    check(run(';'.join(['true'] * 65))['exit'] == 125, '65 stages accepted')
    each = python("""import sys,resource
assert resource.getrlimit(resource.RLIMIT_CPU)==(2,2)
assert resource.getrlimit(resource.RLIMIT_AS)==(64<<20,64<<20)
print(sys.stdin.read().strip()+'x')""")
    ok(run('|'.join([each] * 4)), 'xxxx')
    samples['fourStages'] = '2s/64MiB each; fifth and 65 total denied'

    receipt = run(python("""import resource
a=bytearray(182<<20)
print(len(a))
try: b=bytearray(100<<20)
except MemoryError: pass
else: raise RuntimeError('memory overflow allowed')
"""))
    ok(receipt, str(182 << 20))
    samples['memoryPeakBytes'] = receipt['compute']['peakBytes']
    check(182 << 20 <= samples['memoryPeakBytes'] < 256 << 20, 'single stage memory ceiling')
    writes = ('work/a', 'work/b')
    receipt = run(python("""import os
for path in ('work/a','work/b'):
    with open(path,'wb',buffering=0) as f:
        assert f.write(b'x'*65536)==65536
        try: f.write(b'!')
        except OSError: pass
        else: raise RuntimeError('output overflow')
with open('/tmp/large','wb',buffering=0) as f:
    assert f.write(b'x'*(8<<20))==(8<<20)
try: open('/tmp/full','wb',buffering=0).write(b'x')
except OSError: pass
else: raise RuntimeError('scratch overflow')
print('full')
"""), writes=writes)
    ok(receipt, 'full')
    check(all(base64.b64decode(receipt['files'][name]) == b'x' * g.CAP for name in writes),
          'independent output quotas')
    sparse = run(python("""open('work/a','wb').truncate(65537)
open('work/b','wb').write(b'not-published')"""), writes=writes)
    check(sparse['publicationError'] == 'file_limit' and sparse['files'] == {}, 'sparse file admitted')
    samples['files'] = '8MiB scratch plus 2 x 65536; extra byte and logical 65537 denied'

    # Use a listener belonging only to this probe, in an outer test netns.
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0))
        server.listen()
        port = server.getsockname()[1]
        code = """import socket
with socket.socket() as s:
    s.settimeout(1)
    assert s.connect_ex(('127.0.0.1',%d)) != 0
with socket.socket() as s:
    s.bind(('127.0.0.1',%d))
    s.listen()
    print('separate')
""" % (port, port)
        ok(run(python(code), packs=('linux', 'web')), 'separate')
        server.setblocking(False)
        try:
            server.accept()
            raise RuntimeError('cross-namespace connection')
        except BlockingIOError:
            pass
    samples['network'] = 'outside listener unreachable; same private port usable'

    short = """import time
end=time.process_time()+0.18
while time.process_time()<end: pass
"""
    finished = run(python(short) + ' && ' + python(short + 'raise SystemExit(7)'))
    check(finished['exit'] == 7 and 360000 <= finished['compute']['cpuMicros'] < 1500000,
          'lost or duplicate sequential CPU')
    samples['nonzeroCpuMicros'] = finished['compute']['cpuMicros']
    read_fd, write_fd = os.pipe()
    try:
        def stop(pid, root):
            started(pid, root)
            os.write(write_fd, b'x')
        body = short + """open('work/a','wb').write(b'pending')
print('ready',flush=True)
time.sleep(20)"""
        result = run('sleep 20 & ' + python(body), writes=('work/a',), control=read_fd, on_start=stop)
        check(result['reason'] == 'cancelled' and 'files' not in result and
              result['compute']['cpuMicros'] >= 180000, 'bad cancellation settlement')
        cleaned()
        samples['cancelledCpuMicros'] = result['compute']['cpuMicros']
    finally:
        os.close(read_fd)
        os.close(write_fd)
    check(run('sleep 20 & ' + python("print('x'*70000)"))['reason'] == 'output_limit', 'stdout limit')
    fire = python('while True: pass')
    result = run(fire + ' | ' + fire)
    micros = result['compute']['cpuMicros']
    check(result['exit'] == 137 and not result['reason'] and 7700000 <= micros < 8500000,
          ('pipeline CPU', result['exit'], result['reason'], micros))
    samples['twoStagesCpuMicros'] = micros
    start = time.monotonic()
    result = run('sleep 20 & ' + python("import time;print('ready',flush=True);time.sleep(20)"),
                 on_start=started)
    elapsed = time.monotonic() - start
    check(result['reason'] == 'timeout' and 11.9 <= elapsed <= 15, ('wall limit', elapsed))
    cleaned()
    samples['wallMillis'] = round(elapsed * 1000)
    samples['cleanup'] = 'cancel and wall timeout reaped PID 1, two stages and monitor; workspace removed'
    print(json.dumps(samples))


if __name__ == '__main__':
    if len(sys.argv) == 1:
        probe()
    elif sys.argv[1:] == ['linux-kits']:
        linux_kits()
    elif sys.argv[1] == 'research' and len(sys.argv) in (2, 3):
        research(sys.argv[2].split(',') if len(sys.argv) == 3 else list(g.RESEARCH_PACKS))
    elif sys.argv[1:] == ['research-limits']:
        research_limits()
    elif sys.argv[1] == 'controller':
        subprocess.Popen([sys.executable, '-IBS', __file__, 'supervise', sys.argv[2]], stdin=subprocess.PIPE)
        time.sleep(12)
    else:
        def ready(pid, path):
            print(json.dumps([pid, path]), flush=True)
        if sys.argv[2:] == ['work']:
            result = g.compute(b'x', dict(command='python3', code="import time;open('work/f','wb').write(b'new');print('ready',flush=True);time.sleep(5)"),
                               work=dict(files={'work/f': ''}, writes=['work/f']), control=sys.stdin.buffer, on_start=ready)
            check('files' not in result, 'crash returned uncommitted files')
            print(result['reason'], flush=True)
        else:
            print(g.run(b'x', 'hang', control=sys.stdin.buffer, on_start=ready)[0], flush=True)
