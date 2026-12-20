"""PID 1 for one offline Linux command. Never imports or evaluates user code.

Only this trusted process can create stages. A fresh filter is installed
before every exec, including dash. Direct children are therefore the entire
job, even when a submitted program tries to spawn its own children.
"""
import ctypes
import os
import re
import resource
import signal
import subprocess
import sys
import time

MAX_ACTIVE = 4
MAX_STAGES = 64
cancelled = False


class Filter(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ushort), ('instructions', ctypes.c_void_p)]


def prepare_filter():
    with open('/child.bpf', 'rb') as f:
        code = f.read()
    if not code or len(code) % 8:
        raise ValueError('invalid stage policy')
    data = ctypes.create_string_buffer(code)
    program = Filter(len(code) // 8, ctypes.addressof(data))
    libc = ctypes.CDLL(None, use_errno=True)

    def apply(cpu, memory):
        for key, value in ((resource.RLIMIT_CPU, cpu), (resource.RLIMIT_AS, memory),
                           (resource.RLIMIT_NOFILE, 64)):
            resource.setrlimit(key, (value, value))
        # PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP / SECCOMP_MODE_FILTER.
        if (not data or libc.prctl(38, 1, 0, 0, 0) or
                libc.prctl(22, 2, ctypes.byref(program), 0, 0)):
            raise OSError('stage policy unavailable')

    return apply


def commands(source):
    """Split only unquoted list operators. Dash handles words/redirection."""
    start, quote, i = 0, '', 0
    while i < len(source):
        char = source[i]
        if char == '\\' and quote != "'":
            i += 2
            continue
        if quote:
            if char == quote:
                quote = ''
        elif char in ('"', "'"):
            quote = char
        elif char == '#' and (i == start or source[i - 1].isspace()):
            end = source.find('\n', i)
            yield source[start:i].strip(), '\n'
            start = i = len(source) if end < 0 else end + 1
            continue
        elif char == '&' and i > start and source[i - 1] in '><':
            pass
        elif char in ';&|\n':
            op = source[i:i + 2] if source[i:i + 2] in ('||', '&&') else char
            yield source[start:i].strip(), op
            start = i = i + len(op)
            continue
        i += 1
    if quote:
        raise ValueError('unclosed quote')
    yield source[start:].strip(), ''


def plan(source):
    if '\0' in source:
        raise ValueError('invalid shell input')
    result, stages, count, gate = [], [], 0, ';'
    for stage, op in commands(source):
        if not stage:
            if op == '\n' or not op and not stages and gate not in ('&&', '||'):
                continue
            raise ValueError('missing command')
        count += 1
        stages.append(stage)
        if count > MAX_STAGES or len(stages) > MAX_ACTIVE:
            raise ValueError('stage limit')
        if op != '|':
            result.append((gate, stages, op == '&'))
            gate, stages = op, []
    if not result:
        raise ValueError('empty command')
    return result


def dash(stage):
    # A real shell performs expansion, descriptor redirections and builtins.
    # Replace it for external programs so launches consume one slot each.
    match = re.match(r'([a-zA-Z_]+|:)(?:\s|[<>]|$)', stage)
    if match and match[1] in ('printf', 'echo', 'true', 'false', 'pwd', 'test', ':', 'exec', 'exit'):
        return stage
    return 'exec ' + stage


def cancel(*_):
    global cancelled
    cancelled = True


def run(groups):
    apply = prepare_filter()
    cpu = resource.getrlimit(resource.RLIMIT_CPU)[0]
    memory = resource.getrlimit(resource.RLIMIT_AS)[0]
    active, background = [], []
    status = 0

    def finish(jobs):
        while any(child.poll() is None for child, _, _ in jobs):
            if cancelled:
                raise InterruptedError
            time.sleep(0.002)
        for job in jobs:
            active.remove(job)
        code = jobs[-1][0].returncode if jobs else 0
        if any(p.returncode in (-signal.SIGKILL, -signal.SIGXCPU) for p, _, _ in jobs):
            raise TimeoutError('stage CPU limit')
        return code if code >= 0 else 128 - code

    try:
        for gate, stages, asynchronous in groups:
            if cancelled:
                raise InterruptedError
            if gate == '&&' and status != 0 or gate == '||' and status == 0:
                continue
            if stages == ['wait'] and not asynchronous:
                status = finish(background)
                background.clear()
                continue
            if len(stages) + len(background) > MAX_ACTIVE:
                raise ValueError('concurrent process limit')
            # A background pipeline reserves half the available budget.
            # Within a pipeline, the same hard ceilings are shared equally.
            # No credit for an active reservation until wait reaps it.
            used = resource.getrusage(resource.RUSAGE_CHILDREN)
            remaining = cpu - used.ru_utime - used.ru_stime - sum(n for _, n, _ in background)
            slots = len(stages) * (2 if asynchronous else 1)
            seconds = int(remaining // slots)
            size = (memory - sum(n for _, _, n in background)) // slots
            if seconds < 1:
                raise TimeoutError('remaining CPU below a whole second per stage')
            jobs, pipe = [], None
            for index, stage in enumerate(stages):
                if cancelled:
                    raise InterruptedError
                output = subprocess.PIPE if index + 1 < len(stages) else None
                child = subprocess.Popen(['/bin/sh', '-c', dash(stage), *sys.argv[1:]],
                                         stdin=pipe, stdout=output, close_fds=True,
                                         preexec_fn=lambda: apply(seconds, size))
                job = (child, seconds, size)
                active.append(job)
                jobs.append(job)
                if pipe is not None:
                    pipe.close()
                pipe = child.stdout
            if asynchronous:
                background.extend(jobs)
                status = 0
            else:
                status = finish(jobs)
        return status
    finally:
        for child, _, _ in active:
            child.kill()
        for child, _, _ in active:
            child.wait()


def main():
    if os.getpid() != 1 or not sys.flags.isolated or not sys.flags.no_site:
        return 125
    signal.signal(signal.SIGTERM, cancel)
    try:
        with open(sys.argv[1], encoding='utf-8') as source:
            return run(plan(source.read()))
    except InterruptedError:
        return 143
    except TimeoutError as err:
        print(err, file=sys.stderr)
        return 137
    except (ValueError, OSError, subprocess.SubprocessError):
        print('Invalid or unavailable shell stage (up to 4 concurrent, 64 total)', file=sys.stderr)
        return 125


if __name__ == '__main__':
    sys.exit(main())
