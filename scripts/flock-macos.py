#!/usr/bin/python3 -I
"""Implement util-linux flock -n -E CODE --no-fork FILE COMMAND... for the macOS lab."""
import fcntl
import os
import sys

args = sys.argv[1:]
if len(args) < 6 or args[:2] != ["-n", "-E"] or args[3] != "--no-fork":
    sys.exit("unsupported flock options")
fd = os.open(args[4], os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(int(args[2]))
os.set_inheritable(fd, True)
os.execvp(args[5], args[5:])
