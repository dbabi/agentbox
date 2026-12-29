# onterm.py ANSWER CMD...: CMD on a terminal of its own, which is 1000 lines high and 200 columns wide, so that no page of it waits for a
# key. It types ANSWER once, at the first prompt of the form "Type ...: ". Nobody answers a second one: CMD and what it started are killed
# 400 s after its start. Its output goes to stdout with plain line ends. Its exit status is CMD's, or 137 if CMD was killed, and never 0 if
# a part of the output is missing.
import fcntl
import os
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import threading
import time

answer, cmd = sys.argv[1], sys.argv[2:]
ours, its = os.openpty()
fcntl.ioctl(its, termios.TIOCSWINSZ, struct.pack("HHHH", 1000, 200, 0, 0))
child = subprocess.Popen(cmd, stdin=its, stdout=its, stderr=its, start_new_session=True)
os.close(its)


def kill():
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except OSError:  # nothing of the group is left
        pass


killer = threading.Timer(400, kill)
killer.start()
# the output ends once nobody has the terminal open any more; if a process has left CMD's group, 10 s after the kill or after 64 MiB
out, end, cut = b"", time.monotonic() + 410, 0
while len(out) < 1 << 26 and select.select([ours], [], [], max(0, end - time.monotonic()))[0]:
    try:
        read = os.read(ours, 65536)
    except OSError:  # how Linux says it
        read = b""
    if not read:
        break
    out += read
    if answer and re.search(rb"Type [^\n]*: $", out):
        os.write(ours, answer.encode() + b"\n")
        answer = ""
else:
    cut = 1
sys.stdout.buffer.write(out.replace(b"\r\n", b"\n"))
sys.stdout.flush()
code = child.wait()
killer.cancel()
sys.exit(128 - code if code < 0 else code or cut)
