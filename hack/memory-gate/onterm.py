# onterm.py ANSWER CMD...: CMD on a terminal of its own, which is 1000 lines high and 200 columns wide, so that no page of it waits for a
# key. It types ANSWER once, at the first prompt of the form "Type ...: ". Nobody answers a second one: CMD is killed 400 s after its
# start. Its output goes to stdout with plain line ends, and its exit status is CMD's, or 137 for one that was killed.
import fcntl
import os
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

answer, cmd = sys.argv[1], sys.argv[2:]
ours, its = os.openpty()
fcntl.ioctl(its, termios.TIOCSWINSZ, struct.pack("HHHH", 1000, 200, 0, 0))
child = subprocess.Popen(cmd, stdin=its, stdout=its, stderr=its, start_new_session=True)
os.close(its)
out, end = b"", time.monotonic() + 400
while (left := end - time.monotonic()) > 0 and select.select([ours], [], [], left)[0]:
    try:
        read = os.read(ours, 65536)
    except OSError:  # Linux says so once nobody has the terminal open any more
        read = b""
    if not read:
        break
    out += read
    if answer and re.search(rb"Type [^\n]*: $", out):
        os.write(ours, answer.encode() + b"\n")
        answer = ""
sys.stdout.buffer.write(out.replace(b"\r\n", b"\n"))
sys.stdout.flush()
try:
    code = child.wait(max(0, end - time.monotonic()))
except subprocess.TimeoutExpired:
    os.killpg(child.pid, signal.SIGKILL)
    code = child.wait()
sys.exit(code if code >= 0 else 128 - code)
