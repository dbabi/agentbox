#!/usr/bin/env python3
# TEST FIXTURE for hack/sign-gate.sh's heads stage (#133), run as root inside the test VM with auditd stopped: it
# rewrites the box's audit chain as root could, and seals nothing again. Never shipped.
#   rewrite.py DIR drop SUBJECT   takes the TAINT record of SUBJECT out and chains each record after it again: its seq,
#                                 its prev and a close's body, so the chain verifies
#   rewrite.py DIR cut SUBJECT    ends the chain before that record: the segments after it go
#   rewrite.py DIR del1           removes seg-000001
# Every other byte stays as it was, those of the records before the edit included. Each segment comes off +i and +a.
import hashlib
import json
import os
import re
import subprocess
import sys

d, op = sys.argv[1], sys.argv[2]
paths = [os.path.join(d, f) for f in sorted(os.listdir(d)) if re.fullmatch(r"seg-[0-9]{6}\.jsonl", f)]
subprocess.run(["chattr", "-i", "-a"] + paths, check=True)
if op == "del1":
    os.remove(paths[0])
    sys.exit(0)
segs = []
for p in paths:
    b = open(p, "rb").read()
    assert b == b"" or b.endswith(b"\n"), p
    segs.append(b.split(b"\n")[:-1])
hit = [(i, j) for i, s in enumerate(segs) for j, line in enumerate(s)
       if json.loads(line)["type"] == "TAINT" and json.loads(line).get("body", {}).get("subject") == sys.argv[3]]
assert len(hit) == 1, hit
i, j = hit[0]
if op == "cut":
    segs[i] = segs[i][:j]
    for p in paths[i + 1:]:
        os.remove(p)
    paths, segs = paths[:i + 1], segs[:i + 1]
else:
    assert op == "drop", op
    del segs[i][j]
    prev = segs[i][j - 1]  # a TAINT record is never first in its segment: the segment's open is
    seq, h = json.loads(prev)["seq"], hashlib.sha256(prev).hexdigest()
    for a in range(i, len(segs)):
        for k in range(j if a == i else 0, len(segs[a])):
            line, r = segs[a][k], json.loads(segs[a][k])
            head = b'{"seq":%d,"prev":"%s"' % (r["seq"], r["prev"].encode())
            assert line.startswith(head), line
            line = b'{"seq":%d,"prev":"%s"' % (seq + 1, h.encode()) + line[len(head):]
            if r["type"] == "close":  # its body names the record before it, and comes last, as auditd writes it
                tail = b'"body":' + json.dumps(r["body"], separators=(",", ":")).encode() + b"}"
                assert line.endswith(tail), line
                line = line[:-len(tail)] + b'"body":{"seq":%d,"last_hash":"%s"}}' % (seq, h.encode())
            segs[a][k], seq, h = line, seq + 1, hashlib.sha256(line).hexdigest()
for p, s in zip(paths, segs):
    with open(p, "wb") as f:
        f.write(b"".join(line + b"\n" for line in s))
