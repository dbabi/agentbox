#!/bin/sh
# The task image's tools (#757, ARCHITECTURE.md §13), each run offline. hack/taskimage-gate.sh runs this script in a task
# and the task-image workflow in a container with a task's limits: no network, no capability, a read-only root, and HOME
# and /tmp the only writable dirs. It prints PASS or FAIL per tool, then fails=<n>, and exits 1 on any FAIL.
fails=0
W=$(mktemp -d) && cd "$W" || exit 1
check() { if (eval "$2") >"$W/out" 2>&1; then echo "PASS $1"; else echo "FAIL $1"; tail -5 "$W/out" | sed 's/^/  /'; fails=$((fails+1)); fi; }
is() { "$@" | head -1 | grep -q .; } # it runs and names itself

mkdir src && echo 'hello task' >src/a.txt && printf '#include <iostream>\nint main() { std::cout << "built" << std::endl; }\n' >src/m.cc
check "git, ripgrep, fd, fzf and jq find what is there" '
  git init -q src && git -C src add a.txt && [ "$(git -C src ls-files)" = a.txt ] && [ "$(rg -l "hello task" src)" = src/a.txt ] &&
  [ "$(fd -e txt . src)" = src/a.txt ] && [ "$(fdfind -e txt . src)" = src/a.txt ] && [ "$(ls src | fzf -f a.t)" = a.txt ] &&
  [ "$(echo "{\"a\":[1,2]}" | jq -c ".a[1]")" = 2 ]'
check "build-essential: g++ and make build a program that runs" 'printf "m: m.cc\n\tg++ -o m m.cc\n" >src/Makefile && make -s -C src && [ "$(src/m)" = built ]'
check "python3 makes a venv with pip, and sqlite3 answers" '
  python3 -m venv v && v/bin/python -c "import ssl, sqlite3" && is v/bin/pip --version && is pip3 --version && [ "$(sqlite3 :memory: "select 6*7")" = 42 ]'
check "node, npm and npx" '[ "$(node -p "6*7")" = 42 ] && is npm --version && is npx --version'
check "tmux runs a session" 'tmux -f /dev/null new-session -d -s t "echo in-tmux >t.out; sleep 5" && sleep 1 && grep -qx in-tmux t.out; r=$?; tmux kill-server; exit $r'
check "ps lists the shell" 'ps -A -o pid=,ppid=,args= | grep -q "[t]askimage-tools\|[s]h"'
# only CLI TEXT: its --version exits 0 and prints one line, TEXT with N for a version. taskrun runs no CLI that prints more (#122)
only() { "$1" --version >line || return; v=$(sed -E "s/[0-9]+\.[0-9]+\.[0-9]+/N/" line); echo "$1: $v"; [ "$v" = "$2" ] && [ "$(wc -l <line)" -le 1 ]; }
check "the agent CLIs: claude, codex and its code mode host, and opencode" 'only claude "N (Claude Code)" && only codex "codex-cli N" && [ -x "$(command -v codex-code-mode-host)" ] &&
  only opencode "opencode vN"'
check "bwrap can make no sandbox in a task, and says so with the words that Codex looks for too (#1148)" '
  ! bwrap --unshare-user --ro-bind / / true 2>e && cat e && grep -q "^bwrap: No permissions to create a new namespace" e && grep -q "^bwrap: Operation not permitted" e'
check "uv makes a venv, and ast-grep matches code" '
  is uvx --version && uv venv -q --offline u && u/bin/python -c "print(1)" && ast-grep run -p "std::cout << \$A" -l cpp src/m.cc | grep -q built'
check "go builds and runs a program with no download" '
  mkdir g && printf "package main\n\nfunc main() { println(6 * 7) }\n" >g/main.go && (cd g && export GOTOOLCHAIN=local && go mod init x && go run . 2>&1) | grep -qx 42 && [ -z "$(gofmt -l g)" ]'
check "ffmpeg makes and reads a video" 'ffmpeg -v error -f lavfi -i testsrc=duration=1:size=320x240:rate=5 -pix_fmt yuv420p v.mp4 && [ "$(ffprobe -v error -show_entries stream=width -of csv=p=0 v.mp4)" = 320 ]'
check "ffmpeg draws a page, tesseract reads it, and ocrmypdf makes a PDF markitdown reads" '
  f=$(fc-match -f "%{file}" "Liberation Sans") && [ -r "$f" ] && ffmpeg -v error -f lavfi -i color=white:s=1000x300 -frames:v 1 -vf "drawtext=fontfile=$f:text=INVOICE 4217:fontsize=90:x=80:y=90" p.png &&
  tesseract p.png - 2>/dev/null | grep -q "INVOICE 4217" && ocrmypdf -q --image-dpi 150 p.png p.pdf && markitdown p.pdf | grep -q "INVOICE 4217"'
check "markitdown reads a page of HTML" 'printf "<h1>Title</h1><p>one <b>two</b></p>" >h.html && markitdown h.html | grep -qx "# Title"'
check "whisper.cpp starts" 'whisper-cli --help 2>&1 | grep -qi "usage"'
cat >mcp.py <<'PY'
# playwright-mcp over stdio, as an MCP client starts it: Chromium opens a page of a server on loopback and reads it back
import http.server, json, subprocess, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"<title>gate page</title><h1>hello from loopback</h1><script>document.body.append('js ' + 6 * 7)</script>"
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
p = subprocess.Popen(["playwright-mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
t = threading.Timer(90, p.kill); t.daemon = True; t.start()
def call(i, method, params):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n"); p.stdin.flush()
    for l in p.stdout:
        m = json.loads(l)
        if m.get("id") == i: return m
    sys.exit("playwright-mcp ended")
print(call(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "gate", "version": "1"}}))
p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
print(call(2, "tools/call", {"name": "browser_navigate", "arguments": {"url": "http://127.0.0.1:%d/" % s.server_address[1]}}))
r = json.dumps(call(3, "tools/call", {"name": "browser_snapshot", "arguments": {}}))
print(r); p.kill()
sys.exit(not ("gate page" in r and "hello from loopback" in r and "js 42" in r))
PY
check "playwright-mcp opens a page in its headless Chromium and reads it" 'python3 mcp.py'
cd / && rm -rf "$W"
echo "fails=$fails"
[ "$fails" = 0 ]
