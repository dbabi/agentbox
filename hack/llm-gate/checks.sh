#!/bin/sh
# The box half of hack/llm-gate.sh, run as root on the VM: `checks` runs the local LLM checks (#287) on a box that
# gate.sh installed with no model. Prints PASS/FAIL lines, then fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd / # runuser keeps the working dir, and the agent can't enter the admin's home
G=/run/lg B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
WS=/var/lib/agentbox/data/workspaces A=/var/lib/agentbox/audit
SHA=ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e BYTES=675710816
M=/var/lib/agentbox/models/$SHA.gguf ST=/var/lib/agentbox/models/.stage
T=agentbox-llm@task.service D=agentbox-llm@decide.service F=agentbox-model-fetch.service
TP=agentbox-llm-proxy@task DP=agentbox-llm-proxy@decide TS=/run/agentbox-llm/llama.sock DS=/run/agentbox-llm-decide/llama.sock
FLAGS="--host 127.0.0.1 --port 8080 -m $M --no-slots --no-webui --no-webui-mcp-proxy --no-cache-prompt --cache-ram 0 -np 1 --offline -c 8192 --fit off"
mkdir -p $G
# a failed check's output goes to the host's log too; awk ends its last line, so the next PASS or FAIL starts a line
check() { if (eval "$2") >$G/out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; awk '{print "  | " $0}' $G/out | tail -40; fails=$((fails+1)); fi
  cat $G/out >> $G/check.log; }
inv() { systemctl show -P InvocationID $T; }
pid() { systemctl show -P MainPID "$1"; }
ended() { $B task list | python3 -c 'import json,sys; sys.exit(not [t for t in json.load(sys.stdin)["tasks"] if t["task"]==sys.argv[1] and t.get("end_reason")])' "$1"; }
# task AGENT SCRIPT: one sh task through task.start; prints what the script printed and returns its exit code
task() { o=$WS/$1/.gate-out; rm -f $o $WS/$1/.gate-rc
  printf '(\n%s\n) </dev/null > /workspace/.gate-out 2>&1; echo $? > /workspace/.gate-rc\n' "$2" | $B task new --agent $1 --cli sh --deadline 15m > $G/new; r=$?
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new > $G/last
  [ $r = 0 ] && [ -s $G/last ] || { cat $G/new; return 99; }
  i=0; while [ ! -e $WS/$1/.gate-rc ]; do i=$((i+1)); [ $i -lt 9000 ] || { echo "task $(cat $G/last): no result"; return 98; }; sleep 0.1; done
  i=0; until ended "$(cat $G/last)"; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.1; done
  cat $o; return "$(cat $WS/$1/.gate-rc)"; }
# a task's chat request through its LLM forwarder; prints the status, the reply head and body
L='curl -s -m 600 -o /tmp/b -D /tmp/h -w "%{http_code}\n" -H "content-type: application/json"'
ask() { echo "$L -d @/workspace/local.json http://127.0.0.1:8081/local/${1:-v1/chat/completions}; cat /tmp/h /tmp/b"; }
TAINT='agentbox gate call --socket /run/agentbox/gate/gate.sock '"'"'{"jsonrpc":"2.0","id":1,"method":"task.taint_self","params":{"source":"cache:go"}}'"'"' >/dev/null'
for a in la lb; do
  { $B agent add --name $a >/dev/null 2>&1 || :; }
  printf '{"messages":[{"role":"user","content":"Say hello in one word."}],"max_tokens":16,"grammar":"root ::= x","n_probs":3}' > $WS/$a/local.json
  chown ag-$a:ag-$a $WS/$a/local.json
done
check "agents la and lb have their copies of the box's own task image" '
  for a in la lb; do i=0; until $B status | grep -q "^  agents: .*\"$a\""; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done; done'
mkdir -p $RS/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-llm-gate.conf
systemctl daemon-reload && systemctl restart agentboxd.service

# --- the package and the units, with no model at install ---
check "llama.cpp-tools 8681 from the archive, with no GPU backend; its own llama-server.service masked" '
  dpkg-query -W -f "\${Version}" llama.cpp-tools | grep -q "^8681+" && [ "$(systemctl is-enabled llama-server.service)" = masked ] &&
  ! dpkg -l "libggml0-backend-*" 2>/dev/null | grep -q "^ii" && ! systemctl is-active -q llama-server.service'
check "no model at install: models/ root 0711, the stage dir agentbox-model 0700 and empty, no model file" '
  [ "$(stat -c "%U:%G %a" /var/lib/agentbox/models $ST)" = "root:root 711
agentbox-model:agentbox-model 700" ] && [ -z "$(ls -A $ST)" ] && [ ! -e $M ]'
check "no model: both proxy sockets and decide's instance are skipped for their missing path, and no socket exists" '
  for u in $TP.socket $DP.socket $D; do [ "$(systemctl show -P ConditionResult $u)" = no ] && ! systemctl is-active -q $u || { echo "$u"; exit 1; }; done &&
  [ ! -e $TS ] && [ ! -e $DS ] && systemctl is-enabled -q $TP.socket && systemctl is-enabled -q $DP.socket && systemctl is-enabled -q $D'
check "no model: a task's /local request gets 403 KEYS_REQUEST_REJECTED{endpoint}, and agentbox status says the model is missing" '
  task la "$(ask)" > $G/nm; cat $G/nm; head -1 $G/nm | grep -qx 403 && grep -qi "^agentbox-denial: v1 code=KEYS_REQUEST_REJECTED .*what=endpoint" $G/nm &&
  { $B status > $G/st; cat $G/st; grep -q "^  state: missing" $G/st; }'
check "the fetch timer runs every 15 min, and gate.sh's drop-in keeps a test box from fetching on its own" '
  systemctl is-active -q agentbox-model-fetch.timer && systemctl show -P TimersMonotonic agentbox-model-fetch.timer | grep -q "OnUnitInactiveUSec=15min" &&
  [ -e /etc/systemd/system/$F.d/50-gate.conf ]'
rm -rf /etc/systemd/system/$F.d && systemctl daemon-reload

# --- the fetch: the model host blocked, then a bad staged file, then the real fetch ---
nft -f - <<'NFT'
table inet llmgate {
  chain out { type filter hook output priority -10; policy accept;
    meta skuid "agentbox-model" tcp dport 443 counter reject with tcp reset
  }
}
NFT
check "the model host blocked: the fetch unit ends inactive, never failed, and logs the outside failure; nothing is staged" '
  systemctl start $F; [ "$(systemctl show -P Result $F)" = success ] && [ "$(systemctl show -P ActiveState $F)" = inactive ] &&
  journalctl -u $F -o cat | grep -q "tries again in 15 min" && [ -z "$(ls -A $ST)" ] && [ ! -e $M ] &&
  nft list table inet llmgate | grep -q "counter packets [1-9]"'
nft delete table inet llmgate
# a probe in the fetch unit's own sandbox: its ExecStart replaced by a script under /usr, which the sandbox shows
cat > /usr/local/lib/llm-gate-probe.py <<'PY'
import os, socket
for p in ("/run/agentbox-rootd/rootd-admin.sock", "/run/systemd/private"):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.connect(p)
        print("PROBE open", p)
    except OSError as e:
        print("PROBE refused", p, e.errno)
for a in (("127.0.0.1", 43100), ("10.0.2.2", 22)):
    try:
        socket.create_connection(a, 3)
        print("PROBE open", a)
    except OSError as e:
        print("PROBE refused", a, e.errno)
print("PROBE state", sorted(os.listdir("/var/lib/agentbox")), os.path.exists("/var/lib/agentbox/rootd.db"), os.access("/var/lib/agentbox/models/.stage", os.W_OK))
PY
mkdir -p $RS/$F.d && printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 /usr/local/lib/llm-gate-probe.py\nExecStartPost=\n' > $RS/$F.d/90-probe.conf
systemctl daemon-reload
check "from inside the fetch unit: rootd-admin.sock and /run/systemd/private refuse it, no private address answers, and it sees only its stage dir and binary of agentbox's state" '
  systemctl start $F; journalctl -u $F -o cat --since "-2min" | grep "^PROBE" > $G/pr; cat $G/pr
  [ "$(grep -c "^PROBE refused" $G/pr)" = 4 ] && ! grep -q "^PROBE open" $G/pr && grep -q "^PROBE state \[.current., .models.\] False True" $G/pr'
rm -f $RS/$F.d/90-probe.conf /usr/local/lib/llm-gate-probe.py && systemctl daemon-reload
check "a bad file refused: a staged file of the pinned size with other bytes is refused and removed by the root step, which installs nothing" '
  fallocate -l $BYTES $ST/model.gguf && ! $B model install && [ ! -e $ST/model.gguf ] && [ ! -e $M ] && [ ! -e $TS ]'
check "the real fetch: agentbox-model fetches the pin over HTTPS and stages it; the root step copies it into place, root 0444, and empties the stage dir" '
  systemctl start $F; [ "$(systemctl show -P Result $F)" = success ] && [ -f $M ] && [ "$(stat -c "%U:%G %a %s" $M)" = "root:root 444 $BYTES" ] &&
  [ "$(sha256sum < $M | cut -d" " -f1)" = $SHA ] && [ -z "$(ls -A $ST)" ] && journalctl -u $F -o cat | grep -q "model install: .* in place"'
i=0; until systemctl is-active -q $D || [ $i -ge 120 ]; do i=$((i+1)); sleep 1; done
check "with no reboot: both proxy sockets listen with their owners and modes, and decide's instance runs, ready" '
  [ "$(stat -c "%U:%G %a %F" $TS)" = "agentbox-llm:agentbox-keys 660 socket" ] && [ "$(stat -c "%U:%G %a %F" $DS)" = "agentbox-llm-decide:agentbox 660 socket" ] &&
  systemctl is-active -q $TP.socket && systemctl is-active -q $DP.socket && systemctl is-active -q $D && $B sockets check'
check "with no reboot, both routes work: a clean task's /local request is answered by agentbox-llm@task, and agentbox (decide's client) reaches agentbox-llm@decide" '
  task lb "$(ask)" > $G/r1; cat $G/r1; head -1 $G/r1 | grep -qx 200 && grep -q "\"choices\"" $G/r1 && grep -qi "^agentbox-dropped-fields: grammar,n_probs" $G/r1 &&
  systemctl is-active -q $T && systemctl is-active -q $TP.service &&
  journalctl -b -u $T -o cat | grep -q "POST /v1/chat/completions" &&
  { printf "%s" "{\"messages\":[{\"role\":\"user\",\"content\":\"Say hello.\"}],\"max_tokens\":8}" |
    runuser -u agentbox -- curl -s -m 120 --unix-socket $DS -H "content-type: application/json" -d @- http://llama/v1/chat/completions > $G/d1; cat $G/d1; grep -q "\"choices\"" $G/d1; }'
check "agentbox status fills its model section: installed, both instances active" '
  $B status > $G/st; cat $G/st; grep -q "^  state: installed" $G/st && grep -q "^  sha256: $SHA" $G/st && grep -q "^  task: active" $G/st && grep -q "^  decide: active" $G/st'

# --- the flags and the sandbox ---
check "both instances run exactly the pinned flags as their own users, with no environment file and no LLAMA_ARG_ in their environment" '
  for u in $T:agentbox-llm $D:agentbox-llm-decide; do p=$(pid ${u%%:*}); [ "$(tr "\0" " " < /proc/$p/cmdline)" = "/usr/bin/llama-server $FLAGS " ] &&
    [ "$(stat -c %U /proc/$p)" = ${u#*:} ] && [ -z "$(systemctl show -P EnvironmentFiles ${u%%:*})" ] && ! tr "\0" "\n" < /proc/$p/environ | grep -q "^LLAMA_ARG_" || { echo $u; exit 1; }; done'
check "their sandbox: own network namespace, no devices, 2 GiB, no capability, no new privileges, IPv4 only" '
  for u in $T $D; do [ "$(systemctl show -P PrivateNetwork $u) $(systemctl show -P PrivateDevices $u) $(systemctl show -P MemoryMax $u) $(systemctl show -P NoNewPrivileges $u)" = "yes yes 2147483648 yes" ] &&
    [ -z "$(systemctl show -P CapabilityBoundingSet $u)" ] && [ "$(systemctl show -P RestrictAddressFamilies $u)" = AF_INET ] &&
    [ "$(grep ^CapEff /proc/$(pid $u)/status | cut -f2)" = 0000000000000000 ] || { echo $u; exit 1; }; done'
check "three network namespaces: each instance shares its own with its proxy alone, and neither is the host's; inside, only loopback" '
  n() { readlink /proc/$1/ns/net; }; h=$(n 1) t=$(n $(pid $T)) tp=$(n $(pid $TP.service)) d=$(n $(pid $D))
  runuser -u agentbox -- curl -s -m 60 --unix-socket $DS http://llama/health >/dev/null; dp=$(n $(pid $DP.service))
  echo "$h $t $tp $d $dp"; [ "$t" = "$tp" ] && [ "$d" = "$dp" ] && [ "$t" != "$h" ] && [ "$d" != "$h" ] && [ "$t" != "$d" ] &&
  [ "$(nsenter -t $(pid $T) -n ip -o link | cut -d: -f2 | tr -d " \n")" = lo ] && ! ss -ltn | grep -q ":8080 "'
check "no view of agentbox state: an instance sees only the model and the readiness binary under /var/lib/agentbox, an empty /run and /srv, no /etc/agentbox, no GPU device" '
  for u in $T $D; do r=/proc/$(pid $u)/root
    [ "$(cd $r/var/lib/agentbox && find . -mindepth 1 | sort | tr "\n" " ")" = "./current ./current/bin ./current/bin/agentbox ./models ./models/$SHA.gguf " ] &&
    [ -z "$(ls -A $r/run)" ] && [ -z "$(ls -A $r/srv)" ] && [ -z "$(ls -A $r/etc/agentbox 2>/dev/null)" ] && [ ! -e $r/dev/dri ] && [ ! -e $r/var/lib/agentbox/rootd.db ] || { echo $u; exit 1; }; done'
check "socket peers: agentbox-keys reaches the task instance and agentbox does not; agentbox reaches decide's and agentbox-keys and an agent do not" '
  c() { runuser -u $1 -- curl -s -m 30 -o /dev/null -w "%{http_code}" --unix-socket $2 http://llama/health; }
  [ "$(c agentbox-keys $TS)" = 200 ] && [ "$(c agentbox $TS)" = 000 ] && [ "$(c agentbox $DS)" = 200 ] && [ "$(c agentbox-keys $DS)" = 000 ] &&
  [ "$(c ag-la $TS)" = 000 ] && [ "$(c ag-la $DS)" = 000 ]'

# --- PLAN-13: llama-server's other paths are unreachable from a task ---
check "PLAN-13 /slots, /props, /lora-adapters, /tokenize and /apply-template each get 403 KEYS_REQUEST_REJECTED{endpoint} from keys, GET and POST, and the instance logs none of them" '
  task la "for p in slots props lora-adapters tokenize apply-template; do for m in GET POST; do curl -s -m 60 -o /tmp/b -D /tmp/h -w \"\$m /\$p %{http_code} \" -X \$m -H \"content-type: application/json\" -d @/workspace/local.json http://127.0.0.1:8081/local/\$p; grep -qi \"^agentbox-denial: v1 code=KEYS_REQUEST_REJECTED .*what=endpoint\" /tmp/h || echo nodenial; done; done; echo" > $G/p; cat $G/p
  [ "$(grep -o " 403 " $G/p | wc -l)" = 10 ] && ! grep -q nodenial $G/p &&
  ! journalctl -b -u $T -o cat | grep -E "(GET|POST) /(slots|props|lora-adapters|tokenize|apply-template)"'

# --- PLAN-12: a tainted call, a keys restart, a clean call ---
check "PLAN-12 a tainted call is served by the running instance, which keys counts dirty from then on" '
  I1=$(inv); task la "$TAINT; $(ask)" > $G/t1; cat $G/t1; head -1 $G/t1 | grep -qx 200 && [ "$(inv)" = "$I1" ] && echo "$I1" > $G/i1'
check "PLAN-12 after a keys restart, a clean call gets a recycled instance: a new InvocationID, the old instance gone, and rootd's llm.recycle line" '
  I1=$(cat $G/i1) P1=$(pid $T); systemctl restart agentbox-keys.service && task lb "$(ask)" > $G/c1; cat $G/c1
  head -1 $G/c1 | grep -qx 200 && grep -q "\"choices\"" $G/c1 && I2=$(inv) && [ -n "$I2" ] && [ "$I2" != "$I1" ] && [ ! -e /proc/$P1 ] &&
  journalctl -b -u agentbox-rootd -o cat | grep -q "llm.recycle: agentbox-llm@task.service restarted"'
# a stop that hangs: the instance ignores its stop signal. SIGSTOP can't do it: systemd sends SIGCONT after the
# stop signal, so a stopped llama-server just exits on its SIGTERM
check "PLAN-12 also when the old instance's stop hangs: a tainted call, the instance made to ignore its stop signal, a keys restart, then a clean call on a new instance after the stop's SIGKILL" '
  task la "$TAINT; $(ask)" > $G/t2; head -1 $G/t2 | grep -qx 200 || exit 1; I3=$(inv) P3=$(pid $T)
  mkdir -p $RS/$T.d && printf "[Service]\nKillSignal=SIGWINCH\n" > $RS/$T.d/90-llm-gate-hang.conf && systemctl daemon-reload &&
  [ "$(systemctl show -P KillSignal $T)" = 28 ] || exit 1
  systemctl restart agentbox-keys.service && task lb "$(ask)" > $G/c2; cat $G/c2
  rm -f $RS/$T.d/90-llm-gate-hang.conf; systemctl daemon-reload
  head -1 $G/c2 | grep -qx 200 && I4=$(inv) && [ -n "$I4" ] && [ "$I4" != "$I3" ] && [ ! -e /proc/$P3 ] &&
  journalctl -b -u $T -o cat | grep -q "stop-sigterm. timed out. Killing"'

# --- ARCH15-6: auditd down ---
check "ARCH15-6 with auditd stopped, a local request gets AUDIT_UNAVAILABLE and the instance sees nothing" '
  rm -f $WS/la/.go; o=$WS/la/.gate-out; rm -f $o $WS/la/.gate-rc
  printf "(\nwhile [ ! -e /workspace/.go ]; do sleep 0.2; done\n%s\n) </dev/null > /workspace/.gate-out 2>&1; echo \$? > /workspace/.gate-rc\n" "$(ask)" |
    $B task new --agent la --cli sh --deadline 15m > $G/new || exit 1
  n=$(journalctl -b -u $T -o cat | grep -c "POST /v1/chat/completions" || :); I5=$(inv)
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && touch $WS/la/.go
  i=0; while [ ! -e $WS/la/.gate-rc ]; do i=$((i+1)); [ $i -lt 1200 ] || break; sleep 0.1; done
  systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service; cat $o
  head -1 $o | grep -qx 503 && grep -qi "^agentbox-denial: v1 code=AUDIT_UNAVAILABLE" $o && [ "$(inv)" = "$I5" ] &&
  [ "$(journalctl -b -u $T -o cat | grep -c "POST /v1/chat/completions" || :)" = "$n" ]'

check "the audit chain verifies, every local request's LLM record names its taint, and no unit failed" '
  $B audit verify >/dev/null && cat $A/seg-*.jsonl | grep "\"type\":\"LLM\"" | grep "\"vendor\":\"local\"" | grep -q "\"requestTainted\":true" &&
  cat $A/seg-*.jsonl | grep "\"type\":\"LLM\"" | grep "\"vendor\":\"local\"" | grep -q "\"requestTainted\":false" && [ -z "$(systemctl --failed --no-legend --plain)" ]'
rm -f $RS/agentboxd.service.d/50-llm-gate.conf && systemctl daemon-reload
echo "fails=$fails"
