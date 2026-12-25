# The Mac's half of hack/phone-gate.sh, which hack/app-gate.sh's exposure stage sources too: the laptop CLI, the stand-in
# tailscale, and a browser on the stand-in front. The gate that sources it sets VM and LOG, and defines log, die and root.
# shellcheck shell=sh
# the browser: Chrome for Testing for this host, pinned by its version and its zip's SHA-256. As in vm.sh, a Mac is an
# Apple Silicon one, and uname says x86_64 there to a shell under Rosetta
CFT_VERSION=158.0.8127.107
case $(uname -s)/$(uname -m) in
Darwin/*) CFT=mac-arm64 CFT_SHA256=e4d6b2ed13ff288fc7500bb6e7398a20c173e74457f8514c0fb930811952f300
  CFT_BIN="Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing" ;;
Linux/x86_64) CFT=linux64 CFT_SHA256=6cd5523dce2a8fe69e1578f36602afcee2ddda3d89ca8030abe25d60929353f7 CFT_BIN=chrome ;;
*) CFT='' ;;
esac
# hcheck NAME CMD...: CMD runs on the Mac; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
# guestbin NAME: hack/phone-gate/NAME built for the VM, at /tmp/NAME there
guestbin() {
  GA=$(cat "$VM/arch" 2>/dev/null || echo arm64)
  CGO_ENABLED=0 GOOS=linux GOARCH=$GA go build -o "$VM/$1" "./hack/phone-gate/$1" || die "build hack/phone-gate/$1"
  hack/vm.sh ssh "cat > /tmp/$1" < "$VM/$1" || die "copy hack/phone-gate/$1"
}
# standin: the stand-in tailscale CLI on the VM, in rootd's writable state (its sandbox keeps the rest read-only), as a
# box agentbox.tail1234.ts.net that is logged in, with no tag and an empty serve config, and rootd pointed at it
standin() {
  hack/vm.sh ssh 'cat > /tmp/ts-standin' < hack/phone-gate/tailscale
  root >>"$LOG" 2>&1 <<'STANDIN' || die "could not install the stand-in tailscale CLI"
set -e
T=/var/lib/agentbox/test-tailscale B=agentbox.tail1234.ts.net
install -d -m 0700 $T && install -m 0755 /tmp/ts-standin $T/tailscale
cat > $T/status.json <<J
{"Version": "1.92.3", "BackendState": "Running", "Self": {"HostName": "agentbox", "DNSName": "$B.", "Online": true},
 "CurrentTailnet": {"Name": "gate", "MagicDNSSuffix": "tail1234.ts.net", "MagicDNSEnabled": true}, "CertDomains": ["$B"]}
J
printf '{"ControlURL": "https://controlplane.tailscale.com", "RunSSH": false, "RunWebClient": false, "WantRunning": true, "CorpDNS": true}\n' > $T/prefs.json
echo '{}' > $T/serve.json
for f in status prefs serve; do cp $T/$f.json $T/$f.ok; done
mkdir -p /etc/systemd/system/agentbox-rootd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_TAILSCALE=%s/tailscale\n' $T > /etc/systemd/system/agentbox-rootd.service.d/90-phone-gate.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
STANDIN
}
# laptop: $L, the Mac's side as the laptop CLI runs it: agentbox built from this checkout, stub git, less, more and vi
# that log their names and fail, a logging ssh-keygen, and an ssh config with the VM key, boxadmin's. mac NAME CMD...:
# that agentbox's CMD, with TYPED typed (printf's escapes; yes unless set), into $L/NAME.out, .err and .rc; confirm NAME
# KEY REG is its passkey confirm of REG, and lapprove NAME KEY ID its approve of ID, signed with KEY. Call them with || :,
# so set -e lets them write .rc
laptop() {
  L=$(mktemp -d /tmp/agentbox-phone.XXXXXX)
  mkdir -p "$L/bin" "$L/home"
  go build -o "$L/agentbox" ./cmd/agentbox || die "build the Mac's agentbox"
  for p in git less more vi; do printf '#!/bin/sh\necho %s >> "%s/ran"\nexit 1\n' "$p" "$L" > "$L/bin/$p"; done
  printf '#!/bin/sh\necho "ssh-keygen $*" >> "%s/keygen"\nexec /usr/bin/ssh-keygen "$@"\n' "$L" > "$L/bin/ssh-keygen"
  chmod 0755 "$L/bin/"*
  { printf 'Host pgbox\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$((2222 + ${AGENTBOX_VM_ID:-0}))" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'; } > "$L/ssh.conf"
}
TYPED='yes\n'
mac() { n=$1; shift; rm -f "$L/keygen"; printf '%b' "$TYPED" | env -i PATH="$L/bin:/usr/bin:/bin" HOME="$L/home" TERM=dumb "$L/agentbox" "$@" > "$L/$n.out" 2> "$L/$n.err"
  echo $? > "$L/$n.rc"; cat "$L/$n.out" "$L/$n.err" >>"$LOG"; }
confirm() { mac "$1" passkey confirm --box pgbox --ssh-config "$L/ssh.conf" --key "$2" "$3"; }
lapprove() { mac "$1" approve --box pgbox --ssh-config "$L/ssh.conf" --key "$2" "$3"; }
# chrome: $CHROME, pinned Chrome for Testing, kept beside the ISOs; the download is checked against its SHA-256 before it
# unpacks
chrome() {
  [ -n "$CFT" ] || die "this stage runs pinned Chrome for Testing, for an Apple Silicon Mac or amd64 Linux"
  CD=${AGENTBOX_ISO_DIR:-$VM}/cft-$CFT-$CFT_VERSION
  CHROME="$CD/x/chrome-$CFT/$CFT_BIN"
  [ -x "$CHROME" ] || {
    rm -rf "$CD.new" && mkdir -p "$CD.new/x" &&
      curl -fsS -m 900 -o "$CD.new/chrome.zip" "https://storage.googleapis.com/chrome-for-testing-public/$CFT_VERSION/$CFT/chrome-$CFT.zip" &&
      [ "$(shasum -a 256 "$CD.new/chrome.zip" | cut -d ' ' -f 1)" = "$CFT_SHA256" ] && unzip -q "$CD.new/chrome.zip" -d "$CD.new/x" && mv "$CD.new" "$CD" ||
      die "Chrome for Testing $CFT_VERSION: no download, or not the pinned SHA-256"; }
}
# browser SPKI NAME[,NAME...]: that Chrome, headless, driven at $L/c/s (b CMD...), after chrome and laptop. Each NAME
# reaches the stand-in front on the VM, whose key's hash is SPKI, through an SSH tunnel bound to the Mac's loopback; no
# other name resolves. unbrowser ends it. shows TEXT: the approval page's status starts with TEXT within 30 s
browser() {
  go build -o "$L/cdp" ./hack/phone-gate/cdp || die "build the browser driver"
  MP=$((9440 + ${AGENTBOX_VM_ID:-0}))
  hack/vm.sh ssh -N -o ExitOnForwardFailure=yes -L "127.0.0.1:$MP:127.0.0.1:8445" 2>>"$LOG" &
  TUN=$!
  mkdir -m 0700 "$L/c"
  "$L/cdp" serve -sock "$L/c/s" -chrome "$CHROME" -profile "$L/profile" -map "$2=127.0.0.1:$MP" -spki "$1" 2>>"$LOG" &
  CDP=$!
  for _ in $(seq 100); do [ -S "$L/c/s" ] && break; sleep 0.2; done
}
b() { "$L/cdp" -sock "$L/c/s" "$@"; }
shows() { b wait "document.getElementById('status').textContent.startsWith($(printf %s "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'))" 30; }
unbrowser() { b stop >>"$LOG" 2>&1 || :; kill "$CDP" "$TUN" 2>/dev/null || :; }
