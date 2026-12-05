#!/bin/sh
# Remakes internal/sshsig/testdata's ssh-keygen vectors with the ssh-keygen on PATH (OpenSSH 10.5p1 made the committed
# ones), from the repo root: sh internal/sshsig/testdata/gen/mktestdata.sh
# The security key is skprov, a software one built here with go build -buildmode=c-shared (cgo). Every key is new and
# throwaway: only public keys and signatures are written, and the private keys go with the temporary directory.
set -eu
T=internal/sshsig/testdata
[ -d "$T/gen/skprov" ] || { echo "run from the repo root" >&2; exit 2; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
go build -buildmode=c-shared -o "$W/skprov.so" "./$T/gen/skprov"
printf '#!/bin/sh\necho 1234\n' > "$W/askpass" && chmod 0700 "$W/askpass" # the PIN a verify-required key asks for
# H of a P: what an approval signs (internal/approval.Message)
printf '%s' 5e4c0fd10b0e1ed9b4a3a4bfc2e07c0b3a0c7d6f2d43fbc9e4b1c3a3f0a9d6e2 > "$T/message"
key() { # key NAME KEYGEN-ARGS...: a new key in $W, its public half in testdata
  n=$1; shift
  ssh-keygen -q -N '' -C "$n" -f "$W/$n" "$@" < /dev/null
  cp "$W/$n.pub" "$T/$n.pub"
}
sig() { # sig OUT KEY NAMESPACE [ARGS...]: KEY's SSHSIG over the message
  o=$1 k=$2 ns=$3; shift 3
  SSH_ASKPASS="$W/askpass" SSH_ASKPASS_REQUIRE=force ssh-keygen -q -w "$W/skprov.so" -Y sign -f "$W/$k" -n "$ns" "$@" - < "$T/message" > "$T/$o.sig"
}
key ed25519 -t ed25519
key sk -t ed25519-sk -w "$W/skprov.so"
key sk-notouch -t ed25519-sk -w "$W/skprov.so" -O no-touch-required -O verify-required # user verification, but no presence
key sk-flags0 -t ed25519-sk -w "$W/skprov.so" -O no-touch-required
key other -t ed25519
key ecdsa -t ecdsa
key rsa -t rsa -b 3072
key ca -t ed25519
key cert -t ed25519
ssh-keygen -q -s "$W/ca" -I sshsig-test -n boxadmin "$W/cert.pub" && cp "$W/cert-cert.pub" "$T/cert-cert.pub"
for k in ed25519 sk; do
  sig $k $k agentbox-approve-v1
  sig $k-batch $k agentbox-approve-batch-v1
  sig $k-file $k file
  sig $k-git $k git
done
sig ed25519-sha256 ed25519 agentbox-approve-v1 -O hashalg=sha256
sig sk-notouch sk-notouch agentbox-approve-v1
sig sk-flags0 sk-flags0 agentbox-approve-v1
sig other other agentbox-approve-v1
sig ecdsa ecdsa agentbox-approve-v1
sig rsa rsa agentbox-approve-v1
sig cert cert-cert.pub agentbox-approve-v1
rm "$T/ca.pub"
ssh -V
