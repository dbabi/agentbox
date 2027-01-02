#!/bin/sh
# Sign and publish a release that CI drafted (.github/workflows/release.yml).
#   hack/sign-release.sh <tag>            MINISIGN_KEY defaults to ~/agentbox-keys/minisign.key
# The release is five archives: the box's tarball and the laptop CLI's for darwin and linux, arm64 and amd64 (#352).
# It checks that SHA256SUMS lists exactly those, CI's files against it and each one's GitHub provenance, and that the
# ci and release workflows passed on the tagged commit. It rebuilds that commit unsigned with the same Go version, and
# signs CI's files only if the two builds are byte-identical. It publishes only if each signature verifies with
# keys/release-minisign.pub from this checkout, not from the tagged one, with its trusted comment: agentbox <ver>, or
# agentbox-cli <ver> <os>/<arch>. minisign asks for the key's password once per archive. The secret key never leaves
# this machine.
# The tagged code runs only in the rebuild, through sudo as AGENTBOX_BUILD_USER (default agentbox-build): a user of its
# own, which must not be able to read the key, write a directory on PATH or use your terminal. The rebuild checks all
# three before it builds. CI's files are hashed before the rebuild, and again before they are signed; the copies that
# get signed stay in a temp dir that only you can open.
set -eu
TAG=${1:?usage: hack/sign-release.sh <tag>}
REPO=${AGENTBOX_REPO:-dbabi/agentbox}
KEY=${MINISIGN_KEY:-$HOME/agentbox-keys/minisign.key}
BUILD=${AGENTBOX_BUILD_USER:-agentbox-build}
PUB=$(cd "$(dirname "$0")/.." && pwd)/keys/release-minisign.pub
die() { echo "sign-release: $*" >&2; exit 1; }
for c in base64 gh git go minisign od shasum sudo tar; do command -v $c >/dev/null || die "$c not installed"; done
[ -f "$KEY" ] || die "no minisign secret key at $KEY (issue: make it with minisign -G)"
[ -f "$PUB" ] || die "no committed public key at $PUB"
u=$(id -u "$BUILD" 2>/dev/null) || die "no user $BUILD to run the rebuild as (Release-Pipeline.md, \"The build user\")"
[ "$u" != 0 ] && [ "$u" != "$(id -u)" ] || die "$BUILD is root or you; the rebuild needs a user of its own"
# the key ID: bytes 2-9 of the base64 line in a .pub or .minisig file
keyid() { sed -n 2p "$1" | base64 -d 2>/dev/null | od -An -tx1 -j2 -N8 | tr -d ' \n'; }
W=$(mktemp -d "${TMPDIR:-/tmp}/agentbox-sign.XXXX")
trap 'rm -rf "$W"' EXIT

gh release download "$TAG" -R "$REPO" -D "$W/ci" -p 'agentbox-*.tgz' -p 'agentbox-cli-*.tar.gz' -p SHA256SUMS -p BUILDINFO
commit=$(sed -n 's/^commit //p' "$W/ci/BUILDINFO"); gover=$(sed -n 's/^go //p' "$W/ci/BUILDINFO"); ver=$(sed -n 's/^version //p' "$W/ci/BUILDINFO")
[ -n "$commit" ] && [ -n "$gover" ] && [ -n "$ver" ] || die "BUILDINFO is incomplete"
[ "v$ver" = "$TAG" ] || die "BUILDINFO version $ver does not match tag $TAG"
tgz=agentbox-$ver.tgz
# hack/release's cliTargets, in its order
targets="darwin/arm64 darwin/amd64 linux/arm64 linux/amd64"
files=$tgz
for t in $targets; do files="$files agentbox-cli-$ver-$(echo "$t" | tr / -).tar.gz"; done
[ "$(awk '{print $2}' "$W/ci/SHA256SUMS" | tr '\n' ' ')" = "$files " ] || die "SHA256SUMS does not list exactly $files"
(cd "$W/ci" && shasum -a 256 -c SHA256SUMS) || die "CI's files do not match SHA256SUMS"
# shellcheck disable=SC2086 # files holds names with no space or glob character
(cd "$W/ci" && shasum -a 256 $files) > "$W/ci.sums" # before any tagged code runs
for f in $files; do
  gh attestation verify "$W/ci/$f" -R "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/$TAG" --source-digest "$commit" >/dev/null ||
    die "no valid GitHub build provenance for $f from release.yml at $TAG ($commit)"
done
# release.yml runs only go vet and go test; ci also runs lint, govulncheck, the root audit tests and the BIOS gates
for wf in ci release; do
  n=$(gh run list -R "$REPO" --commit "$commit" --workflow "$wf" --event push --status success --json databaseId --jq length)
  [ "${n:-0}" -gt 0 ] || die "no successful $wf workflow run for a push of $commit; not signing"
done

git clone -q --no-checkout "https://github.com/$REPO.git" "$W/src"
git -C "$W/src" checkout -q --detach "$commit"
[ "$(git -C "$W/src" rev-parse "$TAG^{commit}")" = "$commit" ] || die "tag $TAG does not point at $commit"
# The rebuild: sh -c runs this as $BUILD, with only the environment passed below. It refuses to build if $BUILD can
# read the key, can write a directory on its PATH (a fake minisign or gh there would run below, with your key and its
# password), or runs on your terminal (it could read the password as you type it). It gets the clone on stdin and
# writes the release's files to stdout, as a tar.
rebuild='set -eu
key=$1 ver=$2 gover=$3 sdk=$4 tty=$5 repo=$6 me=$(id -un)
shift 6
refuse() { echo "sign-release: $me $*; not building" >&2; exit 1; }
# a toolchain in ~/sdk/<goversion> (from dl.google.com) wins; otherwise Go downloads it through its module proxy
if [ -x "$sdk/bin/go" ]; then PATH=$sdk/bin:$PATH GOTOOLCHAIN=local; else GOTOOLCHAIN=$gover; fi
export PATH GOTOOLCHAIN
[ ! -r "$key" ] || refuse "can read $key"
set -f; IFS=:
for d in $PATH; do p=${d:-.}; while [ ! -e "$p" ]; do p=$(dirname "$p"); done; [ ! -w "$p" ] || refuse "can write $p (PATH has ${d:-.})"; done
unset IFS; set +f
case $(ps -o tty= -p $$ | tr -d " ") in "" | "?" | "??") ;; "$tty") refuse "runs on your terminal; sudo needs Defaults use_pty" ;; esac
d=$(mktemp -d /tmp/agentbox-build.XXXXXX)
trap "chmod -R u+w \"$d\"; rm -rf \"$d\"" EXIT
mkdir "$d/src" && tar -C "$d/src" -xf - && cd "$d/src"
# caches of its own, whatever go.env in the root of the toolchain says: the toolchain may be yours
HOME=$d GOCACHE=$d/cache GOMODCACHE=$d/mod go run ./hack/release -unsigned -version "$ver" -repo "$repo" -out "$d/out" >&2
tar -C "$d/out" -cf - "$@"'
tty=$(ps -o tty= -p $$ | tr -d ' ')
# no macOS ._ files or extended attributes in the stream: git in the rebuild would count them as changes
# shellcheck disable=SC2024,SC2086 # you write the files the rebuild sends, not $BUILD; files holds plain names
COPYFILE_DISABLE=1 tar --no-xattrs -C "$W/src" -cf - . |
  sudo -u "$BUILD" env -i PATH="$PATH" ${GOPROXY+"GOPROXY=$GOPROXY"} ${GOSUMDB+"GOSUMDB=$GOSUMDB"} \
    /bin/sh -c "$rebuild" sh "$KEY" "$ver" "$gover" "$HOME/sdk/$gover" "$tty" "$REPO" $files >"$W/local.tar" ||
  die "the rebuild as $BUILD failed; not signing"
# only the release's files, each a regular file: the rebuild's tar is the tagged code's
mkdir "$W/local"
# shellcheck disable=SC2086
tar -xf "$W/local.tar" -C "$W/local" $files || die "the rebuild sent no tar of the release's files; not signing"
for f in $files; do [ -f "$W/local/$f" ] && [ ! -L "$W/local/$f" ] || die "the rebuild sent no file $f; not signing"; done
# shellcheck disable=SC2086
(cd "$W/local" && shasum -a 256 $files) | cmp -s - "$W/ci.sums" || {
  # shellcheck disable=SC2086
  (cd "$W/local" && shasum -a 256 $files) | diff "$W/ci.sums" - >&2 || :
  die "the local rebuild differs from CI's; not signing"
}
# shellcheck disable=SC2086
(cd "$W/ci" && shasum -a 256 $files) | cmp -s - "$W/ci.sums" || die "CI's files changed during the rebuild; not signing"

# the same commands and trusted comments as hack/release, so the signatures match a local make release
want=$(keyid "$PUB")
sign() {
  minisign -S -s "$KEY" -m "$W/ci/$1" -t "$2" || die "minisign could not sign $1"
  got=$(keyid "$W/ci/$1.minisig")
  [ -n "$want" ] && [ "$got" = "$want" ] || die "$KEY has key ID ${got:-unknown}, but $PUB has $want; not publishing"
  tc=$(minisign -V -Q -p "$PUB" -m "$W/ci/$1") || die "the signature of $1 does not verify with $PUB; not publishing"
  [ "$tc" = "$2" ] || die "trusted comment is \"$tc\", not \"$2\"; not publishing"
}
sign "$tgz" "agentbox $ver"
for t in $targets; do sign "agentbox-cli-$ver-$(echo "$t" | tr / -).tar.gz" "agentbox-cli $ver $t"; done

for f in $files; do gh release upload "$TAG" -R "$REPO" "$W/ci/$f.minisig" --clobber; done
gh release edit "$TAG" -R "$REPO" --draft=false
echo "published $TAG"
echo "its laptop CLI makes a seed for it with no release flags. For an agentbox built from the tag: --release-url https://github.com/$REPO/releases/download/$TAG/$tgz --release-sha256 $(sed -n "s/  $tgz\$//p" "$W/ci.sums")"
