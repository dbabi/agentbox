# shellcheck shell=sh
# The agent CLIs that the gates put on a box, sourced by cli-, keys-, attach- and tasks-gate.sh: one version of each, in
# the VM's architecture. A new version changes the line below and hack/SHA256SUMS, for both architectures.
CLAUDE=2.1.330 CODEX=0.171.0 OPENCODE=2.6.6

# cli_spec CLI ARCH: CLI's npm package for a VM of ARCH (arm64 or amd64)
cli_spec() {
  case $2 in amd64) cli_x=x64 cli_b=-baseline ;; *) cli_x=arm64 cli_b= ;; esac
  case $1 in
  claude) echo "@anthropic-ai/claude-code-linux-$cli_x@$CLAUDE" ;;
  codex) echo "@openai/codex@$CODEX-linux-$cli_x" ;;
  opencode) echo "@opencode/cli-linux-$cli_x$cli_b@$OPENCODE" ;; # -baseline: the build for a CPU with no AVX2
  esac
}

# cli_file SPEC: the name npm pack gives SPEC's package
cli_file() { echo "${1#@}.tgz" | sed 's,[/@],-,g'; }

cli_pinned() { [ -f "$1" ] && [ "$(shasum -a 256 < "$1" | cut -d' ' -f1)" = "$(awk -v f="${1##*/}" '$2 == f {print $1}' hack/SHA256SUMS)" ]; }

# cli_copy CLI DEST: CLI's package, fetched once into .vm/cli and held to its pin, copied to DEST on the running VM
cli_copy() {
  cli_s=$(cli_spec "$1" "$(cat "$VM/arch")") && cli_f=$VM/cli/$(cli_file "$cli_s")
  cli_pinned "$cli_f" || {
    mkdir -p "$VM/cli" && (cd "$VM/cli" && npm pack --silent "$cli_s") >>"$LOG" 2>&1 || die "npm pack $cli_s failed"
    cli_pinned "$cli_f" || die "$cli_f does not match hack/SHA256SUMS"
  }
  hack/vm.sh ssh "cat > $2" < "$cli_f" || die "copying $cli_s to the VM failed"
}
