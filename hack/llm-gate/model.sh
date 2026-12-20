# shellcheck shell=sh
# The local LLM's pinned model on the host (#287), sourced by hack/llm-gate.sh and hack/keys-gate.sh. The pin is
# internal/llm's (a unit test holds these lines to it). model_cache puts the model in $AGENTBOX_ISO_DIR/models once,
# checked against the pin's size and SHA-256, so a host fetches 675 MB once, not once a gate run. model_stage streams it
# into the box's stage dir, as root: there the fetch unit finds a staged file that verifies, fetches nothing, and its
# root step installs it, as it installs a file the fetch wrote.
MODEL_URL=https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q8_0.gguf
MODEL_BYTES=675710816
MODEL_SHA256=ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e
MODEL_CACHE=${AGENTBOX_ISO_DIR:-$ROOT/.vm}/models/$MODEL_SHA256.gguf

# model_ok FILE: FILE is the pinned model, by size and hash
model_ok() { [ -f "$1" ] && [ "$(wc -c < "$1" | tr -d ' ')" = "$MODEL_BYTES" ] && [ "$(shasum -a 256 < "$1" | cut -d' ' -f1)" = "$MODEL_SHA256" ]; }

model_cache() {
  model_ok "$MODEL_CACHE" && return 0
  mkdir -p "${MODEL_CACHE%/*}" && t=$(mktemp "${MODEL_CACHE%/*}/.dl.XXXXXX") || return 1
  curl -fsSL --proto-redir =https --retry 3 --connect-timeout 30 --speed-limit 102400 --speed-time 60 -o "$t" "$MODEL_URL" &&
    model_ok "$t" && mv -f "$t" "$MODEL_CACHE" || { rm -f "$t"; return 1; }
}

# model_stage: the cached model into the running box's stage dir (sudo reads the test password, then cat the bytes)
model_stage() {
  { echo x; cat "$MODEL_CACHE"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "cat > /var/lib/agentbox/models/.stage/model.gguf"'
}
