// Package llm is the local LLM's one pinned model (#287, ARCHITECTURE.md §2, §6.3): the file both instances,
// agentbox-llm@task and agentbox-llm@decide, load; agentbox-model-fetch.service's fetch of it; the root step that
// installs it; and the instances' readiness wait. No release ships the model: each box fetches it from its pinned URL
// and checks the pinned size and hash, and hack/release refuses a .gguf.
package llm

// The pin: Qwen2.5-0.5B-Instruct, Q8_0, from Qwen's GGUF repo at a fixed commit. Apache-2.0, so the box may fetch and
// run it with no owner question, and agentbox redistributes no weights.
const (
	ModelName   = "Qwen2.5-0.5B-Instruct Q8_0"
	ModelURL    = "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q8_0.gguf"
	ModelBytes  = 675710816
	ModelSHA256 = "ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e"
)

// Paths: models/ holds only the installed model, root's, 0444. The fetch user owns only StageDir, and nothing it
// writes there is ever the installed file: the root step copies it (Install).
const (
	ModelsDir = "/var/lib/agentbox/models"
	StageDir  = ModelsDir + "/.stage"
	Model     = ModelsDir + "/" + ModelSHA256 + ".gguf"
	FetchUser = "agentbox-model"
	// Staged is the fetch's finished file in the stage dir, there only once its size and hash were the pin's.
	Staged = "model.gguf"
)

// The units (systemd/): one instance per user of the model, each in a network namespace of its own that only its
// socket proxy joins, and the fetch with its timer.
const (
	TaskUnit     = "agentbox-llm@task.service"
	DecideUnit   = "agentbox-llm@decide.service"
	TaskProxy    = "agentbox-llm-proxy@task.service"
	DecideProxy  = "agentbox-llm-proxy@decide.service"
	TaskSocket   = "agentbox-llm-proxy@task.socket"
	DecideSocket = "agentbox-llm-proxy@decide.socket"
	FetchUnit    = "agentbox-model-fetch.service"
	FetchTimer   = "agentbox-model-fetch.timer"
)

// The instances' sockets (§2.1): PID 1 binds each, from its proxy's .socket unit, once the model is in place.
const (
	TaskSock   = "/run/agentbox-llm/llama.sock"
	DecideSock = "/run/agentbox-llm-decide/llama.sock"
)

// DecideCgroup is the cgroup of decide's instance: systemd puts a template's instances in a slice of their own, with each
// "-" of the name escaped. agentboxd reads there how much CPU time the instance used (#983).
const DecideCgroup = `/sys/fs/cgroup/system.slice/system-agentbox\x2dllm.slice/` + DecideUnit

// Listen is where llama-server listens, inside its instance's own network namespace (§2): nothing outside it can
// reach that address, and the socket proxy that joined the namespace forwards the instance's socket there.
const Listen = "127.0.0.1:8080"

// AfterInstall are the units the root step starts once the model is in place, so both routes work with no reboot: the
// two proxy sockets (the task instance starts on first use) and decide's instance (it runs from boot).
var AfterInstall = []string{TaskSocket, DecideSocket, DecideUnit}
