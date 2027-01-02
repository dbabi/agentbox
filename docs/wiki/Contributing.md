agentbox is early alpha. It is not for production use.
Milestones 1 to 8 of 9 are built, and their tests passed in QEMU VMs, against stand-ins for real services. Milestone 9, the benchmark and the first supported release, is in progress.
No real hardware has run it yet.
[Roadmap](Roadmap.md) says what each milestone brought and what is left.

This page covers how to set up, change, test and submit code.

## The short version

1. Open an issue before you start a large change or a new feature.
2. Keep each change small, with a test that fails without it.
3. Run `go vet ./... && go test ./...`.
4. If the change touches the install, the boot or `os apply`, run the gate that covers it.
5. Write the commit message as [Commit messages](#commit-messages) shows.

## How we work

Every change starts with an issue.

1. Find or open the issue. Use a template: Bug, Task or Gate failure. Security problems go to [SECURITY.md](../../SECURITY.md), not to an issue.
2. Branch from `main` as `issue-<n>-<slug>`, for example `issue-12-fwcheck-timer`.
3. Open a pull request with `Closes #<n>` in the body. Fill in the template: what changed, the tests and gates you ran with their results, the evidence and the risks.
4. Wait for CI to pass. The `test` and `lint` jobs must be green.
5. Squash merge. The squash commit follows the [commit message](#commit-messages) rules.

The board is the GitHub project "agentbox" (Project 1 of `dbabi`).
Every open issue is on it.
An item moves Backlog, then Ready, then In progress, then In review, then Done.

- Backlog: planned, not ready to start.
- Ready: can start now. Issues labeled `needs-human` sit here until the owner does them.
- In progress: someone works on it. Move it here when you push the branch.
- In review: the pull request is open.
- Done: the pull request is merged and the issue is closed.

Each issue has one `area/*` label and one `type/*` label, and the GitHub milestone it belongs to.
`blocked` means it waits on another issue; say which one in a comment.

A ruleset protects `main`. Every change goes through a pull request.
The `test` and `lint` checks must pass, and pull requests merge by squash only. Force pushes and branch deletion are blocked.

## Set up

### Apple Silicon Mac

The Mac is the main test platform.
Its UEFI VM is arm64 and uses macOS's hypervisor (HVF).

1. Install the tools:

   ```sh
   brew install go qemu swtpm xorriso podman minisign uv pkg-config openssl
   ```

2. Start the podman machine. The `tpm2+tang` gates and the power-cut replays need it.

   ```sh
   podman machine init && podman machine start
   ```

3. Check three more tools. Each name should print a path:

   ```sh
   command -v dash sha256sum make
   ```

4. Check that `openssl` is Homebrew's. This must not print `LibreSSL`:

   ```sh
   openssl version
   ```

   macOS's own `openssl` is LibreSSL. With it, `TestInstallerOpenSSLLine` skips.

5. Clone and build.

   ```sh
   git clone https://github.com/dbabi/agentbox.git
   cd agentbox
   go build -o bin/agentbox ./cmd/agentbox
   bin/agentbox version
   ```

   A local build prints `dev`.

[Getting Started](Getting-Started.md) walks through a first install in the test VM.

### Linux

CI runs on GitHub Actions on Ubuntu 26.04. `lint` and `test` run on pushes to `main` and to `release/` branches, on pull requests, weekly and on manual dispatch. The amd64 BIOS install gates run under KVM on the same events, except pull requests.

For the unit tests:

1. Install Go 1.26 or later from [go.dev/dl](https://go.dev/dl/).
2. Install the test tools:

   ```sh
   sudo apt-get update && sudo apt-get install -y dash openssl minisign xorriso python3-yaml qemu-utils libslirp-dev libglib2.0-dev pkgconf gcc
   ```

For the VM gates, on an amd64 machine:

```sh
sudo apt-get update && sudo apt-get install -y qemu-system-x86 qemu-utils swtpm xorriso minisign make curl libslirp-dev libglib2.0-dev pkgconf gcc podman netcat-openbsd unzip
test -w /dev/kvm && echo "kvm ok"
```

If the last line does not print `kvm ok`, run `sudo usermod -aG kvm "$USER"`, then log out and back in.
Without KVM the gate still runs, but in software emulation, which is much slower.

- Use Ubuntu 26.04. The swtpm in Ubuntu 24.04 lacks an option that `hack/vm.sh` uses.
- Keep the checkout under your home directory. Ubuntu's AppArmor profile for swtpm blocks writes to most places outside your home directory, such as `/srv` and `/opt`.
- The gates that run an agent CLI also need `npm`.
- The phone gate and the app exposure gate run Chrome. Its sandbox needs `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- The UEFI VM is amd64 there, not arm64. `hack/powercut.sh` runs its replays with `sudo podman` there, and you get its files back after each one.
- On an arm64 Linux machine you can run the install gate, `hack/gate.sh none`. Install `qemu-system-arm` and `ipxe-qemu` in place of `qemu-system-x86`, and take the arm64 ISO. QEMU emulates the PC there, so the gate takes about 3 hours.

## Repo layout

| Path | What it holds |
|---|---|
| `cmd/agentbox/` | The `agentbox` CLI, one binary. Your laptop runs `seed`, `recovery`, `approve`, `audit verify --heads` and the laptop form of `passkey confirm`. `version` runs on both. The other commands run on the box, some of them inside a task. See the `cmd/agentbox/` table below. |
| `internal/seed/` | The seed generator. `user-data.tmpl` is the autoinstall template. It holds the installer's shell steps and the firstboot script. `install-error.sh` says on the console why an install failed. `reserved.go` lists admin names the seed refuses. |
| `internal/recovery/` | The offline recovery key pair: `recovery keygen` and `recovery decrypt`. `passphrase.go` encrypts `recovery.key` with the owner's passphrase, in a form that OpenSSL reads too. |
| `internal/rootd/osplan/` | The OS planner. apt runs only in its `osbuild-fetch@` units. It checks each signed package list against its origin's key. It gives each package its origin, and each `.deb` its hash. rootd plans every package change with it, and the build unit reads the plan rootd stored through it. |
| `internal/rootd/osfloor/` | The protected floor of OS changes: which packages and units no change may take from the box, signed or not, and which entries of an update the signed update policy allows. `units/` reads a generation's unit files as systemd does, for the floor and for the build's checks. |
| `internal/rootd/kernelfloor/` | How far a box's kernel is behind, and which boots may run agents. The release's oldest allowed kernel is here. |
| `internal/rootd/gens/` | A/B generations: the offline build, the fstab rewrite, the initrd gate, the one-time boot of a new generation or of one to roll back to, how that boot is taken back, commit, the repair of GRUB's files, failed trials and retention. `enable.go` enables or disables a unit in a new generation. `bootchain.go` and `bios.go` are the commit's boot-chain step, which writes shim and GRUB. `service.go` saves the state of ntfy and Tailscale before a trial and restores it after a fallback. It also holds the command line of the `osbuild-apply@` unit that runs them for rootd. |
| `internal/rootd/` | `agentbox-rootd`, the root daemon and the only process that runs operations. It holds `rootd.db`, its sockets, pending operations with their approvals, and the floor, its own fixed rules. It starts tasks and manages agents, apps and workspace snapshots. `resolve/` is its resolver, `quota/` its qgroups and `nl/` its netlink for route lookups and conntrack. `cas/` is its content store. It keeps the exact inputs an operation is bound to, such as an app's build context. |
| `internal/fw/` | The nftables rulesets (`agentbox-input.nft` and `agentbox.nft`), `fw load` and `fwcheck`. |
| `internal/audit/` | `agentbox-auditd`: segments, the hash chain, the taint database, sealing and `audit verify`. |
| `internal/ntfy/` | ntfy's config, ACLs, unit drop-in, the phone's ntfy token and fwcheck's ntfy check. |
| `internal/ops/`, `gen/`, `docs/ops.md`, `docs/denials.md` | The operation registry and the denial codes table. `go generate ./internal/ops` runs `opsgen/`, which writes the files made from them: `gen/`, `internal/ops/codes_gen.go`, `docs/ops.md` and `docs/denials.md`. `gen/` holds the Cedar schema, the JSON schemas and the MCP tool list. It also holds `codes.golden`, the pinned list of denial codes, which may only grow. |
| `internal/policy/` | The Cedar policies: `default/app-d.cedar` (the default set, built into the binary), the loader with its checks, and the policy digest. |
| `internal/bus/` | agentboxd's databases: how they open, the table with each task's prompt, state and answer, and the agents' inboxes. It also has the A2A objects of a task between agents. |
| `internal/memory/` | The facts of shared memory: their table, the limits, what a reader may get, the search, and a person's release, reject and purge. |
| `internal/gate/`, `internal/ids/`, `internal/sockets/` | agentboxd's task gate, the `<kind>_<ULID>` ids, and the socket inventory with its generated tmpfiles.d and `.socket` units. |
| `internal/decide/` | agentboxd's client of decide, the local model that rates how risky an operation looks: the request it sends, its agent turns and the verdict code makes from the model's answer. It also measures whether the box is fast enough for the model. `decidetest/` stands in for the model in the tests, the decide gate and the ask isolation gate. |
| `internal/mcp/` | `agentbox mcp`, the MCP server that a task's agent CLI runs. Every gate reply passes a check inside the task before a tool or the model sees it. |
| `internal/rootd/accounts/`, `internal/task/`, `internal/seccomp/`, `internal/rootd/attach/` | Agent and app accounts, the task container and its seccomp profile, and interactive sessions. |
| `internal/controlpaths/`, `internal/wsfs/`, `internal/gitdir/`, `internal/treediff/`, `internal/secrets/`, `internal/image/` | The workspace control-file list, and the walker every root-side reader of a workspace uses. It also opens and writes the file of a `file.write` in an app's data, and takes in the files of `agentbox workspace put`. `gitdir/` reads a repo's branches, `HEAD` and stash without running git. `treediff/` finds what changed between two trees. The workspace credential scan, and the image check before every `podman load`. |
| `internal/depcheck/`, `internal/depdiff/`, `internal/depreport/` | The installed packages in a workspace review. `depcheck/` reads lockfiles. `depdiff/` compares the packages of two snapshots, and runs in a unit of its own, because a task wrote what it reads. `depreport/` says which package a changed file belongs to. It also has the form of the report, and the strict reader that rootd uses for it. |
| `internal/githistory/`, `internal/shown/` | The commits, staged files and tags that only the git dirs of a workspace hold. `githistory/` runs git, in a unit like that of `depdiff/`. `shown/` has how a commit and a changed file look on a page. The review of a branch uses it too. |
| `internal/taskenv/`, `internal/taskrun/`, `internal/rootd/witness/` | The task environment, the in-task forwarders and `agentbox why`, and the witness pipe. `taskrun/clifloor.go` holds each agent CLI's floor, the lowest version a release runs. |
| `image/task/`, `internal/image/build/` | [The task image](Architecture.md#the-task-image) that each box builds. `image/task/` is the build context: the `Containerfile`, the pins of every input and the policy files. `build/` fetches and checks the inputs, and builds the image offline in the `osbuild-image@` unit. It also [adds packages to an agent's image](Architecture.md#adding-packages-to-an-agents-image) there. |
| `internal/proxy/`, `internal/dial/` | The egress proxy (CONNECT checks, taint and tunnels), and the pinned dialer the brokers share, which asks the root daemon and dials only its addresses. |
| `internal/keys/`, `internal/broker/`, `internal/budgets/` | The keys broker: request schemas, the key or a session's own Claude login, the reply scan and spend. `broker/` is the per-task socket server that it and the git service run on. `budgets/` reads `budgets.toml`: the box's caps and the agents' daily shares. |
| `internal/llm/` | The local LLM's pinned model: its fetch in `fetch/`, and the root step that installs it. It also waits until the two instances that load the model are ready. No release ships the model. |
| `internal/proxy/gocache/`, `internal/taskrun/gomodfilter/` | The Go module cache the proxy keeps for each agent, and its in-task filter. |
| `internal/git/`, `internal/canary/` | The git service: local repos, the push hook, the remotes, GitHub writes and their reconcile, and taint. Each task's canary and the scan that finds it. |
| `internal/approval/`, `internal/jcs/`, `internal/render/`, `internal/escape/`, `internal/linediff/` | `approval/` is what an approval signs: a pending operation P and its hash H. `jcs/` is the canonical JSON (RFC 8785) that H covers. `render/` makes the text a human reads before signing, and `escape/` escapes the agent's text in it. `linediff/` makes the line diff that a file write's approval and a workspace review show. |
| `internal/sshsig/`, `internal/webauthn/`, `internal/sshd/` | `sshsig/` checks an approver's SSH signature, and `webauthn/` a phone's passkey. `sshd/` writes the sshd drop-in that keeps SSH agent forwarding to the box off. |
| `internal/approvald/` | `agentbox-approvald`: the phone's approval page and the relay of its three calls to rootd. `page/` holds the page, and `wire/` the grammar of those calls. |
| `internal/appspec/`, `internal/image/pull/` | `appspec/` reads an app's manifest, `agentbox-app.json`, and its `Containerfile`. It refuses any key or instruction it does not know. `image/pull/` fetches the base images an app build may start from, each pinned by digest. |
| `internal/apprun/`, `internal/applog/` | `apprun/` is an app's pod: the unit files rootd writes for it, the network check that runs before any of the app's code, and the relays from the app's socket to its port and from the app to the proxy's socket. `applog/` makes what an agent reads of its app's logs. |
| `internal/onfailure/` | What the [triage task](Architecture.md#when-things-fail) gets when an agentbox unit fails: a record built from systemd's own values, never from a log line. |
| `internal/alarm/` | The timer that makes some replies of rootd and the git service take a fixed minimum time. It fires on time even while Go's garbage collector runs. `alarmtest/` checks that for its tests and the git service's. |
| `internal/rootd/fetchunit/` | How rootd runs the units that download for it, and how such a unit says that its download failed, so that a mirror that is down leaves no failed unit. |
| `internal/broker/brokertest/`, `internal/ops/opstest/`, `internal/proxy/gocache/goproxytest/`, `internal/sshsig/sshsigtest/`, `internal/webauthn/webauthntest/` | Test helpers for the unit tests and some gates. No release ships them. They hold request bodies for the brokers, a fake `proxy.golang.org` and `sum.golang.org`, an SSH signer and a software passkey. `opstest/` checks every reply an agent gets in rootd's and the gate's tests, and fails one that shows an app's account, uid, port or sub-id. |
| `apt/` | The release's apt config for the OS planner and the build: `apt.conf`, `preferences`, a `sources.list` for each architecture, and the keyrings of the Ubuntu archive and Tailscale's repository. |
| `sysusers.d/`, `tmpfiles.d/` | The service users, the runtime directories and the limit on data that waits for the disk. The release installs them under `/usr/lib`. |
| `install/install.sh` | The release installer. Firstboot runs it with `--from-firstboot`. |
| `install/agentbox-release.sh` | Runs in each boot before the release's units. It checks that the system and the data on the disk are for the same release. |
| `systemd/` | The units in the release: health and reconcile, accounts, the firewall, and auditd, rootd and agentboxd with their sockets. The proxy, the keys broker and the git service, with their sockets. The phone's approval page, and the relay for the phone's ntfy requests. The local LLM's two instances with their proxies, and the model fetch. The nightly maintenance timer. The agent stand-in the gates use. |
| `git-hooks/` | The pre-receive hook of the box's local git repos. It runs `agentbox git-hook pre-receive`. |
| `kernel/` | The script that the kernel runs in place of `modprobe`. It moves into the cgroup of `agentbox-modprobe.service` first. |
| `keys/` | `release-minisign.pub`, the public half of the release signing key. |
| `setup/` | `PLAYBOOK.md`: how a coding agent sets up a PC together with its owner. Each archive of the laptop CLI holds it, and `docs/wiki/Install-Problems.md` with it. |
| `hack/` | Build and test tools. See the `hack/` table below. |
| `docs/wiki/` | These wiki pages. The `wiki` workflow copies them to the GitHub wiki. |
| `docs/design/` | The full design notes, with the architecture and the build plan. |
| `docs/THREAT-MODEL.md`, `SECURITY.md` | The one-page threat model, and how to report a vulnerability. |
| `docs/STYLE.md`, `AGENTS.md`, `.claude/skills/docs-review/` | The docs standard, the rules for AI agents in this repo, and the skill an agent follows to review a docs change. |
| `docs/demo/` | The README's terminal recordings, and `record.py`, which makes them. |
| `mascot/` | Snib, the mascot: its art, the scripts that draw it and its style guide. |
| `.github/` | The workflows: `ci.yml` is CI. The others run the amd64 host gates, the amd64 build of the task image, the power-cut tests, the nightly fuzzing and the live Go module checks. They also run the CVE watch, the nightly check of the agent CLIs' versions, the release build, the install check of the latest release and the wiki copy. [CI](Testing-and-Gates.md#ci) describes the test workflows. `.github/` also holds the issue and pull request templates and Dependabot's settings. |
| `Makefile` | `make release`. |
| `README.md`, `LICENSE`, `go.mod`, `go.sum`, `.gitignore` | The README, the license, the Go module with its checksums, and the files git ignores. |
| `bin/`, `dist/`, `.vm/`, `.fuzz/` | Build output, release output, the test VM, and the output of `hack/fuzz-all.sh`. Git ignores them. |

| File in `cmd/agentbox/` | What it holds |
|---|---|
| `main.go` | `seed`, `password-hash`, `recovery`, `version`, `reconcile` and `quota`, and the dispatch of every other command |
| `os.go` | `os` |
| `health.go` | The checks of `os health` |
| `service.go` | `os service-state`, and reconcile's first and last steps: the state of ntfy and Tailscale, and ntfy's setup |
| `stores.go` | The step of reconcile that gives the folders of the git service and of agentboxd to their users |
| `status.go` | `status` |
| `fw.go` | `fw` and `fwcheck` |
| `audit.go` | `auditd` and `audit` |
| `rootd.go` | `rootd`, `egress`, `agent` and `accounts` |
| `sockets.go` | `sockets` |
| `agentboxd.go` | `agentboxd` and `gate` |
| `taint.go` | `taint review` |
| `procedural.go` | `procedural`, the text that every task and session starts with |
| `attach.go` | `attach` |
| `attachlogin.go` | `attach login` and `attach logout` |
| `attachrun.go` | `attachrun`, an attach session's PID 1 |
| `term.go` | How a command asks for a secret on a terminal |
| `term_linux.go`, `term_other.go` | The terminal settings that `attach`, `attach login` and `secret set` use, and their stand-ins off Linux |
| `task.go` | `task`, `taskrun` (a task container's PID 1), `secretscan` and `broker-stub` |
| `tasks.go` | `goprivate`, `cache` and `why` |
| `budget.go` | `budget` |
| `onfailure.go` | `onfailure` |
| `pull.go` | `app`, `osbuild pull` and `osbuild image`, the command of the `osbuild-image@` unit |
| `osbuild.go` | `osbuild fetch` and `osbuild apply`, the commands of the `osbuild-fetch@` and `osbuild-apply@` units, and `maint` |
| `apprun.go` | `app-exec` and `app-shim`, the two programs that run in an app's pod |
| `file.go` | `file revert` |
| `workspace.go` | `workspace put`, `workspace get` and `workspace show` |
| `snapshot.go` | `snapshot list` and `snapshot remove` |
| `export.go`, `import.go` | `export` and `import`, which move the agents' work to a new box |
| `depcheck.go` | `depcheck`, the command of the `agentbox-depcheck@` unit, which compares the installed packages of two snapshots, or with `--history` their git dirs |
| `workbench.go`, `devcontainer.go` | `workbench`, and `devcontainer`, the command of the unit that reads a `devcontainer.json` |
| `model.go` | `model` |
| `proxy.go` | `proxy` |
| `keys.go` | `keys` and `secret` |
| `git.go` | `git`, `git-hook`, `git-credential`, `remote`, `pending`, `op`, `approver` and `passkey` |
| `repo.go` | `repo import` and `repo export` |
| `policy.go` | `policy` |
| `laptop.go` | `approve`, and the laptop's side of `passkey confirm` and `audit verify --heads` |
| `phone.go` | `phone` and `ntfy` |
| `approvald.go` | `approvald` |
| `memory.go` | `memory` |
| `mcp.go` | `mcp`, `ask` and `bus` |

| Path in `hack/` | What it does |
|---|---|
| `gate.sh` | The install gates. |
| `apply-gate.sh` | The `os apply` gates. |
| `*-gate.sh`, `*-gate/` | The other VM gates, and the helpers some of them use, such as check scripts, stand-ins, probes and fake upstreams. [Testing and Gates](Testing-and-Gates.md) lists what each gate checks. |
| `suites.json` | Every suite of VM gates: its name and its command. The `gates` workflow runs all of them but `m7-v53-times`. A test fails if a gate, or a step of one, is missing here. |
| `clis.sh` | The version of each agent CLI that the gates install, and how they fetch it. |
| `vm.sh` | Runs the QEMU test VM. |
| `vmnet/` | The test VM's network: QEMU's user network with the host's loopback cut off. It also starts QEMU, on Linux without io_uring (issue #1113). `vm.sh` builds it. |
| `gate-dns/` | A test DNS server for the gates' stand-in host names. It runs in the VM. |
| `preflight.sh` | Checks that a gate's public host answers over HTTP. If it does not, the gate exits 3, not 1: the network failed, not the code. |
| `powercut.sh`, `powercut/` | Logs every VM disk write, then replays the disk at any point. |
| `release/` | The release builder behind `make release`. |
| `release-serve/` | Serves test releases to the VM during a gate. |
| `sign-release.sh` | Signs and publishes a release that CI drafted. [Release Pipeline](Release-Pipeline.md) says how. |
| `tang/` | A throwaway Tang server container for the `tpm2+tang` gates. |
| `docker-mirror.conf` | Makes podman in CI pull from a mirror of Docker Hub first. |
| `taskimage/`, `taskimage-tools.sh` | `taskimage/` builds the task image as a box does, for the `task-image` workflow. `taskimage-tools.sh` runs in the image and tries each tool. |
| `task-secret-scan.sh` | Checks from inside a task that the task can read no credential and has only its expected mounts. |
| `verify-seed.py` | Checks a rendered seed. |
| `docs-lint.sh` | Checks the reader-facing docs against `docs/STYLE.md`. CI runs it. |
| `wiki-sync.py` | Copies `docs/wiki/` into the GitHub wiki, for the `wiki` workflow. |
| `fuzz-all.sh`, `fuzz-job.sh` | Run the Go fuzz targets. `fuzz-all.sh` runs every target, and lists them for the nightly `fuzz` workflow. `fuzz-job.sh` fuzzes one target in a job of that workflow. |
| `ci-apt.sh` | Installs a CI job's Ubuntu packages. It leaves the runner's first package mirror when that is slow. |
| `ciskips/` | Fails CI if a test skips that `testdata/ci-skips.txt` does not list. |
| `cvewatch/` | The weekly CVE watch for the packages the box runs. `triage.txt` holds the decision on each open advisory. |
| `clifloor/` | The nightly check of the agent CLIs' pins and floors against their security advisories. `leftOut` in `main.go` names the advisories that don't count, each with the reason. |
| `SHA256SUMS` | Pins the Ubuntu ISOs, the UEFI firmware, and the Claude Code, Codex and opencode packages that some gates install. |
| `testdata/` | `ci-skips.txt`, the skips CI allows, and `modules.txt`, the linked Go modules with their licenses. `fuzz-m6.ere` to `fuzz-m9.ere` select the fuzz tests of the gates of milestones 6 to 9, and `fuzz-m6-rc2.txt` names those that the tag `m6-rc2` has. The rest are inputs for the tests here. |
| `*_test.go` | Go tests for the scripts here and the CI workflows. Others check the module list, the fuzz lists of milestones 6 to 9, and that the release ships no test hook. |

## Code style

### Go

- Prefer the standard library. `go.mod` requires only `cedar-go`, `go-json-experiment/json` and `go-webauthn` at fixed versions, `golang.org/x/crypto`, `golang.org/x/mod`, `golang.org/x/sys` and `modernc.org/sqlite`. Open an issue before you add a module. `TestModules` fails on any other direct module, and on a linked module that `hack/testdata/modules.txt` does not list with its license. Each linked module must be Apache-2.0, BSD-3-Clause or MIT. Dependabot proposes the three fixed versions in a group of their own, and `TestModules` fails on such a bump until someone decides on it.
- `gofmt -l .` must print nothing, and `go vet ./...` must pass.
- agentbox is one binary. Add a command to `cmd/agentbox`, not a new binary. Tools under `hack/` are the exception.
- Keep decisions in pure functions that a unit test can call. Keep the code that runs commands thin. In `internal/rootd/gens`, `gens.go` parses and decides, and `box.go` runs the commands.
- Check input where it enters. An error says what is wrong and how to fix it. `agentbox seed` reports every problem at once and writes nothing.
- Comments explain why. Cite the design section that the code implements, as the existing comments do.
- Mark a known limit with a `// shortcut:` comment. Say what the limit is and when to lift it. The code uses these instead of to-do comments.

### Shell

- Scripts are POSIX `sh`. Each one starts with `#!/bin/sh` and runs `set -eu` before any work. Do not use bash features.
- `dash` is the reference shell. Ubuntu's `/bin/sh` is dash, so scripts on the box run under dash.
- Quote every expansion unless the code needs word splitting, as `$PODMAN` does in `hack/powercut.sh`. A checkout path can hold spaces and commas. `hack/vm_test.go` tests that.
- Treat what the VM reports as data. Never put it into the text that `eval` parses. Keep it in a variable, and let the check code name that variable, as `apply-gate.sh` does. `hack/apply_gate_test.go` tests every check line of `apply-gate.sh` for this.

### Python

Python is only for tools: `hack/verify-seed.py`, `hack/wiki-sync.py`, some gate helpers under `hack/`, `docs/demo/record.py` and the mascot's scripts. Nothing in a release uses Python.

### Tests

- Make one fix or one feature per commit.
- A fix comes with a test that fails without it.
- Shell code gets Go tests too. A test runs the script, or a block cut from it, under `dash` with fake commands first on `PATH`. See `hack/*_test.go` and `install/install_test.go`.
- Tests write only inside their temp dirs. `install/install_test.go` moves the box's paths into a temp dir before it runs `install.sh`.
- Feed parsers real output captured on a test VM. Say in a comment where it came from. See `internal/rootd/gens/testdata/` and `internal/rootd/gens/plan_test.go`.
- Skip a test only when a tool it needs is missing.

## Run the tests

From the repo root:

```sh
go vet ./... && go test ./...
```

Each package prints `ok`. `hack/release-serve` has no tests.

Other useful forms:

Run every test again, without the cache:

```sh
go test -count=1 ./...
```

Run every test under the race detector, as CI does. This takes a few minutes. The `-gcflags` part leaves out SQLite's own code, where the race detector finds nothing and takes minutes to look:

```sh
go test -race -gcflags=modernc.org/sqlite/lib=-race=false ./...
```

Test one package:

```sh
go test ./internal/seed/
```

Run one test:

```sh
go test -run TestRenderedSeedsVerify ./internal/seed/
```

List the skipped tests. This prints nothing if no test skips:

```sh
go test -v ./... 2>&1 | grep -- '--- SKIP'
```

List the Go files that need `gofmt`:

```sh
gofmt -l .
```

Check the syntax of every shell script without running it:

```sh
for f in hack/*.sh hack/powercut/replay.sh install/install.sh; do dash -n "$f"; done
```

Some tests need outside tools: `dash`, `xorriso`, `minisign`, `qemu-img` and `qemu-io` (both come with QEMU), OpenSSL (not LibreSSL), and `uv` or `python3` with PyYAML.
`TestPowercutCheck` also needs the `agentbox-powercut` image: in the podman machine on a Mac, in root's podman on Linux.
The first `hack/powercut.sh` replay builds it, for example in the `cuts` scenario of `apply-gate.sh`.
To build it now, run this from the repo root on a Mac:

```sh
podman --connection podman-machine-default-root build -t agentbox-powercut hack/powercut
```

On Linux, run `sudo podman build -t agentbox-powercut hack/powercut` instead.
The test calls `sudo -n`, so it never asks for a password. Where sudo would ask, it skips.

A test skips when something it needs is missing.
On a Mac with all of these, no test skips.
GitHub sets `CI`. With `CI` set, a missing `minisign` or a missing seed checker fails the run instead of skipping.

`go test ./internal/seed/` renders the seed for each encryption mode, for UEFI and for BIOS, and those that ask for the disk.
It checks each one with `hack/verify-seed.py`.

## Run the gates

A gate installs agentbox into a fresh QEMU VM, boots it and checks the result.
Each check prints one PASS or FAIL line.
The plan counts a feature as built only when a gate proves it.
[Testing and Gates](Testing-and-Gates.md) lists what each gate checks.

### Before the first gate

1. Download the pinned Ubuntu ISO into `.vm/`. At the time of writing, each one is about 3 GB. Keep the file name. The arm64 ISO is for the UEFI gates:

   ```sh
   mkdir -p .vm
   curl -fL -o .vm/ubuntu-26.04.1-live-server-arm64.iso https://cdimage.ubuntu.com/releases/26.04.1/release/ubuntu-26.04.1-live-server-arm64.iso
   ```

   The amd64 ISO is for the BIOS gates:

   ```sh
   curl -fL -o .vm/ubuntu-26.04.1-live-server-amd64.iso https://releases.ubuntu.com/26.04.1/ubuntu-26.04.1-live-server-amd64.iso
   ```

2. Start the podman machine if you run a `tpm2+tang` gate or the `cuts` scenario.
3. Keep the Mac on AC power, with the lid open. A sleeping Mac freezes the VM, and the gate's timed waits then fail. `apply-gate.sh` blocks idle sleep itself. Run `gate.sh` under `caffeinate -i`:

   ```sh
   caffeinate -i hack/gate.sh tpm2
   ```

Also know:

- `hack/vm.sh` checks each ISO against `hack/SHA256SUMS` on every install.
- Both download URLs worked at the time of writing. When the next point release ships, both ISOs move to `https://old-releases.ubuntu.com/releases/26.04.1/`, with the same file names.
- The VM installs packages from the Ubuntu archive, so it needs a network. The first arm64 install also downloads the pinned UEFI firmware.
- At the time of writing, `.vm/` grows to about 12 GB, or to about 24 GB if the box builds its task image.
- Each `gate.sh` run deletes the old VM disk and installs from scratch. So does the `install` scenario of `apply-gate.sh`.

### Pick the gate

Every code change runs `go vet ./... && go test ./...`.
Then run the gate that covers what you changed:

| You changed | Run |
|---|---|
| Only docs | No gate. Check that each command you added works. |
| `docs/wiki/First-Task.md`, the sections of other pages that it leads through, `docs/wiki/Files.md`, `hack/first-task-gate.sh`, `hack/first-task-gate/` | `hack/first-task-gate.sh`. It runs the commands as they stand on the pages. |
| `internal/seed/install-error.sh`, the second install in `hack/vm.sh` | `hack/archive-gate.sh` |
| `internal/seed/`, `internal/recovery/`, `cmd/agentbox/main.go` | `hack/gate.sh <mode>` for each encryption mode the change affects. Also run `hack/gate.sh <mode> bios` if it touches disks, partitions or GRUB. Add `hack/gate.sh dup-serial` if it touches the disk guard, and `hack/gate.sh ask` and `hack/gate.sh ask bios` if it touches the question for the disk. |
| `internal/rootd/gens/`, `cmd/agentbox/os.go` | `hack/apply-gate.sh <mode> install setup cycles breaks signed`, then `hack/osexec-gate.sh`. Add `cuts` to the first if it changes what is written to disk, or in what order. |
| The OS executor in `internal/rootd/`, `cmd/agentbox/osbuild.go` | `hack/osexec-gate.sh` |
| `internal/rootd/osunit.go`, `internal/rootd/gens/enable.go`, a rollback's arm, or what retention keeps | `hack/unit-rollback-gate.sh none install setup refusals units rollback` |
| `internal/rootd/kernelfloor/`, `internal/rootd/kernel.go` | `hack/kernel-gate.sh` |
| `internal/rootd/gens/service.go`, `internal/rootd/osservices.go`, `cmd/agentbox/service.go`, or the order of reconcile's steps | `hack/service-state-gate.sh none` |
| `internal/rootd/nightly.go`, `osupdate.go` or `updatepolicy.go`, or the planner's update modes | `hack/update-gate.sh`, then `hack/service-state-gate.sh none install update` |
| `internal/fw/`, `cmd/agentbox/fw.go` | `hack/fw-gate.sh` |
| `internal/audit/`, `cmd/agentbox/audit.go` | `hack/audit-gate.sh` |
| `internal/rootd/osplan/`, `apt/`, the `os.pkg` binders in `internal/rootd/` | `hack/osplan-gate.sh`, then `hack/apply-gate.sh tpm2 install setup cycles` |
| `internal/rootd/fetchunit/` | `hack/image-gate.sh`, then `hack/osplan-gate.sh` |
| `internal/rootd/osfloor/`, `internal/ops/protected.go` | `hack/osfloor-gate.sh`. For `osfloor/units/`, also `hack/apply-gate.sh tpm2 install setup cycles`. |
| `internal/rootd/` (outside `gens/`), `cmd/agentbox/rootd.go` | `hack/rootd-gate.sh`, and `hack/fw-gate.sh` if it touches the firewall sets |
| `internal/rootd/quota/`, `internal/ntfy/` | `hack/quota-ntfy-gate.sh` |
| `internal/rootd/workfiles.go`, `internal/wsfs/delivery.go`, `cmd/agentbox/workspace.go` | `hack/workspace-gate.sh install files`, then `hack/first-task-gate.sh` |
| `internal/ops/`, `gen/` | `hack/registry-gate.sh` |
| `internal/gate/`, `internal/ids/` | `hack/agentboxd-gate.sh`, `hack/tasks-gate.sh` for `internal/gate/store.go`, and `hack/bus-gate.sh` for `bus.go` and `inbox.go` there |
| `internal/decide/` | `hack/agentboxd-gate.sh install decide`, then `hack/v53-gate.sh install setup decide`. Both time replies, so they need a quiet Mac: run no other VM beside them. |
| `internal/sockets/`, `tmpfiles.d/` | `hack/sockets-gate.sh`. For `agentbox-disk.conf`, `hack/osplan-gate.sh install fill` and `hack/tasks-gate.sh install slow`. |
| `internal/rootd/accounts/` | `hack/accounts-gate.sh` |
| `internal/bus/`, `internal/task/`, `internal/seccomp/`, `cmd/agentbox/stores.go`, task start and stop in `internal/rootd/` | `hack/tasks-gate.sh`, and `hack/bus-gate.sh` for `internal/bus/` and `internal/rootd/delegate.go` |
| `internal/apprun/`, `internal/applog/`, the app operations in `internal/rootd/` | `hack/app-gate.sh` |
| `internal/rootd/attach/`, `internal/controlpaths/` | `hack/attach-gate.sh` |
| `clear.go`, `cache.go`, `depcheck.go`, `ref*.go` or `review*.go` in `internal/rootd/`, `internal/git/hold.go`, `internal/gitdir/`, `internal/treediff/`, `internal/depcheck/`, `internal/depdiff/`, `internal/depreport/`, `internal/githistory/`, `internal/shown/`, `depcheck.go` or `taint.go` in `cmd/agentbox/` | `hack/clear-gate.sh`, then `hack/gocache-gate.sh install clear` and `hack/workspace-gate.sh` |
| `internal/export/`, and `export.go` or `import.go` in `internal/rootd/` and `cmd/agentbox/` | `hack/export-gate.sh` |
| `internal/memory/`, `memory.go` in `internal/gate/`, `internal/rootd/` and `cmd/agentbox/`, `review.go` in `internal/gate/`, `notes.go` in `internal/rootd/` | `hack/memory-gate.sh`, then `hack/accounts-gate.sh install fence` and `hack/phone-gate.sh install serve memory` |
| `import.go` in `internal/git/`, `internal/bus/`, `internal/memory/` and `internal/gate/`, and `internal/audit/prior.go` | `AGENTBOX_EXPORT_MODE=tpm2 hack/export-gate.sh install import` |
| `hack/bench-gate.sh`, `hack/bench-gate/` | `hack/bench-gate.sh`, and `hack/bench-gate.sh install mix` for `mix.txt`, `mix.py`, `mix.sh` and `work.sh` |
| `internal/rootd/rmtree/` | `hack/attach-gate.sh`, then `hack/app-gate.sh`, `hack/osplan-gate.sh`, `hack/image-gate.sh`, `hack/taskimage-gate.sh` and `hack/workbench-gate.sh`: each deletes trees with it |
| `internal/taskenv/`, `internal/taskrun/`, `internal/rootd/witness/` | `hack/taskenv-gate.sh` |
| `internal/taskrun/clifloor.go`, `internal/rootd/clifloor.go` | `hack/cli-gate.sh install floor` |
| `image/task/`, `internal/image/`, `cmd/agentbox/pull.go`, the task image in `internal/rootd/` | `hack/taskimage-gate.sh`, then `hack/cli-gate.sh install checks mcp`, which runs the image's agent CLIs, and `hack/image-gate.sh`. A pull request that changes the first two also runs the `task-image` workflow, on amd64 and on arm64. |
| `internal/rootd/workbench.go`, `internal/image/build/workbench.go`, `internal/image/own.go`, `cmd/agentbox/workbench.go` | `hack/workbench-gate.sh` |
| `internal/devcontainer/`, `internal/rootd/devcontainer.go`, `cmd/agentbox/devcontainer.go` | `hack/devcontainer-gate.sh` |
| The in-task check in `internal/mcp/` and `internal/ops/`, the witness check and `task.show` in `internal/rootd/` | `hack/denials-gate.sh`, then `hack/taskenv-gate.sh` |
| `internal/proxy/`, `cmd/agentbox/proxy.go` | `hack/proxy-gate.sh`, and `hack/app-gate.sh`'s `egress` for an app's socket |
| `internal/dial/` | `hack/dial-gate.sh`, then `hack/proxy-gate.sh` and `hack/keys-gate.sh` |
| `internal/keys/`, `internal/broker/`, `cmd/agentbox/keys.go`, `secret.set` and `attach.login` in `internal/rootd/` | `hack/keys-gate.sh`, and `AGENTBOX_KEYS_MODE=tpm2 hack/keys-gate.sh` if it touches the credentials |
| `internal/proxy/gocache/`, `internal/taskrun/gomodfilter/` | `hack/gocache-gate.sh`, then `hack/proxy-gate.sh` |
| `internal/git/`, `cmd/agentbox/git.go`, the git service's ops in `internal/rootd/` | `hack/git-gate.sh` |
| `internal/canary/` | `hack/git-gate.sh` and `hack/keys-gate.sh` |
| `internal/wsfs/write*.go`, `internal/linediff/`, `file.write` in `internal/rootd/`, `cmd/agentbox/file.go` | `hack/filewrite-gate.sh` |
| `hack/release/`, `install/install.sh` | `hack/gate.sh none`. Every install gate builds test releases, and firstboot installs one. |
| `install/agentbox-release.sh`, `--into` and `--check` in `install/install.sh`, `systemd/agentbox-release.service`, `internal/rootd/trial.go`, `internal/rootd/update.go`, `internal/rootd/gens/update.go`, `cmd/agentbox/update.go` | `hack/box-update-gate.sh`, then `hack/box-update-gate.sh install fails kept`, `hack/box-update-gate.sh from` and `AGENTBOX_EXPORT_MODE=tpm2 hack/export-gate.sh install update`. For the first file also `hack/box-update-gate.sh install cuts`. |
| `systemd/` | `hack/apply-gate.sh tpm2 install setup cycles`. Each trial commits only once the health timer's check passes. |
| `cmd/agentbox/health.go`, `internal/rootd/osnet.go` | `hack/apply-gate.sh none install setup health` |
| `hack/vm.sh`, `hack/vmnet/`, `hack/usb/`, `internal/seed/usb.go`, `hack/SHA256SUMS` | `hack/gate.sh none`. Add `hack/gate.sh none bios` if the change touches the amd64 VM. |
| `hack/powercut.sh`, `hack/powercut/` | `hack/apply-gate.sh tpm2 install setup cuts`. A pull request that changes them also runs the `powercut` workflow. |
| `hack/gate.sh`, `hack/apply-gate.sh` | `go test ./hack/`, then the gate you changed. |

The `apply-gate.sh` scenarios after `install` and `setup` use the box those two leave.
Start with `install setup` on a fresh VM.

### Gate commands and times

Times are from one Apple Silicon Mac, at the time of writing.

| Command | Needs | Time |
|---|---|---|
| `hack/gate.sh dup-serial` | Mac | about 1.5 min |
| `hack/gate.sh none`, `hack/gate.sh tpm2`, `hack/gate.sh ask` | Mac | about 9-17 min |
| `hack/gate.sh tpm2+tang` | Mac, podman machine | about 20-30 min on an idle Mac, up to about 50 when several VMs run at once |
| `hack/gate.sh none bios`, `hack/gate.sh tpm2 bios`, `hack/gate.sh ask bios` | amd64 ISO. A Mac runs the amd64 VM in software emulation. | about 60-80 min |
| `hack/apply-gate.sh tpm2 install setup cycles` | Mac | about 25-35 min |
| `hack/apply-gate.sh tpm2` (all five scenarios) | Mac, podman machine | about 90 min |

`hack/apply-gate.sh` takes `bios` after the mode, for the amd64 VM.
On a Mac, `hack/apply-gate.sh tpm2 bios install setup cycles breaks` took about 2 h 40 min.

### Read the result

- `gate.sh` prints `gate tpm2: all checks passed` when every check passes. A BIOS run prints `gate tpm2-bios: ...`.
- Its checks are in `.vm/gate-<mode>.txt`. BIOS runs add `-bios`, as in `.vm/gate-tpm2-bios.txt`. Some checks write their command output to `.vm/gate-<mode>.log`.
- `apply-gate.sh` ends with a `fails=0` line and exits 0. Its checks are in `.vm/apply-gate-<mode>.txt`, with the same `-bios` rule. Command output goes to the matching `.log` file.
- The serial console logs are `.vm/install.log` and `.vm/boot-*.log`.

Check the exit status and the last line printed first.
`gate.sh` writes its `.txt` only once the checks start.
If the install or the boot before the checks fails, the file still holds the previous run.
`apply-gate.sh` starts a new `.txt` only when the first scenario is `install`, and appends otherwise.
An `apply-gate.sh` run that stops early ends with an `ABORT` line instead of `fails=`.

List the failures and any `ABORT` line, then count the passes:

```sh
grep -e FAIL -e ABORT .vm/gate-tpm2.txt
grep -c PASS .vm/gate-tpm2.txt
```

The same commands work on `.vm/apply-gate-tpm2.txt`.

To look inside the VM after a gate, boot it in the background, wait until SSH answers, then log in:

```sh
hack/vm.sh boot &
until hack/vm.sh ssh true; do sleep 5; done
hack/vm.sh ssh
```

For a `tpm2+tang` VM, run `hack/vm.sh tang up` first.

When you are done, run `sudo poweroff` in the VM (password `x`).
While the VM runs, `gate.sh` stops early with `vm.sh: a VM is running`.

### Several VMs at once

Each VM lives in its checkout's `.vm/`.
To run two gates at once, use a second git worktree and a second VM ID (0-9).
From the main checkout, which holds the ISOs in `.vm/`:

```sh
MAIN=$PWD
git worktree add --detach ../agentbox-b main
cd ../agentbox-b
AGENTBOX_VM_ID=1 AGENTBOX_ISO_DIR="$MAIN/.vm" hack/gate.sh tpm2+tang
```

`AGENTBOX_ISO_DIR` lets the worktree use the main checkout's ISOs.
A worktree holds only committed work.
When you are done, copy the results out first. Then `git worktree remove ../agentbox-b` deletes the worktree, its `.vm/` included.
[Testing and Gates](Testing-and-Gates.md) lists the ports each VM ID uses.

### Keep the VM safe

- The VM reaches the internet, and the Mac's `127.0.0.1` only on the Tang and release-serve ports. It can still reach your LAN and any Mac service that listens on a LAN address.
- Gate seeds use the admin password `x`. Their recovery and release-signing keys live in `.vm/keys`. Never use them for a real box.

### Test containers

The Tang and power-cut containers are built once.
After you edit `hack/tang/Containerfile`, remove the old image:

```sh
podman rmi agentbox-tang
```

After you edit `hack/powercut/Containerfile`, remove that image:

```sh
podman --connection podman-machine-default-root rmi agentbox-powercut
```

On Linux, run `sudo podman rmi agentbox-powercut` instead.

The next run rebuilds the image.

## Docs and the design

How the docs relate to the design:

- The full design lives in [`docs/design/`](../design/): the architecture in [`ARCHITECTURE.md`](../design/ARCHITECTURE.md) and the build plan in [`PLAN.md`](../design/PLAN.md).
- The design says what is planned. The code and the gates say what is built. When they disagree, the docs follow the code.
- Code comments cite the design by file and section, for example `ARCHITECTURE.md §3.3` or `PLAN.md week 2`. Keep these citations when you move code.
- The plan builds in order. Each milestone ends with a gate, a set of tests that must pass. Later milestones start while earlier gates finish. Open an issue before you start on a planned component. [Roadmap](Roadmap.md) lists the milestones.
- `docs/THREAT-MODEL.md` summarizes the design's security model in one page. `docs/design/` holds copies of the full design notes.

When you change docs:

- The README and the wiki describe what is built. Mark anything planned as designed, and name its milestone.
- Mark numbers that will change, such as versions and timings, with "at the time of writing". The test counts in [Testing and Gates](Testing-and-Gates.md) are the exception: `hack/docs-lint.sh` counts the tests in the code and fails until the page matches, so a change that adds or removes a test updates them. It also fails until every package with tests has a row in that page's unit-test table.
- If your change affects what agentbox protects, who it defends against, or a risk it accepts, update `docs/THREAT-MODEL.md` in the same pull request.
- If your change alters a flag, a message or a command's output, update the README and the `docs/wiki/*.md` pages in the same pull request. The GitHub wiki is generated from `docs/wiki/` whenever a push to `main` changes it, and edits made on the wiki itself are overwritten.
- [Comparison](Comparison.md) and the auto mode table in the [FAQ](FAQ.md) say when someone last read the other projects' docs. Read Claude Code's page again each time you move its pinned version. Change a date only after you have read the pages.
- Write in plain language: short sentences, active voice, one idea per sentence.

## Commit messages

Write the subject as `<area>: <what changed>`.
The area is the command, package or file you changed.
Start the part after the colon in lowercase, unless it starts with a name such as `DIRECT_KERNEL`.
Leave off the final period.

Examples from the history:

```
seed: refuse Tang and release URL ports outside 1-65535
os plan: quote repository origins in the approval listing
firstboot: cap each release download at 64 MiB
vm.sh install: check the stock ISO against hack/SHA256SUMS on every install
README: the seed command takes --boot from step 2
```

The body:

1. Says what was wrong, and what it broke.
2. Says what the change does, and why that fixes it.
3. Names the test or gate that proves it. Many commits end with a `Test:` or `Gate:` line for this.

Wrap body lines at about 72 characters.

```
<area>: <what changed>

<What was wrong, and what it broke.>

<What the change does, and why that fixes it.>

Test: <the test, and what it checks>
```

## Pull requests

- Open pull requests against `main`.
- CI runs on every pull request and every push to `main` or a `release/` branch, on Ubuntu 26.04: the `lint` job (gofmt, `go vet`, staticcheck, shellcheck, govulncheck) and the `test` job (`go test`). On every such push, weekly, and on manual dispatch, the `bios` job also runs `hack/gate.sh none bios`, `hack/gate.sh tpm2 bios`, `hack/gate.sh tpm2+tang bios` and `hack/gate.sh ask bios` under KVM.
- CI runs no VM gate on a pull request, but for one that changes the VM scripts. If your change needs a gate, run it on a Mac or on an amd64 Linux machine with KVM. The weekly `gates` workflow runs all but one suite on `main`. Put the command, the commit and the PASS and FAIL counts in the pull request.
- Never commit or attach `.vm/keys`, `.vm/id_vm`, a seed (`user-data`, the image of an install stick or a `.vm/gate-seed-*` directory), a `recovery.key` or a `luks.key`. The gate logs (`.vm/gate-*.txt`, `.vm/gate-*.log`, `.vm/install.log`, `.vm/boot-*.log`) are safe to attach. CI uploads the same files. A seed holds the admin password hash. `.gitignore` covers `recovery.key`, `luks.key`, `.vm/` and a `seed/` folder at the repo root, but check `git status` before you commit.
- Do not put the details of a security problem in a public issue. [Security Model](Security-Model.md) says how to report it privately.

## License

- agentbox is under the Apache License 2.0. See [`LICENSE`](../../LICENSE).
- Your contribution is under the same license. Section 5 of the license says so.
- There is no contributor license agreement (CLA).
- No sign-off line is needed. Section 5 of the license covers every contribution you submit.
- Do not add license headers to files. `LICENSE` covers the whole repo.
