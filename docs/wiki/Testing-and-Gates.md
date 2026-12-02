How agentbox is tested, what each test proves, and what it does not. For an overview, start at [Home](README.md).

agentbox is early alpha. Every gate on this page runs in a QEMU virtual machine. No real hardware has run agentbox yet.
The tests cover the installer, the OS layer, the milestone 2 host services (the firewall, the audit daemon, the root daemon skeleton, disk quotas and ntfy), the milestone 3 request checks, the milestone 4 agent accounts, task containers and interactive sessions, and in milestone 5 the egress proxy and its Go module cache, the keys broker, the git service and the connection code they share, which reaches only addresses the root daemon checked. Policy, signed approvals, the agent bus and memory are not built, so no test covers them yet.

## Two kinds of tests

- **Unit tests** are Go tests. They run on macOS or Linux in about a minute. They need no VM.
- **Fuzz tests** are Go fuzz tests. Each one feeds random inputs to one parser for as long as you let it run. They need no VM.
- **Gates** are shell scripts in `hack/`. A gate installs Ubuntu into a QEMU VM, boots it, and checks the result. Each check prints one `PASS` or `FAIL` line. A gate passes only if every check passes.

The build plan also uses the word "gate" for the set of tests that ends a milestone (see [Roadmap](Roadmap.md)). The scripts on this page run the tests for milestones 1-5.

## At a glance

| Test | Command | Runs on | Time (at the time of writing) |
|---|---|---|---|
| Unit tests | `go vet ./... && go test ./...` | macOS or Linux | about 1 min |
| Install gate | `hack/gate.sh none\|tpm2\|tpm2+tang [uefi\|bios]` | Apple Silicon Mac | about 9-17 min; `tpm2+tang` about 20-30 min on an idle Mac, up to about 50 when several VMs run at once; `bios` about 60-80 min. Longer when several VMs install at once. |
| Release gate | `RELEASE_TAG=<tag> hack/gate.sh none [uefi\|bios]`, in a checkout of `<tag>` | Apple Silicon Mac, or the weekly `release-gate` workflow | like the install gate |
| Disk guard gate | `hack/gate.sh dup-serial` | Apple Silicon Mac | about 1.5 min |
| `os.apply` gates | `hack/apply-gate.sh none\|tpm2\|tpm2+tang [uefi\|bios] [scenario ...]` | Apple Silicon Mac | about 90 min for all five scenarios on arm64 |
| Power-cut replay | `hack/powercut.sh <command>` | Apple Silicon Mac with a podman machine | depends on the log |
| Firewall gate (milestone 2) | `hack/fw-gate.sh [install] [checks]` | Apple Silicon Mac | about 16 min, with the `none` install |
| auditd gate (milestone 2) | `hack/audit-gate.sh [install] [audit]` | Apple Silicon Mac | about 13 min, with the `none` install |
| rootd gate (milestone 2) | `hack/rootd-gate.sh [install] [release] [checks]` | Apple Silicon Mac, with internet for the flow check | not timed separately |
| Quota and ntfy gate (milestone 2) | `hack/quota-ntfy-gate.sh [install\|quota\|ntfy ...]` | Apple Silicon Mac | about 2 min after the `none` install |
| Registry gate (milestone 3) | `hack/registry-gate.sh [install\|checks ...]` | Apple Silicon Mac | not timed separately |
| agentboxd gate (milestone 3) | `hack/agentboxd-gate.sh [install\|checks ...]` | Apple Silicon Mac | about 10 min, with the `none` install |
| Sockets gate (milestone 3) | `hack/sockets-gate.sh [install] [check]` | Apple Silicon Mac | not timed separately |
| Accounts gate (milestone 4) | `hack/accounts-gate.sh [install\|checks ...]` | Apple Silicon Mac | not timed separately |
| Tasks gate (milestone 4) | `hack/tasks-gate.sh [install\|checks ...]` | Apple Silicon Mac | not timed separately |
| Attach gate (milestone 4) | `hack/attach-gate.sh [install\|checks ...]` | Apple Silicon Mac, with `npm` and internet for the Claude Code CLI | not timed separately |
| Task env gate (milestone 4) | `hack/taskenv-gate.sh [install\|checks ...]` | Apple Silicon Mac, with internet for the task image build | not timed separately |
| Agent CLI gate (milestone 4) | `hack/cli-gate.sh [install\|checks ...]` | Apple Silicon Mac, with `npm` and internet for the Claude Code and Codex CLIs | not timed separately |
| Task image gate (milestone 4) | `hack/image-gate.sh [install\|checks ...]` | Apple Silicon Mac | not timed separately |
| Pinned dialing gate (milestone 5) | `hack/dial-gate.sh [install] [release] [checks]` | Apple Silicon Mac | about 11 min, with the `none` install |
| Proxy gate (milestone 5) | `hack/proxy-gate.sh [install\|release\|checks ...]` | Apple Silicon Mac, with internet for the task image build | about 13 min, with the `none` install |
| Go module cache gate (milestone 5) | `hack/gocache-gate.sh [install\|release\|checks ...]` | Apple Silicon Mac, with internet for the task image build | about 14 min, with the `none` install |
| Keys broker gate (milestone 5) | `hack/keys-gate.sh [install\|checks\|apply ...]` | Apple Silicon Mac, with `npm` and internet for the Claude Code and Codex CLIs | about 7 min for `checks` after the `none` install, and 6 min for `apply` |
| Git service gate (milestone 5) | `hack/git-gate.sh [install\|release\|checks ...]` | Apple Silicon Mac | about 6 min after the `none` install |
| Go module cache live tests | `go test -tags livegoproxy -count=1 -run '^TestLive' ./internal/proxy/gocache/` | Linux or macOS on a network that reaches `proxy.golang.org`, or the `gofacts` workflow | under 1 min |
| Fuzz tests | `hack/fuzz-all.sh [DURATION]` | macOS or Linux | 24 h by default |

The times come from one Apple Silicon Mac. The milestone 2 and 3 times come from runs with four VMs at once.

## Unit tests

Run them from the repository root:

```sh
go vet ./... && go test ./...
```

What they check:

| Package | Its tests check |
|---|---|
| `internal/seed` | The seed's input rules: what it accepts and what it refuses. Key lines whose data sshd refuses are refused too. The rendered seed for every mode and boot type. The seed's shell pieces, run under `dash` with fake tools: the disk guard, the GRUB script `09_agentbox`, the commit deadline, driver detection, the kernel swap, and firstboot, which leaves a pending `os apply` trial to the health timer. What GRUB boots from `09_agentbox`'s lines, modelled under `dash`: an empty `saved_entry`, or one that names no entry, boots the committed entry. The seeds for all three modes and both boot types pass `hack/verify-seed.py`. |
| `internal/recovery` | Recovery key generation: it refuses an output directory that another user could change, syncs `recovery.key` and its directory entry before it creates `recovery.pub`, and leaves no file when a write or sync fails. Weak, malformed and over-16384-bit public keys are refused. Encryption and decryption round-trip, including through `openssl`. |
| `internal/rootd/gens` | Generation logic: numbering, GRUB entries and grubenv, kernel order, retention, the fstab rewrite, initrd checks, plan parsing and the plan hash. The initrd gate's mode comes from the open LUKS root, never from `/etc/crypttab`. A plan moves into its directory only under the `os` lock, so a plan of the same change keeps the first copy. A held `os` lock gives its own error, apart from any other lock failure. |
| `internal/fw` | The rendered ruleset, the table hash and the per-set comparisons that `fwcheck` makes, the refill script, the reserved-ports check, a wall-clock step between writes, and that each broker unit, once it exists, hides systemd-resolved. The ruleset loads in two transactions: the first holds the inbound rules and names no user, and each flushes only its own chain and sets. Every unit that runs as a non-root user has its own `/tmp` and `/var/tmp` in memory. |
| `internal/audit` | auditd: the hash chain, segment rotation and sealing, torn tails, clock steps, crashes at each seal step, disk-full mode, taint epochs and write rules, which producer may send each record, refused descriptor passing, the checks on denial records and audit classes, a task's read whose output taints it, tainted in the same commit as its intent record, `audit verify`, and the denial-record sender the proxy uses: one record per refusal a minute, repeats under its id and counted, at most 500 per task, then one flood count at the task's end. On Linux, the tests that need `chattr` skip unless they run with `CAP_LINUX_IMMUTABLE`. |
| `internal/rootd`, `internal/rootd/resolve`, `internal/rootd/quota`, `internal/rootd/nl` | rootd: audited egress edits, one at a time and matched on the parsed entry, the fixed port pairs and throttled denial records; the resolver's refusal rules (private, special-purpose and NAT64-wrapped answers, the route check), and its check of a proxy request against the lists of the task's own agent; the refill, which reads the lists under the resolver's lock, revokes every broker entry when a list fails to load, keeps an old answer while its broker's flow is up, caps each expiry at the element timeout after a reboot with the clock behind, writes only rows that changed, and tells a failed commit after nft from other errors; the quota limits and `btrfs qgroup show` parsing; the netlink messages for sets and conntrack. Task start and stop, the rule that an attach and a task of one agent exclude each other, the task block that survives a restart, and `rootd.db`'s mode and STRICT tables. A task's canary hash outlives the task: a later scan of its workspace counts the copy it left apart, so the next grant and task go ahead, and a real-shaped key beside it still refuses both. An acknowledgement covers the credential the scan found: a different token written later at the same file and line blocks the next task once a grant's scan has seen it, and the acknowledged one, put back, passes again. A grant's drop of the acknowledgements waits for a scan of the same workspace that is running, so a task's acknowledgement from before the grant can't outlast it. A scan whose result can't be saved or read still names what it found in the grant's refusal. At start, rootd deletes a snapshot that no row names, and keeps each one a row names. A removed agent leaves no allowlist, private module paths, remotes, open asks or repos to a new agent of its name, also when the git service is down at the removal; a grant for the keys broker or the git service runs no workspace scan. The alert queue: an alert ntfy refused survives a restart and goes out later, one that keeps failing doesn't hold back the rest, and the queue is bounded. GitHub reads: the task is tainted before the git service is asked, another agent's remote and a missing one are one miss, the hourly cap refuses before any audit record, GitHub's refusal reaches the task without its text, and a reply at its caps fits the 1 MiB that rootd reads. GitHub writes: for each one, another agent's remote and a missing one are one miss, and a commit counts only in the remote's own project; an approval is stale if its remote's URL, id or visibility changed since the ask; and a write GitHub refused gets that refusal again, with no new ask and none of GitHub's text. The brokers' credentials: rootd's unit and each unit that loads one keep memory pages out of a crash dump, and a stored one that no longer decrypts at rootd's start raises an alert that names the command to set it again, and is kept. |
| `internal/ops` | The operation registry: every operation's fields, the generated files in `gen/` and the startup check against them, the denial codes table and its append-only golden list, the denial constructor, the argument and audit-class checks, and the reply checks a task will run on denials. |
| `internal/gate`, `internal/ids` | agentboxd's task gate: per-task sockets, caller identity from the socket, schema checks and typed denials, and the in-task check on each rootd denial before the gate relays it. The `<kind>_<ULID>` ids. |
| `internal/task`, `internal/seccomp` | The task container's launch command, its generated CLI configs, the PAM line that skips motd for agent users and goes away with the motd lines, how the task's PID 1 retries the gate, and how it posts its result: cut to fit one gate line, with its newest denials, after the witness line that carries the result's SHA-256. The task seccomp profile: no unconditional `ioctl` rule, and every 16-bit command, with and without high bits set, gets `EOPNOTSUPP` for btrfs and is allowed otherwise. The upstream profile is pinned by its SHA-256. Only Unix, IPv4, IPv6 and routing netlink sockets and Unix socket pairs are allowed, compared on the low 32 bits. `clone` and `unshare` get `EPERM` for every namespace flag, `setns` gets `EPERM` and `clone3` gets `ENOSYS`. |
| `internal/sockets` | The socket inventory, the tmpfiles.d and `.socket` units generated from it, and `agentbox sockets check` against a live tree. |
| `internal/ntfy` | ntfy's `server.yml` and unit drop-in. The check that the unit runs as `_ntfy`, in the drop-in's file-system sandbox, and that the running process's uid is `_ntfy`. The alert topic, made once with 26 random characters, and an alert published to it over the Unix socket. The token file is kept only when it holds one token that ntfy lists. The setup password reaches ntfy in its environment, never on a command line or in an error. |
| `internal/rootd/accounts` | Agent accounts: the `ids` table never reuses an agent number, so no uid or sub-id range comes back. The sub-id lines and the systemd drop-ins it writes. A sub-id line that the shadow tools would read another way, or that reaches the agent and app uids, stops reconcile. The disk limit an `agent add` asks for is kept with its row. A uid that another user has stops the add before anything is chowned. A removal resets the failed state of the user manager it stops. |
| `internal/controlpaths` | The workspace control-path list: lockfiles such as `go.sum` and `package-lock.json` need no acknowledgement, and a planted `.mcp.json`, skill or git hook does. The reader of git config includes parses as git does, and agrees with `git` itself on each case where git is installed (also fuzzed). Only a git dir's own `config` and `config.worktree` are read, not a hook or a branch named `config`. |
| `internal/wsfs` | The workspace walker that every root-side reader of a workspace uses, each file that imports it found in the code: a read never leaves the tree, follows no link out of it and never blocks on a FIFO, also when the agent swaps a file for a link, a file for a FIFO or a dir for a link after the walk listed it. The one-name-at-a-time walk, for a seccomp filter that refuses `openat2`, refuses the same paths. |
| `internal/secrets` | The workspace credential scan: the pinned rules, which credentials work against which host (a GitHub token against `ghcr.io` too, a private key against any host), the walk through `internal/wsfs` with no git objects and a cap on each file, and the stop at 1000 hits, which marks the report incomplete. A match that is one of the task canaries the scan was given, by SHA-256, is counted apart and is no hit, and a real-shaped key beside it still is. Each hit carries the HMAC of its credential under the box's key: two tokens at one file and line differ. A credential in a file or dir name is a hit at line 1, and no hit's path, nor a failed walk's error, holds it. The scan's input takes the key and then only SHA-256 hex lines, at most 2^20. A fuzz test for the scanner. |
| `internal/image` | The task image check rootd runs before `podman load`: an archive whose index and manifest are the pinned ones but whose layers, config or layer digests differ, every malformed layout, each setting a podman image can use against the host, and a `WORKDIR` through a link in any layer. Fuzz tests for the archive and release checks. |
| `internal/taskenv`, `internal/taskrun`, `internal/rootd/witness` | The task environment: Go, npm and pip settings, `GOPRIVATE` patterns and the no-DNS `resolv.conf`. The task image's pins: its base by digest, apt by an archive snapshot, downloads with a time limit, and a checksum for its Go on each platform. The in-task forwarders: their retry, `503 BROKER_UNAVAILABLE`, nothing logged for a client that hangs up, and a broker's denial logged with the broker's remedy and cap. `agentbox why`. The isolation probe: a clean task passes, also with bonding's control file and switched-off tunnel devices, and each broken layer fails its own check. The witness FIFO, which rootd reads and caps at 64 KiB. |
| `internal/rootd/attach` | Interactive sessions: the output filter (also fuzzed), the token scan with its git objects, rotated tokens, entry names, symlink targets and large files, the task block, the control-path baseline with session-home's instruction files and what a git config includes, and the session-home checks that refuse a planted symlink. The session's container gets the proxy's and keys' sockets, the keys route and `agentbox attachrun` as its first process. In rootd: the session's sockets are registered with both brokers and listed for their restarts, then revoked when it ends, when a register fails, at rootd's start and at `attach rescan`. rootd's start also stops a session an earlier rootd left; once its unit cgroup is empty, it removes the session's `CODEX_HOME` and drops it as a writer, and the block stays. A session whose unit cgroup still has processes after its stop, or can't be read, stays a writer and keeps tasks blocked, whatever the stop returned: at rootd's start, at `attach rescan`, even with `--ack-restart`, and on Linux at the end of an attach whose `systemd-run` exited. On Linux, a whole attach through rootd with a stand-in session. |
| `internal/dial` | The dialer the brokers share: it asks rootd once for a request's host and port, dials only rootd's addresses, in order, within one 10 s budget, keeps the name in TLS and HTTP, and follows no redirect. A name rootd refuses dials nothing. Each failure's kind: a reset is `refused`, a spent budget `timeout`. A fuzz test for rootd's reply. |
| `internal/broker` | The per-task socket server that the keys broker and the git service run on: the caller's uid, task registration with its canary, a register after a restart, refused passed descriptors, and the admission caps on connections, head size and time and body pace, each refused with `CAP_REACHED`. A fuzz test for the body reader. |
| `internal/keys` | The keys broker: the closed request schemas and beta list for each endpoint, and recorded Claude Code and Codex sessions replayed against them; the key added outside the task, and the audit record before a request leaves; vendor `401` and `403`, `gzip` and other upstream replies turned into the broker's own errors; the reply scan for the key, also split across stream chunks; the canary in a request, as sent, decoded or folded across lines; the daily shares, the reservation and the bill at each model's own rates, with web search fees, a stream cut before its usage and a request that never left; the JSON, body and per-agent body caps; an attach session's socket, served as a task's, where a server tool taints the session; and the local model path, against a stand-in. Fuzz tests for the request check and the key matcher. |
| `internal/budgets` | `budgets.toml`: only known keys and whole numbers, each key in its own range, and each agent's daily share of the box's cap, recomputed from the active agents. |
| `internal/git` | The git service: the push hook's branch namespace, also for a branch name that ends in a Unicode space, daily cap, canary check, credential patterns and taint records, run by real git pushes, with the canary also in a commit message, a file name, an annotated tag and a branch name; chunked, `gzip`, delta and short pushes, and git's own refusal past the push cap; the read taint of a fetch and of a ref listing, and none for a fetch of a clean branch's new commit; the 404 floor for a missing or another agent's repo, 200 to 205 ms after the request for both; a commit looked up in its own project's repo only; GitHub calls with rootd's addresses and no lookup, a write whose outcome is unknown, and the reconcile that finds it by its marker, on a list page over 8 MiB too; a reply or a list item over 8 MiB, refused, never cut short; GitHub reads of only the issue or pull request and its lists, the newest pages first, cut to their caps as the reply encodes them, with the token replaced, a redirect as not found, and no read near the rate limit; `repo.merge`: auditd takes its taint before `main` moves, a refused taint fails the merge, and a tainted commit below the source or a tainted branch at it taints `main`; every git write synced to disk; and a removed agent's repos and their rows moved aside, so a new agent of its name fetches `NOT_FOUND_OR_NOT_OWNED`. Fuzz tests for a fetch's wants, the push hook's ref updates and the credential helper. |
| `internal/canary` | The task's canary: a minted value is shaped like an Anthropic API key, and the scan finds it raw, split across lines or quoted pieces, as base64 at any offset and as hex, also across write and chunk boundaries. A fuzz test for the scan. |
| `internal/proxy`, `internal/proxy/gocache`, `internal/taskrun/gomodfilter` | The proxy's refusals before rootd is asked, rootd's and the dialer's refusals, each refusal's bytes as its golden file has them, each refusal's denial record under the id its reply carries, the taint record before any tunnel byte, a client's half-close that still gets the upstream's answer, a tunnel that closes once its agent's list drops its host while another agent's tunnel to it stays, and the cache path for origin-form `/_cache/` requests only. The Go module cache and its in-task filter: the request grammar they share, taint before any cache byte, fills checked against a test checksum database, altered and corrupt files (a well-formed file with other content among them), a fill that follows no redirect and keeps no cookie, caps (also for misses at once), an audit record for each fill that fails, with its reason and a bound per task, eviction (before a fill's first byte, and with huge limits), purge and revoke, a checksum database stop that outlasts a restart, the start sweep (a store whose sweep fails is closed), and the store's directory modes under the proxy unit's umask. The filter's live checks, the one retry over HTTP/1.1 when HTTP/2 through the tunnel fails, and what it does when the gate call fails. Fuzz tests for the request parser, `.info` replies, hostile zips and checksum database replies, which also check that each failure gets the filter's or the cache's plain `404`. |
| `cmd/agentbox` | Flag parsing, help text, `os` arguments. `recovery decrypt` refuses an existing output file. With `--out -` it writes no file: the 48 digits alone into a pipe, and groups of 8 on a terminal. `recovery keygen` and `seed` print the same `recovery.pub` SHA-256. A rootd start refusal exits with the status that its unit never restarts. `secretscan --stdin` reads the box's key and the canary hashes from stdin first, and each hit then carries a MAC; without the flag it reads nothing there. On Linux, agentboxd, the proxy and the broker stand-in end their start before `READY=1` when rootd refuses or can't answer `task.list_live`. `audit send` and `gate call` refuse an argument with a newline inside it, and `goprivate set` needs `--patterns`. `os health` skips a run only while another `os` command holds the lock, and it alerts and repairs `grub.cfg` on the committed generation while a trial waits for its boot. |
| `hack/gate-dns` | The DNS test server that the rootd gate runs in the guest. |
| `install` | `install.sh` syncs to disk before it renames the release into place. It runs under `dash` with fake tools. |
| `hack/release` | Two builds of one release give the same bytes, and minisign verifies the signature. |
| `hack/ciskips`, `hack/image-fixtures`, `hack/proxy-gate/registry` | The CI skip check: a skip that `hack/testdata/ci-skips.txt` doesn't list fails. The image gate's planted images are each refused with the code the gate expects. The proxy gate's fake registry serves packages that match their checksums, and its log records no request of its own. |
| `hack` | The test harness itself. The QEMU command line is right even from a path with spaces, commas and glob characters. The ISO pin check, the UEFI firmware download with its fallback to the Ubuntu archive, and `remaster-iso.sh` work. The `dup-serial` disk check works on real qcow2 images. No `apply-gate.sh` check runs a value from the VM as code on the host. Go cache gate checks fail when what they check did not happen: the direct write past a store's limit, the hostile proxy check on a rerun, the Go facts as `go` behaves, a list that loses `proxy.golang.org`, `go test` over the tunnel, a fill that was not running at a kill or a stop, and an inotify watch that watched nothing. The proxy gate's IPv6 drop check fails with no IPv6 route, or when no drop counter moves. `powercut.sh boot` puts the VM disk back whether its checks pass or fail. The task secret scan expects exactly the mounts the task launch gives a task. On a fake task tree it finds each planted value raw, as hex and as base64 at each offset, in files and in a process's environment or command line. It skips its own list of values and never puts one on a command line. Every gate that runs a real agent CLI pins the same versions, and Claude Code's is 2.1.317 or later. |

There are 652 top-level tests and 66 fuzz tests. `hack/docs-lint.sh` counts them in the code and fails until this line matches.

Some tests need outside tools: `dash`, `sha256sum`, `xorriso`, `openssl`, `minisign`, `qemu-img` and `qemu-io`, `uv` (or `python3` with PyYAML), and the `agentbox-powercut` image in the podman machine.

- Most tests skip when their tool is missing. `TestVMInstallPin` and `TestRemasterISO` fail without `sha256sum`.
- If the `openssl` on your `PATH` is LibreSSL, as on a stock Mac, the test of the installer's `openssl` line skips.
- If the `CI` variable is not empty, two tests fail instead of skipping when a tool is missing:
  - `TestRenderedSeedsVerify`, the seed check. It needs `dash`, plus `uv` or `python3` with PyYAML.
  - `TestBuild`, the release build. It needs `minisign`.

To list the tests that skipped:

```sh
go test -count=1 -v ./... | grep -e '--- SKIP'
```

To check a seed you rendered yourself, pass its `user-data` file, not the directory:

```sh
uv run --with pyyaml python3 -I hack/verify-seed.py <seed-dir>/user-data
```

It parses the YAML, checks the autoinstall structure, and runs `dash -n` on every embedded script.

What unit tests do not prove: they never boot anything. They do not run the Ubuntu installer, apt, dracut, GRUB, LUKS or a TPM. Most of the shell code runs against fake tools. The gates test the real thing.

## Fuzz tests

Each parser has a Go fuzz test, for example for seed files, keys, apt and GRUB output, nftables JSON, audit records, rootd and gate requests, denials, socket names, the task image and more. In normal `go test` runs, each fuzz test runs only its seed inputs.

To fuzz one test, from the repository root:

```sh
go test -run='^$' -fuzz='^FuzzDeny$' -fuzztime=10m ./internal/ops
```

To fuzz every test at once:

```sh
hack/fuzz-all.sh -l          # list the fuzz tests
caffeinate -i hack/fuzz-all.sh 24h
```

- The script runs the fuzz tests at low priority, `FUZZ_JOBS` at a time, each for the full duration. A crash stops only that test; the rest still run. Then it writes `summary.txt` under `.fuzz/<start time>/`, or under `$OUT`, which must not hold an earlier run. It exits 1 if any test fails.
- `FUZZ_JOBS` defaults to what half the RAM holds, at most one per CPU. So 66 tests at 12 jobs take 6 times the duration: a 24 h run takes 6 days.
- Each `go test` process and each fuzz worker gets `GOMEMLIMIT=$FUZZ_MEM` (default `1GiB`). `FUZZ_PARALLEL` sets the workers per test (default 1).
- `FUZZ_ONLY` runs only the tests whose `<package> <test>` line, as `-l` prints it, matches this extended regular expression. Then `summary.txt` names the expression and lists only those tests.
- It records the commit the run started on, and each test's CPU seconds (`cpu_s`, the build included).
- Go keeps each test's corpus in `$(go env GOCACHE)/fuzz`, so the next run starts from it. `go clean -fuzzcache` deletes it.
- It fails, rather than listing nothing, if a package's tests don't build.
- A crash input lands in its package's `testdata/fuzz/<test>/`. Commit it with the fix, so it stays a regression test.
- On a Mac, `caffeinate -i` keeps the machine from idle sleep. Keep it on power with the lid open.

The `fuzz` workflow in CI runs every fuzz test every night, each in its own job. The jobs run in rounds of 9, and the rounds share the day. Each test fuzzes for 24 hours divided by the number of rounds, less 15 minutes, and at most 5 h 30 min. So 66 tests run in 8 rounds of 2 h 45 min, about 22 hours. When a new test adds a round, every test gets less time, and a run still fits in a day. The `targets` job's log shows the minutes. A manual run can set the minutes per test. A run that is still going when the next night starts makes that run wait, so two runs never hold runners at once. Each job runs `hack/fuzz-job.sh`. Its name is its test and package dir, such as `FuzzRequest (internal/rootd)`, because two packages can have fuzz tests of the same name. A crash fails that job. The job then runs the test once more on each new input, alone. Its log says whether the input failed again (a crash) or passed (a hang). Then it uploads the package's `testdata/fuzz/<test>/` as the artifact `crasher-<dir>-<test>`, with each `/` in the dir as `-`. Each job restores its test's corpus from the last run, and saves it at the end. Its log shows the corpus size at the start and the end, and the CPU seconds, even when the fuzz test fails.

### The 24 h gate

PLAN milestone row 4 asks for "24 h of fuzzing, no crash". It passes at a commit when both of these hold:

- Every test that `hack/fuzz-all.sh -l` lists has fuzzed for at least 24 CPU-hours (86400 CPU seconds) in total, over runs at that commit, with the corpus carried from each run to the next.
- No run at that commit crashed.

Runs that count are `hack/fuzz-all.sh` runs whose `summary.txt` names the commit, with no `-dirty` suffix, and nightly `fuzz` jobs at the commit. A nightly job runs 4 workers. At 64 to 72 tests, as now, each test gets 2 h 45 min, so a test that keeps them busy gets about 11 CPU-hours a night and needs three nights at one commit. Up to 90 tests, three nights give a busy test its 24 CPU-hours. A unit test fails CI before a 91st test would make it four. Six tests keep their workers busy only part of the time, so they get less: `FuzzHandle`, `FuzzZip`, `FuzzRequest` in `internal/rootd`, `FuzzCheckRelease`, `FuzzCheck` and `FuzzCheckParts` (Milestone 5 results). They need 3 to 8 nights at 64 to 72 tests, `FuzzHandle` the most. Each of the six writes files for each input, but that alone does not slow a test: `FuzzFindRoots` does too, and keeps its workers busy (issue #368). A local run with one worker per test adds about 1 CPU-hour per hour, so local runs at the same commit can make up the rest.

A job that fails with `context deadline exceeded` and writes no crash input is not a crash, and its CPU time counts. Go 1.26.11's fuzzer can end a run with that error when the fuzz time runs out (golang/go#75804). So `hack/fuzz-job.sh` passes such a job with a warning. A job that ends this way but wrote or logged a crash input fails, as a crash does (issue #337).

A worker hang (`fuzzing process hung or terminated unexpectedly`) fails its job and uploads its input, as a crash does. A fuzz worker exits when one call runs for over 10 seconds, and Go records the input it was on. Replayed alone, a hang's input passes, so the job's log tells a hang from a crash. Until its cause is found, a hang counts as a crash for the gate, and its CPU time does not count (issue #367).

No commit has met the gate yet.

## Before you run a gate

[Getting Started](Getting-Started.md) walks through the full setup. In short, you need:

1. An Apple Silicon Mac. The UEFI VM uses Apple's Hypervisor framework (HVF), which only macOS has.
2. The tools from [Getting Started, step 1](Getting-Started.md#step-1-install-the-tools), including `swtpm` and `podman`: `brew install go qemu xorriso minisign uv pkg-config swtpm podman`. You also need `git` and `make`. The Xcode Command Line Tools provide both.
3. A podman machine for `tpm2+tang` gates and power-cut replays: `podman machine init && podman machine start`.
4. The pinned Ubuntu Server 26.04.1 ISOs in `.vm/`, under their exact file names.
5. Internet access and a Mac that stays awake on AC power.
6. Free disk space. The UEFI or the BIOS VM alone needs about 12 GB in `.vm/`. Both ISOs and both VMs need about 18 GB. The VM disk is about 6 GB after an install. The `os.apply` gates can grow it past 7 GB. Power-cut runs need another 5-7 GB in `$TMPDIR`.

Download the ISOs from the repository root:

```sh
mkdir -p .vm
curl -fL -o .vm/ubuntu-26.04.1-live-server-arm64.iso \
  https://cdimage.ubuntu.com/releases/26.04.1/release/ubuntu-26.04.1-live-server-arm64.iso
curl -fL -o .vm/ubuntu-26.04.1-live-server-amd64.iso \
  https://releases.ubuntu.com/26.04.1/ubuntu-26.04.1-live-server-amd64.iso
```

- The UEFI gates use the arm64 ISO. The BIOS gates use the amd64 ISO.
- Every install checks the ISO against `hack/SHA256SUMS` first.
- Both download hosts drop a point release once the next one ships. Both ISOs then live under `https://old-releases.ubuntu.com/releases/26.04.1/`, with the same file names.
- The first arm64 install also downloads the pinned UEFI firmware into `.vm/fw`.
- The scripts also call `sha256sum`. Check that it is on your `PATH`: `command -v sha256sum`.

Keep these in mind:

- Gate VMs are throwaway test boxes. Gate seeds use the admin password `x`. Their recovery key and release-signing key live in `.vm/keys`. Never use any of them for a real box.
- Before it installs, a gate runs `hack/vm.sh reset`. That deletes this checkout's VM disk, UEFI vars and TPM state.
- The VM reaches the internet, and the Mac's `127.0.0.1` only on the Tang and release-serve ports. It can still reach your LAN and any Mac service that listens on a LAN address.
- Each VM gets 4 vCPUs and 4 GiB of RAM.
- `hack/apply-gate.sh` runs `caffeinate -i` to stop idle sleep. `hack/gate.sh` does not, so start it as `caffeinate -i hack/gate.sh none`. Closing the lid on battery still puts the Mac to sleep and freezes the VM.

## Install gate: `hack/gate.sh`

```sh
hack/gate.sh none         # arm64 UEFI VM, Secure Boot on, no disk encryption
hack/gate.sh tpm2         # LUKS2, unlocked by a software TPM
hack/gate.sh tpm2+tang    # TPM and Tang, then the Tang-down boots
hack/gate.sh tpm2 bios    # the amd64 legacy BIOS VM
```

The first argument is the encryption mode. The second picks the VM: `uefi` (the default) or `bios`.

One run goes like this:

1. **Prepare.** Build `bin/agentbox` and `bin/release-serve`. On the first run in a checkout, make throwaway keys in `.vm/keys` and an SSH key in `.vm/id_vm`.
2. **Make test releases.** `make release` builds the release under test and an older release with a valid signature. The gate then makes a tampered tarball and signs the release with another key. `bin/release-serve` serves them on `127.0.0.1:7600+ID`.
3. **Install.** Render a `--dev` seed, reset the VM, and install unattended. In `tpm2+tang` mode, start a test Tang container first.
4. **Check.** Run the checks as root in the VM over SSH. Reboot twice, and check after each boot.
5. **Finish.** In `tpm2+tang` mode, run the Tang-down boots below. Then power the VM off.

What the checks cover, in plain words:

- **Install.** `hack/vm.sh install` fails unless the installer booted from the zero-touch ISO's GRUB (except with `DIRECT_KERNEL=1`). The disk guard saw exactly one disk with the seed's serial.
- **Boot setup.** The box boots generation 1 through agentbox's own GRUB entries. `/boot` is generation 1's boot directory. GRUB's `saved_entry` and the `committed` file both name generation 1. `grub.cfg` has the fallback that boots the committed entry when `saved_entry` is empty or names no entry. The commit deadline is armed.
- **System.** The btrfs top level holds only `@*` subvolumes, with no nested subvolumes. zram swap is on. apt's daily timers, `nftables.service`, snapd, `lxd-installer`, `secureboot-db`, `grub2-common` and `grub-initrd-fallback` are masked. fwupd only refreshes metadata. `kdump-tools` is purged, and the kernel command line has no `crashkernel=`. Every kernel's initrd holds btrfs, the disk driver and the watchdog driver.
- **Unattended reboots.** The emergency shell is set to reboot on its own. PID 1 drives a watchdog with a 60 s timeout. (The install gate only reads the grubenv fallback and the emergency setting. The `breaks` scenario of `hack/apply-gate.sh` boots an emptied grubenv and the emergency shell for real. No gate boots a `saved_entry` that names no entry yet (#417): only the unit model covers that case.)
- **Logs and secrets.** The installer logs persist. The test password hash appears nowhere under `/var/log`. The installer's copy of the seed is gone. The seed refuses every other user and group name on the box as `--admin`.
- **Encrypted modes.** Root is on LUKS2, unlocked by clevis in the initramfs. `recovery.bin` exists, and the installer's key file was shredded. On the Mac, the gate decrypts `recovery.bin` with the test recovery key, through `recovery decrypt --out -`. The key is 48 digits with no newline, and it opens LUKS. The key appears in no file under `/var/log`, `/etc`, `/bootpart` or `/boot`. In `tpm2+tang` mode, the clevis binding names both the TPM and this VM's Tang.
- **Release and firstboot.** Firstboot refuses a tampered tarball, an older release with a valid signature, and a signature by another key. Each time it installs nothing. Then it installs the good release during a real boot. Reconcile runs. Every release unit with an `[Install]` section, and ntfy, is active in that same boot, and the input chain is loaded. A seed with no `--ssh-from` leaves no `ssh-from` file, and the input chain takes SSH from the private LAN ranges and link-local only, not `100.64.0.0/10`. Firstboot started the firewall and the health timer before reconcile. The health timer's first run comes a minute later and sees the boot finished. `install.sh` switches the `current` and `previous` links by rename, reruns cleanly, and refuses changed content. Firstboot does not run again. No unit failed, and nothing rewrote grubenv during the boot. Neither boot has an ordering cycle, and on the next boot the firewall is up before `network-pre.target`.
- **VM network.** The VM reaches release-serve at `10.0.2.2`. A probe on the Mac's `127.0.0.1` and `::1`, on a port with no forward, gets no TCP connection or UDP datagram from the VM. That includes frames that root in the VM writes by hand to `127.0.0.1`, `0.0.0.0`, `::1`, `::` and `::ffff:127.0.0.1`. The probe must still answer the Mac afterwards.
- **Boot mode.** UEFI: `mokutil` reports Secure Boot on (or off, with `SECUREBOOT=0`), and shim's `is-not-revoked` check passes for every installed kernel. BIOS: the box booted with no EFI.

### Tang-down boots (`tpm2+tang` only)

After the normal checks, the gate stops Tang and boots three more times:

1. Tang is down and nobody types anything. clevis cannot unlock. The LUKS prompt times out, dracut retries, and the box reboots. The gate checks that at least 300 s passed between the prompt and the reboot. At the time of writing it took about 490 s.
2. At the next prompt, the gate types the recovery key on the serial console. The disk unlocks. The key does not appear in the serial log.
3. The gate reboots and starts Tang again while the prompt waits. clevis unlocks with no input and no extra reboot.

[Encryption and Recovery](Encryption-and-Recovery.md) explains the modes and the recovery key.

### Pass or fail

- The gate passes only if no line starts with `FAIL` and every check block finished. Then it prints `gate <tag>: all checks passed` and exits 0. Otherwise it exits non-zero: 1 when a check fails, 2 on a wrong argument. When any other step fails, the gate exits with that step's status.
- The results go to `.vm/gate-<tag>.txt`. The tag is the mode, with `-bios` added on BIOS: `gate-none.txt`, `gate-tpm2-bios.txt`, `gate-tpm2+tang.txt`, `gate-dup-serial.txt`.
- Trust the exit status. If a run stops before its first check, for example in the install, the results file from an earlier run stays in place.

### Published release: `RELEASE_TAG`

```sh
git checkout v<ver>
RELEASE_TAG=v<ver> hack/gate.sh none bios
```

This installs a published release from GitHub by the real path. Run it in a checkout of that tag, so the seed, the checks and the release come from one commit. The gate:

1. Downloads the release's `BUILDINFO`, `SHA256SUMS`, tarball and `.minisig` from GitHub over HTTPS. It stops unless `BUILDINFO` names the tag's commit, the tarball matches `SHA256SUMS`, and the signature verifies with `keys/release-minisign.pub`.
2. Renders a seed without `--dev`: the release's GitHub URL, `keys/release-minisign.pub` and a SHA-256 of zeros. Firstboot downloads the release and must refuse it, with nothing installed.
3. Gives firstboot the right SHA-256 and another key. Firstboot must refuse the release again, with nothing installed.
4. Checks the checkout. Unless it is the tag's commit, with no change outside `hack/` (untracked files included), the gate powers the VM off and exits 1 with `the refusals passed; installing <tag> needs a checkout of it`. That is how a run from `main` ends: it tests the refusals, but never installs a release from another commit.
5. Gives firstboot the SHA-256 from `SHA256SUMS` and `keys/release-minisign.pub`, reboots, and runs the normal install checks.

It skips the two checks that need `release-serve`: the `install.sh` link switch and the loopback probe. The normal install gate runs both. The `release-gate` workflow runs this gate every week on the latest release, in the amd64 VM.

### Disk guard gate: `hack/gate.sh dup-serial`

```sh
hack/gate.sh dup-serial
```

This gate attaches two NVMe disks with the same serial and starts an install. The install must stop before it writes any disk. The gate checks two things:

- `.vm/install.log` shows the guard's refusal: `agentbox: --disk-serial ... matched 2 disks, need exactly 1`.
- `qemu-img map` shows that the VM wrote neither disk.

It runs on the UEFI VM only and prints three check lines.

### What the install gates prove

In the VM you ran, they prove:

- An unattended install from the zero-touch ISO completes, booted through the firmware as on real hardware.
- The boot setup that fallback depends on is in place.
- Firstboot refuses three kinds of bad release and installs nothing. Then it installs a good one.
- The encrypted modes unlock with no input, and the recovery key opens LUKS.
- The test password hash is not in the logs, and the LUKS key is in no file the gate searches.

### What they do not prove

- **Real hardware.** The firmware, disks and network card are QEMU's. The TPM is `swtpm`, a software TPM. [Installing on Real Hardware](Installing-on-Real-Hardware.md) covers the first real run, which has not happened yet.
- **amd64 UEFI.** The UEFI VM is arm64, and the amd64 VM boots legacy BIOS only. No amd64 UEFI install has run anywhere.
- **A release host of your own.** The normal install gates use `--dev`, which accepts a plain-http URL on the Mac. Firstboot still checks the SHA-256 pin and the signature. The release gate downloads over HTTPS from GitHub only, and has not yet installed a release that way.
- **A real Tang server.** The gate's Tang is a container on the Mac's loopback.
- **The install's other stops.** No gate makes the Ubuntu archive unreachable or removes the TPM. Unit tests only check that the rendered seed contains those checks.
- **A long-running box.** A gate runs a fresh box for minutes or hours.

## Secure Boot and BIOS legs

The gate's `uefi` or `bios` argument sets the seed's `--boot` flag, and that picks the VM.

| | UEFI leg (default) | BIOS leg |
|---|---|---|
| Machine | arm64 `virt` under HVF | amd64 `q35` |
| Firmware | Ubuntu's AAVMF, pinned in `hack/SHA256SUMS`, with Microsoft's keys enrolled | SeaBIOS, QEMU's own |
| Disk | NVMe | SATA |
| Watchdog | `softdog` (the VM has no watchdog device) | `i6300esb` |
| Speed | hardware virtualization | KVM on Linux (CI, `none` and `tpm2`, every push to main). Software emulation (TCG) on a Mac, about five times slower. |
| Extra checks | Secure Boot on, per `mokutil`. shim's revocation check passes for every installed kernel. | The box booted with no EFI. |

The **Secure Boot leg** proves:

- On arm64 with Microsoft's keys enrolled, the installer boots through shim and GRUB.
- The installed box boots with Secure Boot on, and shim accepts every installed kernel.
- With `SECUREBOOT=0`, the box also boots with no Secure Boot keys enrolled.

It does not prove Secure Boot on amd64, or on firmware with other keys. agentbox uses no TPM PCR policy, so no gate tests one.

This variant boots the installer's kernel directly instead of through the firmware. On UEFI it needs Secure Boot off:

```sh
DIRECT_KERNEL=1 SECUREBOOT=0 hack/gate.sh none
```

The **BIOS leg** proves the amd64 install and boot with legacy BIOS GRUB, and every install check with it. `hack/apply-gate.sh <mode> bios` runs the `os.apply` gates on it too.

It does not prove amd64 UEFI or real BIOS hardware. `tpm2+tang` on BIOS is allowed, but it has not run.

## `os.apply` gates: `hack/apply-gate.sh`

These gates test OS generations: `os plan`, `os apply`, the trial boot, the health commit and the fallback. [Generations and Updates](Generations-and-Updates.md) explains how they work.

```sh
hack/apply-gate.sh tpm2                                    # all five scenarios, arm64 UEFI
hack/apply-gate.sh none install setup breaks               # only these scenarios, in this order
hack/apply-gate.sh tpm2 bios install setup cycles breaks   # on the amd64 BIOS VM
hack/apply-gate.sh tpm2+tang install setup proposed        # dracut's pending update (issue #111)
```

The first argument is the encryption mode. `uefi` or `bios` may come next. Then come the scenarios, which run in the order given. With no scenarios, it runs these five: `install setup cycles breaks cuts`. `proposed` runs only when you name it.

| Scenario | What it does |
|---|---|
| `install` | Runs the install gate (`hack/gate.sh`) for the same mode and VM. Copies its check lines. |
| `setup` | Sets the commit deadline to `DEADLINE` seconds for later boots. Then checks the boot mode and what firstboot left: the release, the health timer, the committed generation, the armed deadline. |
| `cycles` | Three real applies. Generation 2 removes the newest kernel. Generation 3 brings it back with systemd upgraded, and its initrd is built inside the offline container. Generation 4 prunes generation 1. Once Linux has freed it, health has rootd check the disk quota counts, and a writer in a test quota group gets `EDQUOT` at its limit right away. Then the current generation cold-boots, the previous one boots once, and the deadline returns the box to current. Health prints its alert at each run on the previous generation, and sends it to ntfy once. |
| `breaks` | A build that the initrd gate must refuse, six broken trials and an emptied grubenv (list below). Each trial must fall back with no console input. |
| `cuts` | Power cuts during an apply, a split grubenv, a failed `next_entry` write, then one apply replayed write by write (list below). Needs the podman machine. |
| `proposed` | dracut's pending update from Ubuntu's `resolute-proposed` pocket, which puts busybox in the initrd in place of coreutils (list below). Two real applies and their trial boots, and in `tpm2+tang` one boot with Tang down. |

Every `os plan` in these gates also checks that apt ran none of the box's update hooks.

Before `cycles` upgrades systemd, the gate moves every installed systemd binary one archive version back, in place. That is a test fixture, so that the gate has a real upgrade to apply. `os apply` itself never downgrades.

The `breaks` scenario first has the build itself make a bad initrd. A dracut setting in the running generation, which the build copies, leaves clevis out (btrfs, in `none` mode). A kernel reinstall then rebuilds the initrd in the offline container. The running `/etc/crypttab` separates the `croot` fields with a tab, which crypttab allows. The initrd gate must refuse the build. `os apply` must fail, name the missing files and alert once. It must leave no subvolume, boot directory, `grub.cfg` entry, `next_entry` or pending trial.

Then it builds each trial with `os apply`, and breaks it:

1. **GRUB.** The trial's kernel is deleted. GRUB boots the committed entry in the same boot. Health then drops the broken entry from `grub.cfg`. Next, `os apply` must refuse to prune a generation that a kept fstab still binds, and delete nothing.
2. **initrd.** clevis is removed from the trial's initrd (btrfs, in `none` mode). The boot fails in the initramfs, and the box reboots.
3. **fstab, wrong `/boot`.** The trial's `/boot` points at the parent generation's boot directory. The boot succeeds, health refuses it, and the commit deadline falls back.
4. **fstab, missing `/boot` device.** Emergency mode reboots after 120 s.
5. **A unit that blocks boot forever.** Health does not commit, and the commit deadline falls back.
6. **GRUB settings.** A file in the trial's `/etc/default/grub.d` adds a kernel argument. The trial boots without it, with the running generation's settings. Health must refuse to commit it at each run and alert ntfy once. `grub.cfg` must never get the argument, and the commit deadline falls back.

Each failed trial must be recorded as failed. Then a clean apply commits. An emptied grubenv must boot the committed entry, not entry 0. `os mark-last-good` must restore `saved_entry`.

The `cuts` scenario runs these steps:

1. A QMP reset (`hack/vm.sh cut`) at five points during `os apply`, plus one right after it returns. The five points are the clone, 3 s into the offline `apt-get install`, the initrd gate, `update-grub`, and the one-time boot setup.
2. A cut before the apply returns must leave the committed generation booting. A cut after it returns boots the complete trial, and health commits it. After every cut, `grub.cfg` passes `grub-script-check`, and grubenv names the committed entry.
3. A grubenv split between what GRUB reads and what Linux reads. Health must put back `saved_entry`, clear `next_entry`, and mark the trial failed. A `next_entry` write that fails after its rename must leave the trial pending, for one try at the next boot.
4. A clean apply commits and removes every interrupted build. At most three generations remain.
5. One more apply runs under `hack/powercut.sh log`. Then `hack/powercut.sh grub` checks GRUB's view of `/bootpart` after every write, and `hack/powercut.sh boot` boots each split it finds.

At the one-time boot point, the gate holds the `next_entry` write back. The cut then lands with the trial recorded but `next_entry` not yet written. Health must mark that trial failed.

The `proposed` scenario tests dracut's pending update before Ubuntu releases it (issue #111). It adds the `resolute-proposed` pocket, where Ubuntu holds updates under test, to the running generation. It takes the pocket from the archive the seed uses: `ports.ubuntu.com` on arm64, `archive.ubuntu.com` on amd64. An apt pin blocks the whole pocket except `dracut`, `dracut-core`, `dracut-install`, `dracut-network` and `busybox-initramfs`. Then it runs these steps:

1. A plan upgrades each installed dracut package and `busybox-initramfs` to the newest version the pin leaves. It must take nothing else from the pocket.
2. The build's new dracut rebuilds the newest kernel's initrd. The trial boots and commits. It must run the planned versions. Its initrd must hold busybox, with `cat` linked to it. LUKS must unlock by clevis from that initrd.
3. A second apply from that generation reinstalls the kernel. The new dracut builds the initrd there, and the initrd gate reads it with the new `lsinitrd`. That trial must boot, commit and unlock the same way.
4. In `tpm2+tang` mode, the box then boots once with Tang down. clevis cannot unlock, so the box must reboot once the LUKS prompt times out. Tang comes back while the next prompt waits, and clevis must unlock with no input.

The pocket and the pin stay in the generations the scenario builds. The scenario tests whatever the pocket holds on the day it runs, so rerun it when the pocket gets a new dracut.

Details:

- `DEADLINE` (default `300`) is the commit deadline for the gate, in seconds. A real box uses 900 s.
- The scenarios after `install` use the VM that a gate installed in this checkout. On a fresh checkout, start with `install`.
- On a used box, `cycles` makes higher generation numbers and prunes the oldest generation.
- Results go to `.vm/apply-gate-<tag>.txt`: timestamped `PASS` and `FAIL` lines, a `==` header per scenario, and `fails=N` at the end. Command output goes to `.vm/apply-gate-<tag>.log`. At the end, the log also gets the health and deadline journal of every boot.
- The results file starts fresh only when the first scenario is `install`. Otherwise the gate adds its lines to the old file.
- A step that cannot go on logs an `ABORT` line and exits 1. The gate exits 0 only with `fails=0`.
- The results file also records how long each fallback took, in lines like `back on <entry> after <N> s`.

### What the `os.apply` gates prove

- The whole `os.apply` path works on an installed Ubuntu box: plan, offline build, initrd gate, one-time boot, health commit, retention.
- A kernel and systemd change commits. Its initrd is built inside the offline container, and LUKS unlocks from it.
- The initrd gate refuses a build whose own initrd lacks clevis, or btrfs in `none` mode, before any reboot.
- Each injected break falls back to the committed generation with no console input. The failed trial is recorded.
- A power cut at any of these six moments leaves a box that boots the committed generation, or the complete trial: five points during `os apply`, plus one right after it returns.
- In the logged apply, every write to `/bootpart` left GRUB a bootable entry.
- dracut's pending update, which puts busybox in the initrd, builds initrds that boot and unlock LUKS by clevis in `tpm2` and `tpm2+tang` mode. The initrd gate reads them with dracut's old and new `lsinitrd`. With Tang down, the box still reboots once the LUKS prompt times out, and unlocks once Tang is back.

### What they do not prove

- **Other failures.** The breaks are faults the gate injects. A real broken update can fail in other ways.
- **Hostile packages.** Fallback covers crashes, not hostile code. A signed but malicious package in an approved plan runs as root at the trial boot. [Security Model](Security-Model.md) lists this as an accepted risk.
- **Boot-chain updates.** Updates to the shared boot chain are not A/B, and no gate covers them.
- **The watchdog firing.** The gates check that PID 1 arms the watchdog. No gate hangs the kernel to make it fire.
- **Lost write caches.** `hack/vm.sh cut` keeps every write QEMU already handed to the Mac. `hack/powercut.sh` covers flush points (next section).
- **Coverage at the time of writing.** The `cuts` scenario has run in `tpm2` mode only. The initrd gate's refusal of a bad build has run in the encrypted modes only. On amd64, `os.apply` has one passing BIOS run, made on a fix branch before it merged.
- **Later dracut updates.** The `proposed` scenario proves only the versions the pocket held on the day it ran. It has run on arm64 UEFI only, in `tpm2` and `tpm2+tang` mode.

## Power-cut testing

Two tools model a power cut.

**`hack/vm.sh cut`** sends QMP `system_reset` to the running VM. It keeps every write that QEMU already handed to the Mac. So it models only a disk with no volatile write cache. The `cuts` scenario uses it.

**`hack/powercut.sh`** models a disk whose write cache loses everything not yet flushed:

- QEMU's `blklogwrites` driver logs every write and flush the VM sends to its disk.
- xfstests' `replay-log` tool rebuilds the disk as it was after any log entry.
- The disk at a flush is what such a power cut leaves behind.

Replays run as root in the `agentbox-powercut` container, in the podman machine, through its `podman-machine-default-root` connection. The script builds the image on first use. That build needs network access. The base disk and the log live in `$TMPDIR/agentbox-powercut-<ID>`. In the podman machine, replayed file systems are opened read-only and never mounted.

| Command | What it does |
|---|---|
| `hack/powercut.sh log <vm.sh command> [args]` | Runs `hack/vm.sh <command>` (`boot` or `install`) with every disk write and flush logged. The disk as it was before the run is the replay base. |
| `hack/powercut.sh writes [rounds]` | In the running VM: fsynced atomic replaces and appends on btrfs and ext4, then the design's grubenv replace (copy, edit, sync, rename). Default 50 rounds. Runs once per disk. |
| `hack/powercut.sh marks` | Prints the log's entry count and the entry number of every flush. |
| `hack/powercut.sh check [from [to [every]]]` | Runs `btrfs check --readonly` on the disk at every flush in the range. Default: the whole log. With `every`, it checks the first flush and every `every`-th one after it. |
| `hack/powercut.sh boot <entry>...` | Boots the disk as it was after each entry. The VM must be off. |
| `hack/powercut.sh grub [from [to]]` | After every entry that writes `/bootpart`, reads it as GRUB does, with no ext4 journal replay. The entry GRUB boots must exist, with its kernel and initrd. Then lists the splits. |

GRUB does not replay the ext4 journal. A **split** is a point where GRUB reads a different `next_entry` or `saved_entry` than Linux reads after replay.

Each `boot` checks that the replayed disk:

- boots the entry GRUB picks, with `/boot` set to that generation's boot directory;
- has no btrfs or ext4 errors in the kernel log, and no failed units;
- settles on the committed entry once health has handled any trial the cut left, with `saved_entry` naming it and no `next_entry` set;
- holds consistent `writes` test files: no finished write is missing while a later one is present.

A fidelity run on a `none` box:

```sh
hack/gate.sh none
hack/powercut.sh log boot > .vm/logged-boot.txt 2>&1 &
until hack/vm.sh ssh true 2>/dev/null; do sleep 5; done
hack/powercut.sh writes 100
pkill -9 -F .vm/qemu.pid -f qemu-system
wait
hack/powercut.sh marks > .vm/marks.txt
hack/powercut.sh check
hack/powercut.sh boot $(awk '$1 == "flush" { f[++n] = $2 } END { print f[int(n/4)], f[int(n/2)], f[int(3*n/4)], f[n] }' .vm/marks.txt)
```

1. `gate.sh none` installs a fresh box with plain btrfs and powers it off.
2. `log boot` boots it with every disk write logged. Wait until SSH answers.
3. `writes 100` runs 100 rounds of test writes.
4. `pkill -9` stops QEMU at once. The log ends there.
5. `check` runs `btrfs check --readonly` at every flush.
6. The last line boots the disk at a quarter, half and three quarters of the flushes, and at the last flush.

In each such run so far, `check` tested 1026 flushes with 0 failures, and all four replayed disks booted clean.

What `hack/powercut.sh` does not model:

- Writes since the last flush that land out of order, or only in part. A replay is always a prefix of the log, in QEMU's order.
- Torn sectors.
- Disks that ignore flushes.
- Discards. QEMU drops them before the log.
- UEFI variables and TPM state. They keep their contents from the end of the run.
- `check` reads plain btrfs only, so it needs a `none` box. ext4, the ESP, the btrfs log tree and data checksums are left to `boot`.

QEMU 11.1's NVMe controller drops the FUA bit. So a FUA write counts as durable only at the next flush.

## Milestone 2 gates

Each milestone 2 gate script starts with `install`: `hack/gate.sh none`, which installs a fresh `none`-mode box on arm64 UEFI, Secure Boot on, and lets firstboot install this checkout's release by the real path (`make release`, `install.sh`, `systemd/`). The later steps run as root on that box. Each script writes `PASS` and `FAIL` lines to `.vm/<name>.txt`, command output to `.vm/<name>.log`, and exits 1 on any `FAIL`.

```sh
caffeinate -i hack/fw-gate.sh
caffeinate -i hack/audit-gate.sh
caffeinate -i hack/rootd-gate.sh
caffeinate -i hack/quota-ntfy-gate.sh
```

The firewall, rootd and quota gates enable `agentbox-agent-stub.service`, a stand-in for an agent unit. It `Requires=` the firewall and runs `fwcheck` before it starts, as every agent unit will.

### What the milestone 2 gates prove

| Suite | Script | What it proves |
|---|---|---|
| `w3-firewall` | `hack/fw-gate.sh` | The firewall loads at boot, with no log statement (drops are silent). Each of 9 alterations (a rule added or deleted, a static element removed, an element rootd never recorded, ntfy under another uid, the reserved-ports sysctl, `nftables.service` unmasked) keeps the stand-in from starting, and a firewall restart repairs it. A load that fails on an extra hooked chain stops rootd, auditd, agentboxd and ntfy; once the chain is gone, `fwcheck --repair` restarts the failed firewall and starts all four. With reconcile failing, a firewall restart still loads a deleted table, input chain included, while rootd, auditd, agentboxd and ntfy stay down. With a service user gone from `/etc/passwd`, a firewall restart on a deleted table fails, yet loads the input chain and the SSH prefixes as before. With the user back, `fwcheck --repair` loads the rest and starts those four units. A table made in the order an older release's single transaction made it passes `fw load`'s hash check. Every release unit that runs as a non-root user keeps `/tmp` and `/var/tmp` in memory, not on the disk. Reload, restart, `fw load` and reboot keep the sets, and element expiry keeps running. 200 root connections to `127.0.0.1:43100` succeed; other users, other reserved ports and `[::1]` get a reset. A broker uid reaches only its own set; a confined uid reaches nothing. The git service's user reaches a network-namespace peer's public-looking address through its IPv4 and IPv6 sets with no drop counted, and is dropped and counted at an address in neither. With the keys broker and the git service both allowed to one address, removing the keys entry cuts only the keys connections to it: the git service's and root's keep working. After `nft flush ruleset`, the health timer's `fwcheck` restores the table within 60 s and sends one ntfy alert with fixed text. After a reboot, the firewall was up before `network-pre.target` and `systemd-networkd`. Inbound, with network-namespace peers standing in for a LAN host and a tailnet peer: a listener on `0.0.0.0:11434` is unreachable from the LAN, SSH works only from the seed's `--ssh-from` prefixes (IPv4 and IPv6), Tailscale's UDP 41641 arrives, the `tailscale0` peer reaches everything, and an enabled `ufw` that allows 11434 opens nothing. The input chain's policy set to accept, a rule added to it, the chain deleted, or an SSH prefix added each keep the stand-in from starting. |
| `w3-auditd` | `hack/audit-gate.sh` | Socket owners, modes and `SO_PEERCRED`. auditd stopped or hung means the test producer's effect never runs. The taint write rules hold from every producer socket: a clear works only as a rootd admin `taint.clear`, and the row stays with its epoch moved on. `taint.get` names `task` or `session` for each writer. On a full disk, auditd refuses every record except rootd's admin records. A broker's record and a non-admin rootd operation are refused. The gate sends `taint.clear` and `agent.remove` INTENT and RESULT records by hand: auditd still acknowledges them, and the clear applies in its ledger. rootd's own `taint.clear` is designed (milestone 8). A torn tail, a backward clock step across UTC midnight, and SIGKILL at each seal step in auditd and rootd don't stop acknowledgements. A reboot rotates the log, and its shutdown stops rootd before auditd. `agentbox audit verify` passes after each. |
| `w3-rootd` | `hack/rootd-gate.sh` | rootd's units, sandbox, sockets and `SO_PEERCRED` checks, and that it refuses passed file descriptors. rootd refuses to start while `agentbox-approve` is in `agentbox-admin`: the start fails at once, and systemd does not restart it. The resolver refuses private, special-purpose, NAT64-wrapped, own, on-link and off-interface answers. It also refuses an address under a NAT64 prefix that only a router advertisement announces, when the address wraps a private IPv4 address. While systemd-networkd runs a link without agentbox's drop-in that records those prefixes, it refuses every name. A broker reaches only what rootd resolved. `READY=1` comes only after the sets match `rootd.db`; timer, notify and reboot refills work. A keys-like flow survives its element's expiry and is cut when its entry is removed. Audit segments are created and sealed. |
| `w3-quota-ntfy` | `hack/quota-ntfy-gate.sh` | Quotas in full qgroup mode. `2/0` covers every store agents can fill, and its limit leaves max(10%, 4 GiB) free; control state and generations are outside it; the content store has its cap; reconcile is idempotent. 1 GiB written outside `2/0` lowers its limit by 1 GiB at the next reconcile, and rootd's next check gives it back once removed. A writer at its `1/N` limit, or one that fills `2/0`, gets `EDQUOT` while system state keeps writing. ntfy runs as `_ntfy` from the packaged unit, with only its Unix socket (no TCP or UDP listener), topic ACLs, and egress only to the `ntfy.sh` answers rootd checked. At boot ntfy starts after rootd is ready, and its `fwcheck` passes the first time. With ntfy under another user, or an element rootd didn't add, `fwcheck` fails and the stand-in can't start. With ntfy stopped, the alert from a firewall repair waits in rootd's queue, through the rootd restart the repair makes, and reaches ntfy once ntfy is back. After 8 rootd restarts in a row, the first 6 within 10 seconds, ntfy is still up, and an alert put in rootd's queue after them reaches it. ntfy's own state has a 256 MiB limit outside `2/0`, and `_ntfy` filling it gets `EDQUOT`. In ntfy's mount namespace, `_ntfy` can't write the pool outside its own directories, and `/tmp` and `/var/tmp` are private, in memory. With the unit changed to `PrivateTmp=yes`, `fwcheck` fails, and neither ntfy nor the stand-in starts. Alerts go to a topic with 26 random characters, root-only beside the token, and reconcile keeps both. A token file that holds more than the token gets a new token. A publish reaches `ntfy.sh` as ntfy's own poll request, with the message ID and not the text, on a stream the gate opened first. If the box can't open that stream, the check logs `ENV` and the gate exits 3: rerun it when `ntfy.sh` answers. |

### What they do not prove

- They ran in `none` mode only, on arm64 UEFI and, in CI, on amd64 BIOS. `tpm2` and `tpm2+tang` were not run for them. The milestone 2 code does not touch unlock or boot.
- No broker exists yet. The gates write the answers a broker would get, or use a stand-in uid. Hiding systemd-resolved's Unix interfaces from the broker users waits for the broker units.
- The resolver's `unavailable` reason, for a systemd-resolved that is down, has no gate check.
- The QEMU VM reaches the internet through slirp. The rootd flow check needs a public HTTP server (`FLOW=host:port`, default `example.com:80`).

## Milestone 3 gates

Each milestone 3 gate script also starts with `install`: `hack/gate.sh none`, so the release's units and generated files reach the box by the real path. The later steps run as root on that box. Each script writes `PASS` and `FAIL` lines to `.vm/<name>.txt`, command output to `.vm/<name>.log`, and exits 1 on any `FAIL`.

```sh
caffeinate -i hack/registry-gate.sh
caffeinate -i hack/agentboxd-gate.sh
caffeinate -i hack/sockets-gate.sh
```

### What the milestone 3 gates prove

| Suite | Script | What it proves |
|---|---|---|
| `w4-registry` | `hack/registry-gate.sh` | rootd starts on the release's `gen/` files and logs the match. One byte added to `gen/cedar.schema`, a renamed MCP tool, an extra operation in the JSON schemas, a deleted `gen/ops.schema.json` and an extra file in `gen/` each stop rootd from starting, and the journal names the mismatch. Each time the start fails at once, and systemd leaves rootd failed instead of restarting it. With the files restored, rootd starts again. |
| `w4-agentboxd` | `hack/agentboxd-gate.sh` | agentboxd runs with no network and Unix sockets only. A task's gate socket works for its agent's uid only. A valid request runs as INTENT (body hashed), acknowledgement, effect and RESULT, with the task and agent taken from the socket. A request that fails its schema, forges its caller or names an operation no agent may call gets a typed denial, and no INTENT and no effect. An unhashed body, a secret and an unhashed `gh.*` body are each refused by auditd, and nothing runs. No refused value is in the audit directory. Revoking a task removes its socket. A ninth connection to a task's gate socket gets `CAP_REACHED{connections}` at once, and another task's socket still answers. The chain verifies. |
| `w4-sockets` | `hack/sockets-gate.sh` | The installed box matches the socket inventory in `internal/sockets`, before and after a reboot. The installed tmpfiles.d is the generated one. A socket with the wrong mode or owner, a directory with the wrong mode, a per-task directory without setgid and a stray file are each reported, and the box matches again once they are undone. |

### What they do not prove

- They ran in `none` mode only, on arm64 UEFI and, in CI, on amd64 BIOS. The milestone 3 code does not touch unlock or boot.
- No real operation runs behind the gate yet. The agentboxd gate uses a test effect in rootd for `file.write`.
- The agentboxd gate registers its test task by hand. The milestone 4 tasks gate covers the real task start.
- The fuzz tests have not had their 24-hour run yet.

## Milestone 4 gates

Each milestone 4 gate script starts with `install`: `hack/gate.sh none`, so podman, the units, the seccomp profile and the PAM line reach the box by the real path. The later steps run as root on that box. Each script writes `PASS` and `FAIL` lines to `.vm/<name>.txt`, command output to `.vm/<name>.log`, and exits 1 on any `FAIL`.

```sh
caffeinate -i hack/accounts-gate.sh
caffeinate -i hack/tasks-gate.sh
caffeinate -i hack/attach-gate.sh
caffeinate -i hack/taskenv-gate.sh
caffeinate -i hack/cli-gate.sh
caffeinate -i hack/image-gate.sh
```

The tasks, attach and agent CLI gates need `npm` and internet on the Mac. Their `checks` step fetches the Claude Code CLI (and the CLI gate also Codex) for linux-arm64 with `npm pack`, checks it against `hack/SHA256SUMS`, and copies it to the VM. A Claude Code version bump changes the pin in all three and in the keys gate. A unit test fails if they differ. It also fails if the pin is older than Claude Code 2.1.317, the first version meant to keep the account email out of its `User-Agent` header (issue #137). The task env gate builds its task image on the box from `ubuntu:26.04`, so the VM needs internet too.

### What the milestone 4 gates prove

| Suite | Script | What it proves |
|---|---|---|
| `m4-accounts` | `hack/accounts-gate.sh` | `agentbox agent add` makes one Unix account per agent: uid and gid 70000+N, no login shell, a root-owned empty home, a 65536-wide sub-id block, root-owned config dirs the agent can read, a user manager that starts only behind the firewall, and workspace, storage and session-home subvolumes in the agent's own quota group under the shared disk reserve. An agent at its quota gets `EDQUOT`, also in its storage, while system state keeps writing. Removing the newest agent deletes its account and archives its data, its own allowlist and its private module paths, and the git service moves its repos aside. Adding another agent never reuses its uid or sub-id range. Adding the removed agent's name again deletes an allowlist the old agent left. A nested subvolume refuses the removal with `NESTED_SUBVOLUME` and taints the workspace. A rootd restart in the middle of an `agent add` waits for it: the add finishes, with an executed audit RESULT, and a request during that wait is refused `stopping` at once. An agent removed while its user manager is still starting leaves no failed unit. A foreign sub-id entry inside the agentbox range stops reconcile. After a reboot, reconcile brings back the same accounts. A removed agent's workspace stays tainted under its old N, and a new agent with the same name starts clean. With the quota counts marked inconsistent after a snapshot delete, rootd freezes the agent slices, refuses `file.write` and `task new` with `BUSY` and sends one alert. It thaws after a rescan, and `EDQUOT` still holds. A removal also archives an undo leftover beside the workspace, and the root-owned stores an add cut short left, so a new agent of that name gets new ones. A later accounts run leaves the new agent's linger file alone. With quotas turned off, rootd fences and alerts once. Reconcile turns them back on and puts the stores, snapshots and undo leftovers back in the agent's quota group, with the limit its add asked for, and the archives under the shared reserve. A subvolume in `data/` outside the reserve stops reconcile. |
| `m4-tasks` | `hack/tasks-gate.sh` | A human's `agentbox task new` runs as one rootless podman container with no network, no capabilities, a read-only root, the task seccomp profile and a fresh tmpfs HOME, inside its own systemd unit. rootd sets the provenance. A scan inside the task finds only the mounts the launch gives it and the ones podman adds, each from its expected source. A volume added through a podman config file in `/etc` fails that scan. Given a value to look for, the scan finds it where the task hid it, raw in `/dev/shm`, as base64 in HOME, as hex in `/tmp` and in a process's environment, and nowhere else. A prompt at the 64,512-byte limit, counted as JSON and full of `<` and newlines, reaches the task whole; one byte more is refused before it leaves the CLI. A task whose output is 16 KiB of escape bytes, six times that as JSON, still posts its result and completes. Hooks, settings and MCP config that one task plants in HOME or the workspace, and a skill's frontmatter hook, don't reach the next task. The real Claude Code CLI runs the planted workspace hook and MCP server on the host without the task flags. Run the same way inside a task, or as a `--cli claude` task, it runs neither. An attach is refused while a task of the agent runs. A task tainted mid-run makes the next task start tainted. The agent can't write a user unit or podman config. A task that ignores SIGTERM and forks `sleep infinity` is gone within 20 s of its timeout or of `cgroup.kill`, and writes nothing after. Canceling a task removes its container and sockets within 5 s, also with auditd stopped. A task keeps working across restarts of the gate and of stand-in brokers. 20 launches each take under 300 ms, open one login session and run no `update-motd.d`. btrfs ioctls from a task fail with `EOPNOTSUPP`, also with high command bits set. `copy_file_range` from a task fails with `ENOSYS`, and `cp` still copies the file without sharing its disk blocks. A task can open Unix, IPv4, IPv6 and routing netlink sockets, fork, and use the gate socket and git. AF_ALG, AF_VSOCK (also with high bits set), audit netlink and an IPv4 socket pair fail. Namespace flags on `clone` and `unshare`, `setns`, `unshare -Ur true` and `clone3` fail. A network interface, a default route, another task's socket dir and an abstract socket, each added on its own, stop the task with `TASK_ISOLATION_PROBE` before the CLI runs, with an audit record and an ntfy alert. A normal task passes that probe in under 100 ms. It also passes with the bonding and ipip modules loaded, which add a control file and a switched-off tunnel to every network namespace. A probe failure sent after the CLI starts raises no alert, also after agentboxd restarts. After the user manager restarts, 3 tasks start and stop, with no podman pause process in a task unit. A reused pause PID makes podman fail once, and the next task still runs, with a `PAUSE_PID_STALE` audit record. `podman info` reports the pinned storage paths, also with storage drop-ins planted. `agentbox task undo` restores the start snapshot with its taint and keeps a pre-restore snapshot. Each workspace keeps the newest 5 start snapshots. A nested subvolume in the workspace refuses the task start. A workspace file that shares disk blocks with a file outside the agent's quota group makes the start snapshot mark the quota counts inconsistent: that task is refused with `BUSY` before it runs, rootd alerts and rescans, and the next task starts. A GitHub token planted in a new agent's workspace blocks its first task until `--ack-secrets`. An egress grant for GitHub is refused, naming the token, and the earlier acknowledgment stands. With `--ack-secrets 1` the grant goes through and drops that acknowledgment, so the next task is refused until the token is gone. Acknowledged again, the next task starts; a different token written at that file and line then blocks the task after the next grant's scan. A token only in a file name blocks the next task too: the refusal shows the name as `(a name holding a github-pat)`, and no reply, journal or `rootd.db` holds the token. An egress grant whose workspace credential scan fails is refused, and leaves the agent's next task to scan again, and that failure blocks it. |
| `m4-attach` | `hack/attach-gate.sh` | Hooks and servers planted in the workspace and in session-home run outside an attach. An attach is refused, naming the changed control paths, until `--ack-control-changes` quotes the digest the refusal printed. A control path changed after the refusal makes that digest fail. Each name is quoted, so one with terminal controls or a `, ` reaches the terminal escaped, as one entry. In that attach none of the plants runs: not the project, local or user SessionStart hooks, not the `.mcp.json` server, not the git pre-commit hook, a repo-local pager, or session-home's shell startup files and git config. That holds for Claude started by rootd, for Claude started by hand in a bash session, and for the bash shell. Each Claude's model request comes through the session's own keys socket, and the broker, with no key on this box, refuses it with `KEYS_UPSTREAM`. A file the session touches in the workspace shows on the host, so the marker checks can fail. A Claude skill, a Codex skill, a `CLAUDE.md` and a rewritten `~/.bashrc` that a session leaves in session-home, and the `~/.profile` and `~/.bash_profile` it removes, make the next attach refuse, naming them. The session's `CODEX_HOME` is in session-home, and is gone after it. The session can't write, remove or move session-home's Claude settings, and they stay byte for byte the same. The output filter drops a clipboard write (OSC 52), a DCS string and the device attribute, status and window report requests, and keeps colors. Tasks are blocked while an attach runs, and `task new` is refused. A session copies its login token into a workspace file, a commit that `git gc` then packs, and a loose git object. It also copies a token version that lives for half a second, then rotates the token. That leaves tasks blocked, names each copy, and sends an ntfy alert. A rescan lifts the block only once the token is gone. After a rootd restart, a clean rescan keeps the block until `--ack-restart`. A session that leaves its login file a symlink fails the token scan: tasks stay blocked, with an alert, and a rescan lifts the block only once the file is regular again. With auditd stopped, `--ack-restart` is refused and the block stays. When a session's `systemd-run` client is killed, rootd stops the session before its token scan, and no unit or cgroup of it is left. When rootd is killed in the middle of a session, its next start stops the session and auditd drops it as a writer of the workspace. The block stays until `--ack-restart`. Each attach is audited, and so is each rescan that changes the block: the ack and the hit count, never a file name. The chain verifies. The session runs in the agent's rootless podman with a task's hardening: loopback only, the task seccomp profile and no capabilities. A `.git` symlink into session-home, and a relative `gitdir:` that climbs into it, each refuse the attach. Git reads the config of the git dir behind a `.git` file padded past 4 KiB, and of a git dir planted in `.git/refs`, and the attach names both. A `.git` file over 1 MiB refuses the attach. A `CLAUDE.md` symlink, its target, the file that target imports, `CLAUDE.local.md` and `AGENTS.override.md` are each named; once acknowledged, an edit to the imported file alone refuses the next attach. A file that the repo's git config includes, and a file that one includes, are each named too, and git reads an alias from the second; once acknowledged, an edit to the second alone refuses the next attach. A `.claude` symlink, a FIFO and a 2 GiB `CLAUDE.md` in the workspace are each named as changed, and nothing behind the link is read. A session-home login file linked outside refuses the attach, naming it. With it gone, the attach still starts in seconds. |
| `m4-cli` | `hack/cli-gate.sh` | The task image holds Claude Code's managed settings and Codex's `requirements.toml`, root-owned and read-only, and Claude's `/status` names the managed file. Planted workspace Claude settings, a `.mcp.json` server and a subagent's MCP server add no hook or server, even for Claude run by hand with every settings source; on the host the same run starts them. Codex runs no planted hook (user, project, inline) in a task or an attach, even with `--dangerously-bypass-hook-trust` and the hooks feature forced on; on the host it does. A Codex request from a task carries no `web_search` tool, even with live search planted; on the host it does. A no-op Claude task and a no-op Codex task each open no connection, and send only model API requests. A canary line in `INSTRUCTIONS.md` reaches every Claude request, and the tool list is the pinned set. A task that writes a VS Code task, a nested repo, a venv named `env/`, a venv at the workspace root, a bare repo and a git dir's `commondir` target makes the next attach list each one. Git in a task finds no bare repo by itself. `--cli opencode` is refused. A made-up name and email sit where a human keeps theirs on the box. They are the admin account's full name, the system's and the admin's git identity, and the comment of an SSH key the install adds. A scan in a task finds neither in any file the task can read or in any process's environment. The task's git config names neither. No request that a task or an attach session sends through the brokers carries either, headers included. An attach session's environment and git config name neither, and session-home holds neither. |
| `m4-taskenv` | `hack/taskenv-gate.sh` | Each task gets the environment its agent's allowlist implies. With `proxy.golang.org` allowed, Go asks the Go module filter for modules first and then proxy.golang.org, and the proxy gets a CONNECT to proxy.golang.org. The filter's own live check sends the same CONNECT, byte for byte, so this does not show that Go's own request went through the egress forwarder. Without `proxy.golang.org` on the list, `GOPROXY=off`, and `go mod download` and a `go.mod` that needs a newer Go fail at once with no connection. Image settings such as `GOFLAGS`, `GOINSECURE` and `HTTP_PROXY` are dropped. `npm test` and `pip list` open no connection. Caches a task writes don't reach the next task. With the proxy settings removed, a DNS lookup and `curl` each fail in under 1 s. The forwarders on `127.0.0.1:8080-8082` relay a CONNECT tunnel and an LLM `POST`. They survive a 3 s broker outage, and answer `503 BROKER_UNAVAILABLE` within 6 s when the broker stays down. `agentbox why` shows the newest denials and the seccomp guidance. A task's result carries its newest 20 denials, and its witness ends with the SHA-256 of the result agentboxd got. Two agents get the same generated `CLAUDE.md` and `AGENTS.md`. The task can write its witness FIFO but not read it, rootd keeps at most 64 KiB of it, and a rootd restart marks it incomplete with no alert. A flood of `END` lines, or of bytes with no newline, counts as dropped like any other flood. A rootd crash mid-task restarts rootd alone: the agent's user manager keeps running, and the task completes. `go.private.set` is audited. |
| `m4-image` | `hack/image-gate.sh` | The signed release ships the task image, and rootd loads it only if its bytes match the release's `SHA256SUMS`. The loaded image's podman ID is the archive's config digest. Each of these, swapped in for the release's image, is refused with a typed code before `podman load`, and the task never runs: a changed byte, the release's manifest and config with other layer bytes, an `Env` entry with no `=`, a podman auto-update label, a `WORKDIR` through a symlink, a `WORKDIR` that is a hard link to a symlink, a `USER`, and a checkpoint label. Tasks run with an explicit `--user`, and podman auto-update is masked for every user. |

### What they do not prove

- They ran in `none` mode on arm64 UEFI only. The milestone 4 code does not touch unlock or boot.
- They replace the brokers with stand-ins: the tasks gate uses `agentbox broker-stub`, and the task env gate uses a small stand-in that binds each task's broker sockets. The tasks gate stops the release's proxy, keys broker and git service while its stand-ins run, and the task env gate stops the proxy and the keys broker. So no task in these gates reaches a model.
- By default a task runs a small image: a root file system with the host's `/usr`, read-only. Only the task env gate builds and runs `image/task`, which adds Go. No agent CLI is in any task image yet. The tasks, attach and agent CLI gates run the CLIs from the host's `/usr/bin`. The stand-in keys broker answers every model request with an error, so no CLI has finished a model turn.
- A skill's frontmatter hook needs a model reply to fire, and tasks have no model yet. The tasks gate checks only the setting that turns it off.
- The tasks gate holds no real secret. Its scan checks the mounts, and finds only a value the task plants itself.
- podman refuses `--dns=none` together with `--network=none`. The task env gate checks the image's `resolv.conf` instead.
- The attach gate's box has no LLM key, so its Claude sessions get the keys broker's refusal and finish no model turn. The keys gate runs attach sessions with a key.
- The 300 ms check times the whole `systemd-run` call, an upper bound on the bridge's own overhead.

## Milestone 5 gates

The pinned dialing gate starts with `install`: `hack/gate.sh none`, so rootd and its resolver reach the box by the real path. Its `checks` step builds a broker stand-in (`hack/dial-gate/probe`) and the test DNS server for the VM, and runs every check as root on that box. It writes `PASS` and `FAIL` lines to `.vm/dial-gate.txt`, and exits 1 on any `FAIL`. The release's keys broker and git service dial in it too. A test task sends model requests through the keys broker, and `agentbox remote set` makes the git service call GitHub's API. Both trust the test servers' certificates through `SSL_CERT_FILE`, set in drop-ins that the cleanup removes, with the gate's test agent. The gate sets a fake API key and GitHub token, which stay on the box. `checks` also runs on a box another gate installed, on either architecture. The `host-gates` workflow runs it on its amd64 box as `hack/dial-gate.sh bios checks`.

```sh
caffeinate -i hack/dial-gate.sh
```

The test network is inside the VM, so the Mac needs no internet for the checks. A virtual LAN, a veth pair into a network namespace, holds a router and the test servers on public-looking addresses. The gate makes that router the box's default route. The test DNS server answers the gate's names for systemd-resolved. It is also a resolve hook: since systemd 259, a local service can answer lookups for systemd-resolved through a socket, instead of DNS.

The proxy gate starts with `install`: `hack/gate.sh none`, so `agentbox-proxy`, its socket unit and rootd reach the box by the real path. Its `checks` step needs no real registry. It runs a fake package registry on the Mac, on `127.0.0.1:7900+ID` only, with a throwaway CA and made-up npm and PyPI packages. `hack/vm.sh` forwards that one port to the VM as `10.0.2.2` for that boot. On the box, a test DNS server answers the registry's name with a public-looking address, which rootd checks like any other. A NAT rule of the gate's own sends that address on to `10.0.2.2`. The gate also builds `image/task` on the box, for `npm` and `pip`. The script writes `PASS` and `FAIL` lines to `.vm/proxy-gate.txt`, command output to `.vm/proxy-gate.log` and the registry's log to `.vm/proxy-gate-registry.log`, and exits 1 on any `FAIL`.

```sh
caffeinate -i hack/proxy-gate.sh
```

The keys broker gate starts with `install` (`hack/gate.sh none`), so rootd, agentboxd, taskrun, the keys broker and their units reach the box by the real path.

```sh
caffeinate -i hack/keys-gate.sh install checks apply
```

Its `checks` step builds this checkout's release and installs it on the box with its own `install.sh`, then reboots. It runs a stand-in for the LLM vendors on the Mac, built from `hack/keys-gate/upstream`: `api.anthropic.com` and `api.openai.com`, over TLS from a test certificate authority, on `127.0.0.1:7900+ID` only. The stand-in checks the injected key on every request and logs a fingerprint of it, never the key. On the box, a test DNS server answers the vendor names with a public-looking address. rootd resolves and checks that address like any other, and a test NAT rule sends it to the stand-in. The keys broker trusts the test authority through `SSL_CERT_FILE`. The gate fetches the pinned Claude Code and Codex CLIs with `npm`, as the agent CLI gate does. `apply` then runs three `os apply` cycles on the same box, so retention prunes the oldest generation. With `AGENTBOX_KEYS_MODE=tpm2`, the gate installs in `tpm2` mode, and `checks` also restarts the keys broker with the host key moved away.

The Go module cache gate also starts with `install` (`hack/gate.sh none`), so the proxy, the in-task Go module filter, rootd and their units reach the box by the real path. `release` installs the checkout as a new release on that box, for iterating.

```sh
caffeinate -i hack/gocache-gate.sh
```

Its `checks` step runs a fake `proxy.golang.org` on the Mac, built from `hack/gocache-gate/upstream`. It serves synthetic modules and a checksum database signed with a test key, over TLS from a test certificate authority. It listens on `127.0.0.1:7800+ID` only. `vm.sh` forwards that port to the VM as `10.0.2.2` for that one boot (`AGENTBOX_VM_FWD`). On the box, a test DNS server answers `proxy.golang.org` with a public-looking address, which rootd checks like any other, and a NAT rule of the gate's own sends it on to `10.0.2.2`. For that boot, a drop-in gives the release's proxy the test authority and the test checksum key. The gate also builds `image/task` on the box with the test authority added, so the VM needs internet. Two test builds of the proxy run from `hack/gocache-gate/standin` while the release's proxy is stopped: one writes no taint record, and one forges every reply the cache would refuse. Each `checks` run uses new agent names, so it can run again on the same box. The script writes `PASS` and `FAIL` lines to `.vm/gocache-gate.txt`, command output to `.vm/gocache-gate.log`, and exits 1 on any `FAIL`.

The git service gate starts with `install`: `hack/gate.sh none`, so `agentbox-git`, its socket, the release's push hook and git reach the box by the real path. `release` installs the checkout as a new release on that box, for iterating. `checks` runs a stand-in for GitHub on the Mac, `hack/git-gate/stub`, on `127.0.0.1:7900+ID`. It serves TLS for `github.com` and `api.github.com` from a throwaway CA, git's smart HTTP over bare repos, and the REST calls the git service makes. `vm.sh` forwards that one port to the guest for the gate's boot, and the box sends `agentbox-git`'s https connections to it with a NAT rule and a firewall exception for that address. The git service still asks rootd to resolve GitHub's names, and the firewall still checks every connection.

```sh
caffeinate -i hack/git-gate.sh
```

It writes `PASS` and `FAIL` lines to `.vm/git-gate.txt`, command output to `.vm/git-gate.log`, and exits 1 on any `FAIL`.

### What the milestone 5 gates prove

| Suite | Script | What it proves |
|---|---|---|
| `m5-dial` | `hack/dial-gate.sh` | rootd refuses an allowlisted name that answers with one of the box's own addresses: on the default interface, on another interface, the IPv6 address it made from the router's announcement (SLAAC), or an IPv6 address still in duplicate address detection. It also refuses a LAN host's global IPv6 address, on the link and under a prefix the router announces off-link, an IPv4 and an IPv6 address that a second router on the LAN routes, `192.168.1.10`, `192.168.1.10` inside a NAT64 or a 6to4 address, the box's own IPv4 and an on-link IPv4 address inside a NAT64 address, and `240.0.0.1`. A name only `/etc/hosts` knows gets `no_such_name`. A name that a systemd 259 resolve hook answers is refused, and resolved never asks DNS for it. The health check's `fwcheck` sends one ntfy alert for that hook over two runs, and none for systemd's own hooks. With the hook gone, the same name resolves, and the next run sends no alert. rootd reads the box's addresses at each resolution. A process under the keys broker's user, in the broker units' sandbox, dials through the shared dialer. It reaches only rootd's addresses, takes the first that answers, and keeps the name in SNI, the certificate check and `Host`. It never dials the `/etc/hosts` answer, makes no lookup and follows no redirect. An address that resets fails `refused` at once, and one that drops the SYN fails `timeout` after the 10 s budget. A stand-in for rootd hands the dialer an address in no firewall set. The firewall drops its SYN, so the dial fails `timeout` after the budget, never at once, and the keys drop counters move. The same address resets root's connection at once. The release's keys broker, sending a task's model request to `api.anthropic.com`, also reaches only rootd's addresses, with the name in SNI and `Host`. Its first try meets a reset and it goes on to the next address, it gets through over IPv6 alone, and it never dials a conflicting `/etc/hosts` answer. An address that drops the SYN gives `504 KEYS_UPSTREAM{timeout}` after the 10 s budget. With a good address after it, each gets half the budget, and the request succeeds after 5 s. A certificate the broker trusts, but for another name, fails the TLS check, and the test server handles no request. The keys drop counters stay still through all six requests. The git service follows no redirect: GitHub's API answers `remote set` for a repo with a redirect, the command fails, and rootd is never asked for the redirect's target. |
| `m5-proxy` | `hack/proxy-gate.sh` | A task gets a typed denial for each CONNECT that must fail, and no byte of it reaches the registry. That covers an allowlisted name that answers a LAN address, loopback, `0.0.0.0`, a shared-address-space address or the metadata address `169.254.169.254`; one that answers an IPv6 ULA, link-local, loopback, IPv4-mapped or NAT64-wrapped private address, or `fd00:ec2::254`; and one that answers a public and a private address at once. Raw IPv4 and IPv6 targets, the metadata addresses among them, an unlisted name, an LLM vendor host and a deputy host are refused before rootd is asked. Plain HTTP is refused too. No denial names an IP address or any name but the one requested. Rebinding fails: the registry's own name, moved to its LAN address, loopback, the metadata address, or a public and a private address at once, is refused though it worked a moment before, and none of those answers reaches a firewall set. Without the proxy, a task reaches nothing over TCP or UDP, IPv4 or IPv6, and has no DNS. As the proxy's user, the firewall drops TCP and UDP to the LAN, the metadata address, DNS and any address rootd did not return, and the proxy's own mount namespace has no DNS. It drops them over IPv6 too, through a default route whose router answers what the firewall lets out. Through the proxy, a task fetches from the fake registry with `curl`, installs an npm package with 24 dependencies, and downloads a wheel with `pip`. TLS runs end to end: the client checks the registry's own certificate. Each tunnel goes to the address rootd returned, and auditd records its taint on the task before any byte flows; a refused CONNECT taints nothing. Each refusal is the proxy's denial record in the audit log, under the denial id the task got, with the task and its agent. The 8 raw-IP CONNECTs share one id, and when the task ends one more record under it counts all 8. A refusal from rootd also has the proxy's record, with no address in it. With auditd down, a CONNECT gets `503 AUDIT_UNAVAILABLE` and the registry gets no request. A second agent reaches the shared list's entry but not the first agent's own entries. A proxy restart and a crash mid-task each give the task its socket back. Revoking a task cuts its live tunnel within 5 s. With the registry on both agents' own lists, dropping it from the first agent's list cuts that agent's live tunnel within 7 s, while the second agent's download runs to its end. The task's socket is `agentbox-proxy:ag-<agent>` 0660, another agent can't open it, and only root may use the control socket. No task's traffic made the firewall drop a packet for the proxy. The proxy runs as its own user with no capabilities, and its socket starts it at the first task. A task that holds 64 tunnels gets `429 CAP_REACHED{connections}` on the proxy socket at once for one more, and the registry sees no extra TLS hello. Through the forwarder, a 65th CONNECT gets its tunnel when a held one closes within 5 s, and `429 CAP_REACHED{connections}` after 5 s when none does. A CONNECT head over 16 KiB gets `431 CAP_REACHED{header_bytes}`, and one that stops for 10 s gets `408 CAP_REACHED{header_timeout}`. With the registry answering each npm request after 1 s, npm holds more than 8 tunnels open at once. `agentbox why` in the task shows each refusal with the proxy's own remedy: a deputy host's says a human must allow it, and a full socket's names its cap of 64 and says to retry after 1 s. |
| `m5-gocache` | `hack/gocache-gate.sh` | The proxy serves each agent's Go module cache to its tasks. In the task image's Go, `go` asks the first `GOPROXY` entry first for every request: lists, `@latest`, `.info`, `.mod`, `.zip` and the checksum database. It goes on to the next entry only after a `404` or `410`, and takes any other answer as final. An explicit `-mod` makes `go` ignore `vendor/`, and `go build` and `go test` fetch no version that `go.mod` does not pin. On a 64-module project, a second Go task opens one tunnel, for the live version checks, and its `go mod download` takes under 6 s and at most a third of the first task's time. Each file the first task stored has one audit record, and the proxy dialed only rootd's address. A task has no mount of the cache. The in-task filter and the proxy each answer every request outside their grammar with a plain `404` or `405`, and nothing reaches the proxy or the upstream: lists, `@latest`, checksum lookups, branches, partial versions, commit hashes, queries, bodies, `../`, bad escapes and private paths. `+incompatible` and pseudo-versions are served. Before its first module byte, a task is tainted twice, by the filter through agentboxd and by the proxy, for a hit and for a miss; 20 parallel first requests give one record each. A test build of the proxy that writes no taint record still leaves the task tainted first. With auditd stopped, a cache request gets `503` with no body, for a file the cache holds and for a miss. With agentboxd stopped, the filter serves nothing and `go` uses the tunnel. A vendored build makes no cache request and leaves the task clean. An agent without `proxy.golang.org` gets `GOPROXY=off`, and the cache answers it `404`. So does the next task of an agent whose list loses it. Without the filter in `GOPROXY`, `go test` gives the same result and the same taint. A file that differs from the signed checksum record is refused, raises an alert and stores nothing: a zip that is no longer a zip, and a well-formed zip and `go.mod` with other content. A stored file altered together with its index entry makes `go` stop with a checksum error, with or without a `go.sum` line. A stored file with one flipped byte is dropped and fetched again. A hostile test build that forges lists, `@latest`, `.info` and checksum replies sees only `.mod` and `.zip` requests, and `go` gets the same versions and times as with no cache. A version withdrawn upstream gets `404` from the filter while the cache still holds it. Another agent's request for the same file is its own upstream fetch, as slow as a first fill, and touches nothing of the first agent's store. The file watch that shows this counts a read of that store. The per-task file and byte caps, the per-day byte cap and the disk reserve each stop new fills. Each fill a per-task cap or the reserve stopped has its own audit record, which names that cause. Six misses at once fill no more files than the per-task file cap allows. Past either per-task cap, past the per-day byte cap and under the disk reserve, `go test` still passes through the tunnel: `go` fetches from `proxy.golang.org` itself, on a tunnel of its own beside the filter's. `agentbox budget set` reaches the running proxy and re-applies each store's size limit. Eviction keeps the store under it, newest entries first, and a direct write past the limit gets `EDQUOT`. After `budget set` lowers the limit below what a store holds, the store's next miss evicts first, fills, and leaves the store under the new limit. `budget set` refuses LLM day shares that sum above the box cap, and the shares are split again when an agent is added. A private module path reaches neither the cache nor its checksum client. Removing an agent deletes its store, `agentbox cache purge` empties one agent's store only, and a proxy killed mid-fill or a task stopped mid-fill, each while the fill's temporary file exists, leaves no half-stored file. The stopped fill's audit record says it failed. agentboxd, auditd, the proxy, the keys broker and the git service each run one seccomp filter more than their unit gives. Under it, the btrfs call that creates a subvolume fails with `EOPNOTSUPP`, and a subvolume made by hand in a store raises an alert. The proxy's refusals reach curl, Python and Go clients in its denial format, name only the requested host and no address, and `agentbox why` explains them in under 1 s. An unlisted name never reaches rootd. An LLM vendor host is refused on the tunnel, and so is `net.allow_domain` for it. `proxy.golang.org`, for an agent without it, is refused with a note that only a human can add it. Plain HTTP is refused, a `/_cache/` path included. Names that answer a private address, a NAT64-wrapped one, the box's own IPv6 address or an on-link IPv6 address get the same reply bytes apart from the id. An address that drops packets gets `EGRESS_DIAL_FAILED` after the 10 s budget. With `GOMAXPROCS=128`, a cold `go mod download` of the 64-module project passes, every file comes through the cache, and the proxy's journal has no `CAP_REACHED{connections}`. |
| `m5-keys` | `hack/keys-gate.sh` | `agentbox secret set` stores only ciphertext, root-owned, and restarts the keys broker. Only `agentbox-keys` can read the decrypted key, from a read-only, memory-only directory; no other service user, the agent's user or `nobody` can. A task's model request through the broker gets the real key; the task holds only a placeholder, its canary, and a scan of its environment, home, temp files, workspace and socket directories finds no key. rootd resolved the vendor address and put it in the broker's firewall set, and the broker dialed only it; the broker's firewall drop counters stayed at 0, and a lookup attempt by the broker's user raises them. Each request is recorded with auditd before it leaves. URL images, URL PDFs, `mcp_servers` and an `http` image URL each get `403` in the vendor's error format and reach no vendor. A vendor web tool is refused until the policy file names it; then the task is tainted before the request leaves. A vendor `401` or `403` becomes the broker's own `502`, with no vendor bytes. A vendor's `Agentbox-Denial` header and `agentbox` member are stripped. A key echoed in an error, in a stream, split across two chunks, base64-encoded, percent-encoded or in a header never reaches the task; each raises an alert. A `gzip` reply, which the broker asked not to get and can't scan for the key, also becomes the broker's own `502`, with none of its bytes. A normal 1 MiB stream passes byte for byte. A 33 MiB body, a zip bomb, a slow request head and a 17th connection each get `CAP_REACHED`. Real Claude Code 2.1.330 and Codex 0.171.0 tasks run with 0 rejections. The stand-in vendor answers each one's first request with a tool call, so the replay corpus holds a tool turn of each CLI. It answers Codex as a reasoning model does, and has Codex start a sub-agent. Codex's later requests carry the model's reasoning items and message phases back, and the sub-agent's task and answer as messages between the two agents; the broker passes them all. The stand-in also reports a full context window to one Codex task. Codex then summarizes its own history with one more request, and the task runs to the end with 0 rejections. With `HTTPS_PROXY` and `NO_PROXY` set, they send the proxy no request. When the broker refuses a beta value Claude Code sends, Claude Code retries without it and the task completes. An agent over its daily share gets `429` with `x-should-retry: false`. Another agent's reply stays the same while the first is idle, at its share, or holding reservations up to its share. Claude Code and Codex each stop within their own retries, refused only with `KEYS_BUDGET`, which their results carry. The local model never answers a clean task from an instance that served a tainted one. A key rotated in the middle of a task restarts the broker: the request in flight fails with a typed error, and the task's next request works with the new key. A model request with the task's canary in its body, raw, base64, or base64 wrapped at 76 columns, still reaches the vendor; the broker taints the task and alerts once for it, though the task sends the canary again. A clean request raises no alert, though its auth header holds the canary, and neither do the Claude Code and Codex tasks. An attach session reaches its model through the broker too: `agentbox attach` with Claude Code's `-p`, Codex's `exec`, and an interactive Claude turn typed into the session. The stand-in sees the box key and no client `Authorization`, the broker's records name the session and a trace no task has, and the broker refuses none of its requests. The session's proxy socket only refuses: a host on the agent's list, its deputy host, another host and a raw IP each get `403` `EGRESS_NOT_ALLOWLISTED{session}`, and a vendor host `400` `llm_vendor`. The proxy opens no tunnel, asks rootd nothing and taints nothing for it. A `/_cache/` request on that socket gets a bare `404`, or `405` for a `POST`, and the agent's cache doesn't change. The session has no gate or git socket and no route out, and the broker refuses its request for a non-model endpoint. Its sockets rebind when both brokers restart, and are revoked and gone when it ends. When rootd is killed in the middle of a session, rootd's start removes the session's socket dirs and both brokers drop it. `attach rescan` then stops the session. No key appears in audit or the journal. The key loads again after a reboot, and after each of three `os apply` cycles of clone, trial boot and commit. The third commit pruned the generation where the key was set, and a restarted broker still loaded it. A fake GitHub token loads in the git service after the same reboot, cycles and prune. rootd and the keys broker run with a core filter that keeps their memory pages out of a crash dump. At its start, rootd finds that every stored credential decrypts. |
| `m5-keys-tpm2` | `AGENTBOX_KEYS_MODE=tpm2 hack/keys-gate.sh` | The same checks as `m5-keys`, on a `tpm2`-mode install. rootd encrypted the keys with the TPM: the keys broker restarted and loaded both keys with the host key moved away. They loaded again after a reboot, three `os apply` cycles and the prune of the generation where they were set. Last, the gate clears the TPM of the running box. The keys broker then fails to start, and rootd's next start sends an alert for each stored credential, naming the command that sets it again. Once the keys are set again, the broker loads them. Once the unused token's file is deleted, rootd's restart writes a new empty one, the git service loads it, and rootd's start finds that every credential decrypts. |
| `m5-git` | `hack/git-gate.sh` | The git service starts from its socket as its own user, and installs its own seccomp filter. `agentbox secret set` stores the GitHub token as ciphertext only, root-owned, and only the git service can read the decrypted token. The other brokers' users, agentboxd's, auditd's, ntfy's and the agents' can't, and the directory it sits in is read-only and memory-only, open to root and the git service alone. The git service runs with a core filter that keeps its memory pages out of a crash dump. A control crash shows that without the filter, apport keeps a crashed program's memory in `/var/crash`, and with it, none. `remote set` reads the repo's id and visibility from GitHub. A task's clean push to its agent's repo lands. A push to `main` prints `REF_OUTSIDE_NAMESPACE` and the JSON line as `remote:` lines. A missing repo and another agent's repo give the same `404` body apart from its id, 200 ms or more after the request. A task has no route to GitHub of its own: the proxy refuses its connection to `github.com:443`, so GitHub sends it nothing, while the same probe gets GitHub's answer where a route exists. `repo.push` to the agent's remote waits for a human, and nothing reaches GitHub until a human approves; another agent's remote and a missing one give the same `NOT_FOUND_OR_NOT_OWNED`. A commit of one project, pushed through the agent's remote of another, is refused. Approved, `repo.push` lands on GitHub and `gh.pr.create` opens the pull request, its body ending with the op marker. The git service dialed only rootd's answers for GitHub's names, its firewall drop counters stay at 0, and a dial of another address raises them. With rootd killed between a comment's POST and its RESULT, the restarted rootd records the result the git service kept. With the git service killed too, it finds the comment by its marker. Either way it records the comment once, and GitHub gets no second comment. GitHub's own refusal, a `422` that carries the task's own canary, reaches the human as `REMOTE_REJECTED`. The task's second try gets the same refusal and no new ask, and neither GitHub's text nor the canary reaches the task or the journal. Each task has its canary in the key slot, `GITHUB_TOKEN`, `~/.netrc` and gh's `hosts.yml`. A scan in the task finds the box's token in no file the task can read and in no process's environment or command line, raw or encoded. A push with the canary in a file, base64-encoded, split across two lines, in a commit message, a file name, an annotated tag or the branch name is refused with `EXFIL_CANARY` and stores nothing, and the task is tainted, audited and alerted on. A pull request body with the canary is refused. A task's environment, canary included, saved in its workspace blocks nothing. The next egress grant's credential scan names no credential and counts the canary apart. A real-shaped key beside it still refuses the grant. With that key gone, the agent's next task starts. A credential pattern in a push lands with an alert. A tainted task's push taints its branch and records its commit. A tainted merge whose taint record auditd can't take fails, and `main` stays as it was. Merging that branch taints `main`; merging a clean one doesn't. With that agent's workspace taint cleared, its next task starts clean. A fetch whose answer names no tainted branch leaves it clean, and its `git ls-remote`, which lists the tainted task's branch, taints it before the list arrives. A push over the daily cap, set with `agentbox budget set`, prints `CAP_REACHED` and stores no objects. After a git service restart mid-task, the task's socket is back, canary included. A task that reads an issue is tainted while the stand-in still holds the read's request, and gets the issue and a pull request only after; the issue's text is in no audit record or journal line, and the audit keeps a hash of each read. Another agent's remote and a missing one give the same `NOT_FOUND_OR_NOT_OWNED` for a read, 200 ms or more after the request. The git service asks for no timeline or events. Last, with the NAT rule and the test DNS server gone, an approval's re-check reaches the real `api.github.com` at the address in the git service's firewall set, and GitHub's `401` to the stand-in's token reaches the human as `REMOTE_REJECTED`, with no packet dropped. The stand-in's token is in no audit record and no journal line. The audit chain, the socket inventory and the firewall check pass. |

### What they do not prove

- `m5-proxy`, `m5-gocache` and `m5-git` ran in `none` mode on arm64 UEFI only, and `m5-dial` on arm64 UEFI and, in `host-gates`, amd64 BIOS. None of the dialer, the proxy, its cache and the git service touches unlock or boot. The keys gate ran in `none` and `tpm2` mode, but not in `tpm2+tang`. The git service's token goes through the same credential code as the keys, so only `m5-keys-tpm2` covers it in `tpm2` mode. The keys gate also loads a fake git token across its reboot and `os apply` cycles, in both modes.
- In `m5-dial`, a stand-in runs the refusal checks, the lookup attempt and the dial to an address in no firewall set, through the shared dialer as the keys broker's user. The release's keys broker and git service run the address order, IPv6, budget, `/etc/hosts`, certificate and redirect checks.
- The upstreams are test servers: inside the VM behind a test router for `m5-dial`, a fake registry on the Mac for `m5-proxy`, a fake `proxy.golang.org` on the Mac for `m5-gocache`, a stand-in for the vendors on the Mac for `m5-keys`, and a stand-in for GitHub on the Mac for `m5-git`. The one real public host dialed is `api.github.com`, by `m5-git`'s last check, with a token GitHub refuses. Fetches from the real npm, PyPI and Go module proxy through the box's proxy are not tested yet.
- No run of the keys broker has used a real API key or reached a real vendor. The stand-in answers like the vendors' public references, so how the real APIs answer the broker's requests is not tested. Claude Code and Codex ran against the stand-in only.
- The proxy, cache, keys and git gates each add a NAT rule that rewrites the test upstream's address before the firewall sees it. So an approved private-address entry lets the broker reach that one port, not the broker's own address set. rootd still checked the name, and the broker dialed only rootd's answer.
- The proxy's `refused` and `blocked` answers to a failed dial are covered by unit tests only. `m5-gocache` covers its `timeout` answer on the box, and `m5-dial` the dialer's own `refused` and `timeout`.
- The local model behind the keys broker is a stand-in: no release ships llama-server until milestone 7 (issue #287). The checks run within one keys process. A keys restart between a tainted and a clean request is not checked. A throwaway probe showed that keys then forgets that the instance served a tainted request.
- The task gate socket's `CAP_REACHED` replies to an over-long or stalled request line have unit tests only.
- The keys broker's caps on a request's JSON nesting and value count, its two body slots per agent, its pace for request bodies and its billing of a stream cut before its last usage count have unit tests only.
- `m5-gocache` does not check the live `proxy.golang.org`. The cache relies on three facts about it: it answers a `.zip` with no redirect, a withdrawn version never answers `200` on `.info`, and HTTP/2 works through the tunnel. The gate checks only that the task image's Go behaves as the filter expects, in its source and as it runs. The `gofacts` workflow checks the three facts on a GitHub-hosted runner, but not on a box (issue #309).
- `m5-gocache`'s fake `proxy.golang.org` also serves the checksum database, but the real one does not. On the real service, no fill passes its checksum check, so the cache stores nothing (issue #445).
- `m5-gocache`'s two test builds of the proxy are stand-ins that run the real cache code. Neither is the release's binary, and the hostile one forges only the replies the cache would refuse.
- Apps have no egress socket yet, so the rule that the cache answers them only `404` is tested for attach sessions only (issue #27).
- An attach session's model requests reached the stand-in vendors only. An attach with a real key is an owner run (issue #336).
- `m5-git` ran against a stand-in for GitHub. Its one request to GitHub itself carries the stand-in's token, which GitHub refuses: a real token, repo, ruleset and push need a human.
- `m5-git`'s approvals are admin calls on the box. Signed approvals come with milestone 6.
- The git service's connection cap, its body pace and the reconcile of a GitHub write whose outcome is unknown are covered by unit tests only.
- A fetch that taints its task is covered by unit tests only. Every task of an agent shares one workspace, so once one task is tainted, no clean task of that agent is left to show it.
- The fuzz tests of the keys broker's request checks, its reply scanner and its body reader, of the Go module filter, the cache and the checksum database client, and of the git service's parsers have not run for 24 hours (issue #309 for the cache's).

## Several VMs at once

`AGENTBOX_VM_ID` (0-9, default 0) picks each VM's ports and names:

| Resource | Value |
|---|---|
| SSH | `127.0.0.1:2222+ID` |
| Tang container | `agentbox-tang-<ID>` on `127.0.0.1:7500+ID`. The VM reaches it as `http://10.0.2.2:7500+ID`. |
| Test release server | `127.0.0.1:7600+ID`. The VM reaches it as `http://10.0.2.2:7600+ID`. |
| Loopback probe | `127.0.0.1:7700+ID` and `[::1]:7700+ID`. The VM must not reach it. |
| Go module cache gate's fake `proxy.golang.org` | `127.0.0.1:7800+ID`. The VM reaches it as `10.0.2.2:7800+ID`, during that gate's checks only. |
| Proxy gate's fake registry, or the keys gate's stand-in for the vendors | `127.0.0.1:7900+ID`. The VM reaches it as `10.0.2.2:7900+ID`, during that gate's checks only. |
| Power-cut work directory | `$TMPDIR/agentbox-powercut-<ID>` |

Everything else lives in the checkout's `.vm/`. So each VM also needs its own checkout. Use one git worktree per VM. `AGENTBOX_ISO_DIR` points every worktree at one copy of the ISOs.

From the main checkout, which holds the ISOs in `.vm/`:

```sh
MAIN=$PWD
git worktree add --detach ../agentbox-b main
cd ../agentbox-b
AGENTBOX_VM_ID=1 AGENTBOX_ISO_DIR="$MAIN/.vm" hack/gate.sh tpm2+tang
```

At the same time, in another terminal, run a gate in the main checkout with the default ID 0.

- Give each VM its own ID. Two VMs with the same ID clash on their ports.
- Each worktree still builds its own zero-touch ISO (about 3 GB) and VM disk in its own `.vm/`.
- All VMs share the one podman machine.
- At the time of writing, up to four gates ran at the same time this way, and all of them passed.
- When you are done, copy the results out first. Then `git worktree remove ../agentbox-b` deletes the worktree, its `.vm/` included.

## Harness settings

These environment variables change the harness. Set them before the command, as in the examples above. The gate scripts pass them on to `hack/vm.sh`.

| Variable | Default | Effect |
|---|---|---|
| `AGENTBOX_VM_ID` | `0` | 0-9. Picks the ports and names above. |
| `AGENTBOX_ISO_DIR` | `.vm` | Where the stock ISOs live. |
| `SECUREBOOT` | `1` | arm64 only. `0` boots with no Secure Boot keys enrolled. |
| `DIRECT_KERNEL` | `0` | `1` boots the stock ISO's kernel with `-kernel`, not through the firmware. On UEFI it needs `SECUREBOOT=0`. |
| `DISKBUS` | `nvme` (UEFI), `sata` (BIOS) | `nvme`, `sata` or `virtio`. UEFI takes `nvme` or `virtio`. BIOS takes `sata` or `virtio`. The gates seed the matching disk serial. |
| `DUP_DISK` | `0` | `1` attaches a second disk with the same serial. `dup-serial` sets it. |
| `INSTALL_TIMEOUT` | 5400 s arm64, 14400 s amd64 | The install time limit. |
| `VM_USER` | `boxadmin` | The user for `hack/vm.sh ssh`. |
| `AGENTBOX_VM_FWD` | unset | Host ports, space-separated, that `hack/vm.sh boot` also forwards to the VM as `10.0.2.2:<port>`, for that boot only. The proxy gate sets it for its fake registry. |
| `AGENTBOX_BLKLOG` | unset | Logs every disk write to this file. `hack/powercut.sh log` sets it. |
| `DEADLINE` | `300` | `hack/apply-gate.sh` only. The commit deadline for the gate, in seconds. |

## Where results go

Every gate writes into the checkout's `.vm/` directory. Git ignores `.vm/`. Power-cut runs also use `$TMPDIR/agentbox-powercut-<ID>`. The scripts upload nothing.

| File | Written by | Holds |
|---|---|---|
| `.vm/gate-<tag>.txt` | `hack/gate.sh` | `PASS` and `FAIL` lines, and `fails=N` per check block |
| `.vm/gate-<tag>.log` | `hack/gate.sh` | Output of the firstboot and `install.sh` checks |
| `.vm/gate-<tag>-journal.txt` | `hack/gate.sh` | The journal of firstboot, reconcile and `multi-user.target` |
| `.vm/apply-gate-<tag>.txt` | `hack/apply-gate.sh` | Timestamped `PASS` and `FAIL` lines per scenario |
| `.vm/apply-gate-<tag>.log` | `hack/apply-gate.sh` | Command output, plans, `os status`, and the health and deadline journal |
| `.vm/powercut-grub.txt` | the `cuts` scenario | `hack/powercut.sh grub` output |
| `.vm/install.log` | `hack/vm.sh install` | The installer's serial console |
| `.vm/boot-<time>.log` | `hack/vm.sh boot` | The serial console of one `boot` run, every reboot included |
| `.vm/release/serve.log` | `hack/gate.sh` | The test release server's log |

A later run replaces most of these files. To keep a run, copy the results out with the commit you tested:

```sh
mkdir -p ../gate-results/tpm2
git rev-parse HEAD > ../gate-results/tpm2/commit.txt
cp .vm/*.txt .vm/*.log ../gate-results/tpm2/
cp .vm/release/serve.log ../gate-results/tpm2/release-serve.log
```

Share only the `.txt` and `.log` files. `.vm/keys`, `.vm/id_vm` and `.vm/gate-seed-*` hold test keys and a test password hash.

## CI

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests, weekly and on manual dispatch. The `unit` job runs twice, on `ubuntu-26.04` (amd64) and `ubuntu-26.04-arm` (arm64), because the release ships both. The other jobs use `ubuntu-26.04`.

- **`unit`** installs `minisign`, `xorriso`, `python3-yaml`, `qemu-utils`, `podman` (for the amd64 seccomp test) and `libslirp-dev`, `libglib2.0-dev` and `pkgconf` (to build `hack/vmnet` for `TestVMNetLoopback`). Then it runs `go vet ./...` and `go test -count=1 -json ./...` through `hack/ciskips`. With `-count=1`, every test runs again: no result comes from the test cache. GitHub sets `CI=true`. So if `minisign`, `dash` or PyYAML were missing, `TestBuild` and `TestRenderedSeedsVerify` would fail instead of skipping.
- **`unit`** fails if any test skips that `hack/testdata/ci-skips.txt` does not list. A new test that skips in CI fails until someone lists it, with the reason. The `internal/audit` line covers that package's tests only. Its fuzz tests must not skip, because the nightly `fuzz` jobs also run them without root. `TestGateUnwritten` needs `qemu-img` and `qemu-io`, so it runs in CI.
- **`unit`** then runs `go test -v ./internal/audit/...` again as root (`sudo env PATH=... GOTOOLCHAIN=...`). The unprivileged run skips the `chattr` tests, because `chattr +a` needs `CAP_LINUX_IMMUTABLE`. The root run covers them, and fails if any test still skips.
- **`unit`** then runs `TestTasksGatePIDTakeover` as root. It runs the tasks gate's PID takeover check in a new PID namespace, with a slow `setpriv`. The unprivileged run skips it, and the root step fails unless it passes.
- **`unit`** then runs every test once more under the race detector, with `go test -race -count=1 ./...`. A data race fails the job.
- **`test`** passes only if both `unit` runs passed. The repository's ruleset for `main` requires `test` and `lint`, on a branch that is up to date with `main`.
- **`bios`** runs after `test` passes, on every event but a pull request: pushes to `main`, the weekly run and manual dispatch. It runs `hack/gate.sh none bios` and `hack/gate.sh tpm2 bios` under KVM, with a 120-minute limit. If `/dev/kvm` is missing, the job fails instead of falling back to slow software emulation.
- **`host-gates`** (`.github/workflows/host-gates.yml`) runs every Saturday, on manual dispatch, and on a pull request that changes it. On `ubuntu-26.04` under KVM, it installs one amd64 BIOS box with `hack/sockets-gate.sh bios install check`. The install seeds the `--ssh-from` prefixes that the firewall gate's checks expect, the ones `hack/fw-gate.sh` seeds itself. Then it runs the registry, agentboxd, firewall, audit, rootd, quota-ntfy and pinned dialing gates' checks on that box. The dialing gate goes last because it adds an agent, and the quota-ntfy gate's checks expect a box with none. A failing gate does not stop the next one. It uploads `.vm/*-gate.txt`, `.vm/*-gate.log` and the dialing gate's journal as the `host-gates-amd64-bios` artifact.
- **`release-gate`** (`.github/workflows/release-gate.yml`) runs every Wednesday and on manual dispatch. It checks out the latest published release's tag and runs `RELEASE_TAG=<tag> hack/gate.sh none bios` under KVM. It fails at once if that tag's `hack/gate.sh` has no `RELEASE_TAG` mode. v0.1.0 has none, so the job fails until a later release is out. It uploads the gate's logs as the `release-gate-none-bios` artifact.
- **`fuzz`** (`.github/workflows/fuzz.yml`) runs every night and on manual dispatch. Each fuzz test runs in its own job, at most 9 jobs at a time, so pull request CI still gets runners. The tests share the day (see Fuzz tests above), so a run fits in a day however many tests there are. A manual dispatch can set the minutes per test, at most 330. A concurrency group makes a late run wait for the one before it. Each job carries its test's corpus to the next night in the Actions cache. A crash fails that job and uploads the crash input as an artifact.
- **`gofacts`** (`.github/workflows/gofacts.yml`) runs on manual dispatch and on a pull request that changes it or its tests. The VM gates use a fake `proxy.golang.org`, and GitHub-hosted runners reach the real one. So this job runs the Go module cache's live tests against it, with `go test -tags livegoproxy` in `internal/proxy/gocache`. Their requests take a Go task's path: the filter inside the task, the proxy, and the cache. The cache checks every file with the real checksum database key. Only rootd's pinned dial, auditd and the filter's taint record are stand-ins. `TestLiveFacts` checks the three facts the cache relies on: a `.zip` answers `200` with no redirect, HTTP/2 works through the tunnel, and a version the Go team took down never answers `200` on `.info`. `TestLiveFill` fills the cache with one module in one task. A second task then gets the same bytes from the store with no upstream request. The step fails unless both tests passed. `TestLiveFill` fails until issue #445 is fixed: the cache reads the checksum database through `proxy.golang.org`, which does not serve it. No other job runs these tests, so the `lint` job vets them.
- The `ci` and `fuzz` jobs cache Go modules and builds, keyed on `go.sum`. The release build, `host-gates`, `release-gate` and `gofacts` start from a clean module download.
- `bios` uploads `.vm/gate-*.txt`, `.vm/gate-*.log`, `.vm/install.log` and `.vm/boot-*.log` as artifacts named `gate-<mode>-bios`, kept for 14 days. It never uploads `.vm/keys` or `.vm/id_vm`.

The `lint` job runs on the same events. It runs gofmt, `go vet` (also with the `livegoproxy` tag), staticcheck, shellcheck, `hack/docs-lint.sh` and govulncheck. Its last step fails if `gen/codes.golden` drops a line of its base, or changes one other than by adding to its end. Each line is a denial code and its `next`, then the code's `what` values, each with its own `next`. The base is a pull request's base branch, or the commit before a push to `main`.

CI cannot run the arm64 UEFI gates as written, because they need HVF on macOS. The milestone 2 and 3 host-service gates and the pinned dialing gate run on amd64 BIOS in `host-gates` instead. Each takes `uefi` (the default) or `bios` as its first argument, which picks the box `install` makes. `hack/powercut.sh` also assumes a podman machine.

The `ubuntu-26.04-arm` runner has no `/dev/kvm`. The probe step in `unit` printed `ls: cannot access '/dev/kvm': No such file or directory` on 2026-11-22, in ci run 44975721818. So arm64 VM gates cannot run there under KVM either.

The `unit` job runs as an unprivileged user, so the `internal/audit` tests that need `chattr +a` skip in its first `go test` run. The root step after it runs them. They also run on macOS, where `chattr` is a no-op, and on the box through `hack/audit-gate.sh`.

## Results at the time of writing

2026-11-29. The "Tested at" column names the commit on `main` each result comes from. Most milestone 1 results come from `e2e53af`, after the review fixes. A later rerun of six suites at `61acfc7`, which changes only `hack/vm.sh`'s install timeout, also passed. The milestone 2 results come from `fb89de4`, the last milestone 2 code commit. The milestone 3 results come from `ac68bc8`, the last milestone 3 code commit, and from the registry gate fix that merged as `8c9a5fc`. The milestone 4 results come from the regression after the milestone 4 review fixes, at `deb0ef9`, `7394cd9` (which adds the task env gate) and `8b2a87c` (the `rootd.db` fix). The milestone 4 follow-up results come from each pull request's branch before it merged. The results after the code review of `d7a5e8d` come from the regressions after its fixes, at `befd781`, `6998ef4` and `de7dbd6`. One `m4-tasks` rerun is at `7f96516`. A full regression ran at `0c6bc1b`, with one `m4-accounts` rerun at `0431ff1`. The milestone 5 results come from each pull request's branch before it merged, and from the last full regression, at `05f6077`, after the fixes of two reviews. A later commit can change a result, so rerun a gate before you rely on it.

The raw logs stay in the maintainer's local evidence store, not in the repo.

### Milestone 1

| Leg | Result | Tested at |
|---|---|---|
| Install, arm64 UEFI, Secure Boot on: `none`, `tpm2`, `tpm2+tang` (with the Tang-down boots) | Passed. `tpm2` and `tpm2+tang`: through the `install` step of `apply-gate.sh`. | `e2e53af` |
| Install, arm64 UEFI, Secure Boot off, direct kernel boot: `none` | Passed | `e2e53af` |
| Disk guard: `dup-serial` | Passed | `e2e53af` |
| Install, amd64 BIOS: `none`, `tpm2` | Passed on the Mac (TCG) at `c4ecfa6`. Passed in CI under KVM on every push to `main` from `3cdcca5` to `ad5338c`. | `c4ecfa6`, `ad5338c` |
| Install, amd64 BIOS: `tpm2+tang` | Not run | |
| Release gate, `RELEASE_TAG=v0.1.0 hack/gate.sh none` from `main`, arm64 UEFI, Secure Boot on (issue #99) | Stopped by the commit guard after the refusals, as it must on a commit other than the tag's. The first check block passed, 34 PASS, 0 FAIL, and so did the taken-names check. Firstboot downloaded v0.1.0 from GitHub over HTTPS and refused it twice, with nothing installed: its SHA-256 against the seed's zero pin, and the right pin with another key. The guard then powered the VM off. No release has been installed this way yet: that waits for the first signed release after this mode. | `0f0fa82`, on the branch for issue #99, before it merged |
| `os.apply` on arm64 UEFI: `cycles` (`tpm2`, `tpm2+tang`), `breaks` (`tpm2`) | Passed | `e2e53af` |
| `os.apply` on arm64 UEFI: `breaks` (`none`, `tpm2+tang`) | Passed | `9aa64ef`, then a fix branch before it merged |
| `os.apply` on arm64 UEFI: `cuts` (`tpm2`) | Passed | `c4ecfa6`. The cut right after `os apply` returns ran on a fix branch before it merged. |
| `os.apply` on amd64 BIOS: `cycles` and `breaks` in `tpm2` | Passed once | a fix branch before it merged |
| `os.apply` on arm64 UEFI: `proposed` in `tpm2` and `tpm2+tang`, with dracut 110-11ubuntu0.2 and busybox-initramfs 1:1.37.0-7ubuntu1.1 from `resolute-proposed` (issue #111) | Passed on 2026-11-30. `tpm2`: 89 PASS, 0 FAIL (67 install, 4 setup, 18 `proposed`). `tpm2+tang`: 96 PASS, 0 FAIL (72 install, 4 setup, 20 `proposed`). In each, the plan took only those five packages from the pocket. Both trials booted an initrd with busybox in it and unlocked by clevis. With Tang down, the box rebooted 489 s after the LUKS prompt, and unlocked with no input once Tang was back. | the branch for issue #111, before it merged |
| Power-cut fidelity, `none` | Passed: 1026 flushes checked, 0 failed. 4 replayed disks booted, 0 failed. | `9aa64ef` |
| Logged apply in `cuts` | Passed: each run replayed more than 1,000 writes to `/bootpart`, and none left GRUB without a bootable entry. Each of the 4 splits found also booted clean. | `c4ecfa6`. The split boots ran on a fix branch before it merged. |
| Several gates at once | Passed: four VMs at once, one per worktree | `e2e53af` |
| amd64 UEFI | Not run anywhere | |
| amd64 zero-touch image as an emulated USB stick, with no install | Two one-off probes. Under legacy BIOS (SeaBIOS), it reached GRUB and the live installer. Under UEFI with Secure Boot off (OVMF), it reached the installer kernel. | branches before they merged |
| Real hardware | Not run | |
| CI: `test` and `lint` | Passed on every push to `main` from `12b9e54`, which added `lint`, to `ad5338c`. Failed at `d375331`, the milestone 2 merge, for three causes: staticcheck SA4016; the `chattr` tests on an unprivileged runner; and govulncheck, which flagged 25 standard-library vulnerabilities in go1.26.0 (fixed by pinning `toolchain go1.26.11`); the staticcheck failure stopped `lint` before govulncheck, so it first showed on the next run. Fixed in the pull request for issue #45. The `chattr` tests run as root in `test` since issue #47. | `ad5338c`, `d375331` |

### Milestone 2

All on a fresh `none`-mode install, arm64 UEFI, Secure Boot on. Before the review fixes, all eight suites also passed once at `883f445`.

| Suite | Result | Tested at |
|---|---|---|
| `w3-firewall` | Passed: 54 PASS, 0 FAIL. `nft flush ruleset` repaired in 50 s. | `fb89de4` |
| `w3-auditd` | Passed: 111 PASS, 0 FAIL | `fb89de4` |
| `w3-rootd` | Passed: 104 PASS, 0 FAIL | `fb89de4` |
| `w3-quota-ntfy` | Passed: 54 PASS, 0 FAIL, in a second run. The first run at `fb89de4` was cut off mid-install by the harness clock, with no verdict. | `fb89de4` |
| Milestone 1 smoke: `gates-none`, `gates-tpm2-tang-down-typed-recovery`, `os-apply-cycles-tpm2`, `zero-touch-iso` | Passed | `fb89de4` |
| Milestone 2 gates on amd64 BIOS, in CI under KVM (`host-gates`), all on one `none`-mode install | Passed: `w3-firewall` 53, `w3-auditd` 61, `w3-rootd` 104 and `w3-quota-ntfy` 53 PASS, 0 FAIL each. The counts leave out the install, which the sockets gate ran. | the branch of pull request #178, before it merged |
| Milestone 2 gates in `tpm2`, `tpm2+tang` | Not run | |
| `go vet ./...` and `go test ./...` | Passed on the Mac | `fb89de4` |

### Milestone 3

All VM gates on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, with four VMs at once.

| Suite | Result | Tested at |
|---|---|---|
| `w4-registry` | Failed 1 check at `ac68bc8`: the gate itself expected 3 files in the release's `gen/`, and the release ships 6 (issue #66). rootd refused every planted mismatch. After the fix: 12 PASS, 0 FAIL. | `ac68bc8`; the rerun on a fix branch before it merged as `8c9a5fc` |
| `w4-agentboxd` | Passed: 30 PASS, 0 FAIL | `ac68bc8` |
| `w4-sockets` | Passed: 38 PASS, 0 FAIL, before and after a reboot | `ac68bc8` |
| Milestone 2 suites | Passed again: `w3-firewall` 54, `w3-auditd` 112, `w3-rootd` 104 and `w3-quota-ntfy` 54 PASS, 0 FAIL each | `ac68bc8` |
| Milestone 1 smoke: `gates-none`, `gates-tpm2-tang-down-typed-recovery`, `os-apply-cycles-tpm2`, `zero-touch-iso` | Passed | `ac68bc8`; `zero-touch-iso` at `008e121`, which adds only docs and the docs lint |
| Fuzz tests, short run | All 45 for 12 minutes at once on macOS: 43 passed and 2 crashed. Both bugs are fixed, each crash input is a committed test, and the 4 affected fuzz tests then ran 12 minutes each with no crash. | the pull request branch before it merged as `ac68bc8` |
| Fuzz tests, a 24-hour local run on macOS | Stopped after 5 h 25 min, when the host restarted. It wrote 4 crash inputs. One was a real bug: `ParseSetJSON` accepted a zoned IPv6 address. The other 3 came from the host running out of memory, not from the code. The fix and all 4 inputs merged in pull request #86 (issue #85). | `3706f96` |
| Fuzz tests, nightly `fuzz` runs on Linux | No crash. 45 of 46 fuzz tests ran 5 hours each at `a6897c0`, and 49 of 50 ran 3 hours each at `d7a5e8d`. Both times `FuzzScanSegment` skipped: its test needs `chattr`, which needs root on Linux. | `a6897c0`, `d7a5e8d` |
| Fuzz tests for the task image check, and `FuzzScanSegment` without root (issue #270) | On macOS, 10 minutes each with 3 workers. `FuzzCheck` crashed in 21 s on a real bug. An archive that ends inside an entry gave an error with no refusal code. It is fixed, the crash input is a committed test, and `FuzzCheck` then ran 10 minutes with no crash. `FuzzCheckParts`, `FuzzCheckRelease` and `FuzzScanSegment` ran 10 minutes each with no crash. In an `ubuntu:26.04` container, as a user without root, `FuzzScanSegment` no longer skips and fuzzes. | the branch of pull request #272, before it merged |
| CI: `internal/audit` as root | Passed: 28 PASS, 0 SKIP | `3b4c438` |
| `go vet ./...` and `go test ./...` | Passed on the Mac | `ac68bc8` |
| Milestone 3 gates on amd64 BIOS, in CI under KVM (`host-gates`), on the same install | Passed: `w4-registry` 11, `w4-agentboxd` 29 and `w4-sockets` 38 PASS, 0 FAIL each | the branch of pull request #178, before it merged |
| Milestone 3 gates in `tpm2`, `tpm2+tang` | Not run | |

### Milestone 4

The regression after the review fixes. Every VM gate ran on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, with four VMs at once. Before the review, each milestone 4 gate also passed once on its own pull request branch.

| Suite | Result | Tested at |
|---|---|---|
| `m4-accounts` | Passed: 34 PASS, 0 FAIL | `deb0ef9` |
| `m4-tasks` | Passed: 43 PASS, 0 FAIL | `deb0ef9` |
| `m4-attach` | Passed: 34 PASS, 0 FAIL, with Claude Code 2.1.330 | `deb0ef9` |
| `m4-taskenv` | Passed: 40 PASS, 0 FAIL. Its first two runs could not start, because the gate script was not on `main` yet. | `8b2a87c` |
| Agent CLI lockdown (issues #77, #120, #121, #123) | `m4-cli` 25 PASS, 0 FAIL, with Claude Code 2.1.330 and Codex 0.171.0. `m4-tasks` 55 PASS, 0 FAIL (a first run failed only the pause PID takeover check, on a race in the check itself; issue #169). Earlier on the branch, `m4-attach` 34 and `m4-taskenv` 40 PASS, 0 FAIL. `m4-cli` passed again, 25 PASS, after the rebase onto `2d7b1ea`. | `fb8c1af`; `m4-cli` also at `e3c4a42` |
| Podman setup checks (issues #124, #125, #149) | `m4-tasks` 54, `w3-rootd` 104, `m4-accounts` 34, `m4-attach` 34 and `m4-taskenv` 40 PASS, 0 FAIL | pull request #163, merged as `74a8ecc` |
| Task seccomp allowlist (issue #155) | `m4-tasks` 48, `m4-attach` 34 and `m4-taskenv` 40 PASS, 0 FAIL | pull request #161, merged as `448ba96` |
| Isolation probe (issue #106) | `m4-tasks` 61, `m4-taskenv` 40 and `w4-agentboxd` 30 PASS, 0 FAIL | pull request #167, merged as `758001f` |
| Session-home control paths, packfile token scan, taint keyed by N (issues #153, #154, #95) | `m4-attach` 34 PASS, 0 FAIL for each of #153 and #154. For #95: `m4-tasks` 61 PASS, `w3-auditd` 114 PASS, and `m4-accounts` and `m4-attach` 0 FAIL. A first `w3-auditd` run failed 1 check on a client race (issue #170). | pull requests #160, #162 and #159, merged as `e2bdd8a`, `2d7b1ea` and `b403d9b` |
| One safe workspace walker (issue #107) | `m4-attach` 36 PASS, 0 FAIL | pull request #174, merged as `201b15b` |
| Task-start snapshots and `task undo` (issue #103) | `m4-tasks` 69 PASS, 0 FAIL | pull request #176, merged as `48a56e4` |
| Quota fence (issue #79) | `m4-accounts` 47 PASS, 0 FAIL, and `w4-agentboxd` 30, at `c0f21cb`. `m4-tasks` 69 PASS, 0 FAIL on the final branch. Two `m4-accounts` reruns on the final branch stopped before the checks, on a firmware download error and a hung apt. | pull request #175, merged as `509eede` |
| Review fixes (issues #181 to #186) | On one tree that merged all six branches: `m4-tasks` 72, `m4-attach` 36, `m4-cli` 26 and `w4-agentboxd` 30 PASS, 0 FAIL. A first `m4-tasks` run failed only the pause PID takeover check (issue #169). A new amd64 CI test runs a 32-bit `socketcall(AF_VSOCK)` under podman: with seccomp off it gets a socket, and under the task profile it is killed with `SIGSYS`. | pull requests #187 to #192 |
| Milestone 2 and 3 suites after the CI changes (issue #100) | arm64: `w4-sockets` 38 and `w4-registry` 12 PASS, 0 FAIL; `w3-firewall` 54 then `w3-auditd` 61 PASS, 0 FAIL on one disk | pull request #178, merged as `4a13934` |
| Workspace credential scan (issue #104) | `m4-tasks` 78 PASS, 0 FAIL, with six new checks for the scan. `m4-attach` 36 and `m4-taskenv` 40 PASS, 0 FAIL. | pull request #196, merged as `d7a5e8d` |
| Task image checks (issues #102, #109) | `m4-image` 17 PASS, 0 FAIL, again on the last commit. `m4-tasks` 89, `m4-attach` 51, `m4-taskenv` 43 and `gates-none` 56 PASS, 0 FAIL. An earlier `m4-image` run failed only its "no failed units" check: the gate's rootd restarts had left ntfy at its start limit (issue #257). | pull request #258, merged as `befd781` |
| Milestone 3 suites | Passed again: `w4-registry` 12, `w4-agentboxd` 30 and `w4-sockets` 38 PASS, 0 FAIL each | `7394cd9` |
| Milestone 2 suites | `w3-firewall` 54, `w3-auditd` 114 and `w3-quota-ntfy` 54 PASS, 0 FAIL each. `w3-rootd` failed 2 checks at `7394cd9`: `rootd.db` was world-readable, because reconcile now creates it first, and two new tables were not STRICT (issue #150). After the fix: 104 PASS, 0 FAIL. | `7394cd9`; `w3-rootd` at `8b2a87c` |
| Milestone 1 smoke: `gates-none`, `gates-tpm2-tang-down-typed-recovery`, `os-apply-cycles-tpm2`, `zero-touch-iso` | Passed | `deb0ef9` |
| Inbound firewall (issue #80) | `w3-firewall` 72 PASS, 0 FAIL, with the new inbound checks. A first run failed only the `tailscale0` check, a bug in the gate's own probe. `w3-rootd` 104 and `w3-quota-ntfy` 54 PASS, 0 FAIL. The `hack/gate.sh none` install inside `w3-quota-ntfy` passed with the default SSH ranges. Two standalone `gates-none` runs stopped early, both times because the host slept. | pull request #172, merged as `8c1d428` |
| Milestone 4 gates in `tpm2`, `tpm2+tang`, amd64 BIOS | Not run | |
| `go vet ./...` and `go test ./...` | Passed on the Mac | `8b2a87c` |
| Code review of `d7a5e8d` (issues #197 to #224) | 232 findings: 12 high, 53 medium and 167 low. 31 merged pull requests between #225 and #259 fixed all 12 high, 49 medium and 4 low findings. Pull request #234 fixed the other 4 medium findings. Pull request #264 fixed 6 low findings in the docs, and pull request #266 fixed 8 low findings in rootd. The other 149 low findings stay open in issues #209 to #224, one per area of the code. | reviewed at `d7a5e8d`; fixes on `main` by `de7dbd6` |
| Regression after the review fixes | Each VM gate ran on a fresh arm64 UEFI install with Secure Boot on: `tpm2+tang` mode for `gates-tpm2-tang-down-typed-recovery`, `tpm2` for the two `os-apply` suites, and `none` for the rest. `gates-none` 56, `gates-tpm2-tang-down-typed-recovery` 71, `os-apply-cycles-tpm2` 104 and `os-apply-breaks-tpm2` 113 PASS, 0 FAIL. `w3-firewall` 79, `w3-auditd` 117, `w3-quota-ntfy` 59, `w4-agentboxd` 30 and `w4-sockets` 38 PASS, 0 FAIL. `m4-accounts` 46, `m4-tasks` 89, `m4-attach` 51, `m4-taskenv` 43, `m4-cli` 26 and `m4-image` 17 PASS, 0 FAIL. `zero-touch-iso` passed. `w3-rootd`, `w4-registry` and the amd64 `host-gates` run each hung at the first rootd start refusal: systemd restarted rootd forever instead of failing the start (issue #256). | `befd781` |
| After the fix for issue #256 (pull request #259) | `w3-rootd` 114 and `w4-registry` 12 PASS, 0 FAIL on arm64 UEFI. `host-gates` on amd64 BIOS, in CI run 45696822759: sockets 38, registry 11, agentboxd 29, firewall 78, audit 61, rootd 114 and quota-ntfy 58 PASS, 0 FAIL. The counts after the sockets gate leave out the install, which the sockets gate ran. | `6998ef4` |
| The race detector in CI (issue #262) | On the Mac, `go test -race ./internal/rootd/` reported 12 data races, and 5 tests failed. All 12 were in the test rig's fake auditd, not in rootd. `task.stop` sends some audit records, each from its own goroutine, and the fake saved them with no lock. After the fix, `go test -race ./...` passed on the Mac and on the amd64 and arm64 CI runners, Linux-only tests included. CI's `unit` job now runs it on both. | pull request #263, merged as `132eeff` |
| ntfy start limit (issue #257) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `w3-quota-ntfy` 62 PASS, 0 FAIL, with 3 new checks. ntfy has no start limit, and restarts 2 s after a failure. After 8 rootd restarts in a row, the first 6 within 10 s, ntfy is up, and an alert queued after them reaches it. On another install of the branch, with systemd's default start limit put back, the same 3 checks failed. systemd left ntfy failed, and the alert stayed in rootd's queue. | the branch of pull request #265, before it merged |
| Drain at stop, grant acknowledgments, witness budget, resolve fuzzing (issue #222) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `m4-tasks` 90, `w3-rootd` 114 and `m4-taskenv` 44 PASS, 0 FAIL. Two earlier `m4-taskenv` runs failed only the rootd restart check: its plain restart also restarted the agent's user manager, which ended the task. The check now restarts rootd alone. | the branch of pull request #234, before it merged |
| Refused egress grants, the undo hold, unreadable cgroup and `/proc` files, the monotonic task deadline, chain and probe checks, admins with no passwd entry (issue #222) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `m4-tasks` 92, `m4-attach` 51, `w4-agentboxd` 30, `w3-rootd` 114 and `m4-taskenv` 44 PASS, 0 FAIL. The `m4-tasks` count includes the new checks for refused grants. | the branch of pull request #266, before it merged |
| The pause PID takeover check (issue #169) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `m4-tasks` 92 PASS, 0 FAIL. Then the box ran 8 busy loops on its 4 vCPUs. The takeover check and the two checks after it passed 20 rounds in a row. Under that load, the old check read a root owner in 2 of 300 tries, and the new one in 0. A new root test, `TestTasksGatePIDTakeover`, runs the check with a slow `setpriv`. It fails on the old check and passes on the new one. | the branch of pull request #267, before it merged |
| Regression after pull requests #234 and #263 to #266 | Two rounds of four VMs at once, each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on. `gates-none` 56, `w3-rootd` 114, `w3-quota-ntfy` 62, `w4-registry` 12, `w4-agentboxd` 30, `m4-attach` 51 and `m4-taskenv` 44 PASS, 0 FAIL. `m4-tasks` failed only the pause PID takeover check, on a race in the check itself (issue #169): 91 PASS, 1 FAIL. After the fix in pull request #267, `m4-tasks` passed: 92 PASS, 0 FAIL. | `de7dbd6`; `m4-tasks` again at `7f96516` |
| Broker answers the forwarders lost (issue #168) | `TestReverseProxyRetryAndUnavailable` and the new `TestReverseProxyEarlyAnswer` each passed 500 runs on macOS with the race detector, and 600 runs under CPU load. Under that load, the old forwarder failed `TestReverseProxyRetryAndUnavailable` in 3 of 600 runs. On Linux arm64 under CPU load, each passed 504 runs. Before the fix, a loop of the first request got the stray 503 in 284 of 72,000 tries on macOS, and in 8 of 36,000 on Linux. After it, none did. On the old forwarder, `TestReverseProxyEarlyAnswer` failed 20 of 20 runs. CI passed both tests on amd64 and arm64, with the race detector. | the branch of pull request #271, before it merged |
| Review of `main` at `1bdc22f`, after the fixes for issues #222 and #168 (issue #273) | The review confirmed 16 findings, in rootd's stop and start, the egress grant checks, one test and the docs. With one duplicate merged, issue #273 lists 3 medium and 12 low. Pull requests #274 (docs only) and #275 (code, gates and docs) fixed all of them. | reviewed at `1bdc22f`; fixes on `main` by `0c6bc1b` |
| The stop, the start order, start refusals and grant checks (issue #273) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `m4-accounts` 51 PASS, 0 FAIL. Its new checks restart rootd in the middle of an `agent add`. The add finishes, with an executed audit RESULT, and a request during that wait is refused `stopping` at once. On the same box, `m4-tasks` then passed its 91 checks and `m4-accounts` its 50. `m4-taskenv` 44 and then `m4-attach` 50 PASS, 0 FAIL on another install. On a third, one gate after another: `w4-registry` 12, `w3-auditd` 62, `w3-rootd` 114 and `m4-tasks` 91 PASS, 0 FAIL. There `m4-accounts` failed only its own "no failed units" check, once, before the gate named failed units in its log; the reruns above passed. The new `w3-auditd` check finds that the shutdown stopped rootd before auditd. The amd64 host gates in CI run 45797054979: sockets 38, registry 11, agentboxd 29, firewall 78, audit 62, rootd 114 and quota-ntfy 61 PASS, 0 FAIL. | the branch of pull request #275, before it merged |
| A user manager left failed by a remove during its start (issue #276) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `m4-accounts` 52 PASS, 0 FAIL. Its new check removes an agent while its user manager is held in `ExecStartPre`. The stop fails the unit, and the removal resets it, so no failed unit is left. At `0c6bc1b`, before the fix, `m4-accounts` failed only its "no failed units" check before the reboot. The failed unit was the user manager of the agent that the #273 checks remove. | the branch of pull request #278, before it merged |
| rootd's start job timeout (issue #277) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on: `w3-rootd` 115 PASS, 0 FAIL. Its new check finds the 3 min start job timeout in systemd's view of rootd's unit. At `0c6bc1b` the setting sat in the wrong section of the unit file. systemd ignored it, so the unit had no timeout. The gate's rootd journal now has no unknown key warning. | the branch of pull request #279, before it merged |
| Regression after pull requests #271, #272, #274 and #275 | Up to four VMs ran at once. Each VM gate ran on a fresh arm64 UEFI install with Secure Boot on. The mode was `tpm2+tang` for `gates-tpm2-tang-down-typed-recovery`, `tpm2` for the two `os-apply` suites, and `none` for the rest. `gates-none` 56, `gates-tpm2-tang-down-typed-recovery` 71, `os-apply-cycles-tpm2` 104 and `os-apply-breaks-tpm2` 113 PASS, 0 FAIL. `w3-firewall` 79, `w3-auditd` 118, `w3-rootd` 114, `w3-quota-ntfy` 62, `w4-registry` 12, `w4-agentboxd` 30 and `w4-sockets` 38 PASS, 0 FAIL. `m4-tasks` 92, `m4-attach` 51, `m4-taskenv` 44, `m4-cli` 26 and `m4-image` 17 PASS, 0 FAIL. `zero-touch-iso` passed. The amd64 host gates in CI run 45840979450: sockets 38, registry 11, agentboxd 29, firewall 78, audit 62, rootd 114 and quota-ntfy 61 PASS, 0 FAIL. `m4-accounts` failed only its "no failed units" check before the reboot: 50 PASS, 1 FAIL (issue #276). Its logs also showed that systemd ignored rootd's start job timeout (issue #277). After the fixes in pull requests #278 and #279, `m4-accounts` passed: 52 PASS, 0 FAIL. The other suites did not run again. Besides tests and gate checks, the two fixes change only agent removal and one setting in rootd's unit. | `0c6bc1b`; `m4-accounts` again at `0431ff1` |

### Milestone 5

| Suite | Result | Tested at |
|---|---|---|
| `m5-dial` (issues #20, #145) | Passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 53 PASS, 0 FAIL. The hook check ran against the box's own systemd-resolved, which asked the gate's hook and never asked DNS. `w3-rootd` passed again with the new resolver checks: 115 PASS, 0 FAIL. | the branch of pull request #298, before it merged |
| `m5-proxy` (issues #17, #282) | Passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 84 PASS, 0 FAIL, in 13 min, after the proxy moved to the shared dialer. Its install step passed 56. The npm install through the proxy took 840 ms. The run before that move also passed 84. The first run in development failed 20 checks, all in the gate script: the release's task image has no `npm` or `pip`, two helpers reused the rebinding loop's variable, and the drop counter missed numeric uids. The tasks, task env and agent CLI gates now stop the release's proxy while their stand-ins run. On fresh installs, `m4-tasks` passed 92 and `m4-cli` 26, 0 FAIL. On the box of the run before the move, the `m4-taskenv` checks passed 43, 0 FAIL. | the branch of pull request #300, before it merged |
| `m5-keys` (issues #18, #108, #115) | Passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 70 PASS, 0 FAIL, in 20 min after the install. Its install step passed 56. The run covered the `apply` step too: three `os apply` cycles that re-installed one package and loaded the key again from the clone, and after the third commit the retention prune of the oldest generation left a restarted broker still loading the key. The tasks, task env and agent CLI gates now stop the release's keys broker with the proxy's while their stand-ins run. | the branch of pull request #302, before it merged |
| `m5-git` (issues #19, #105, #108, #291) | Passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 42 PASS, 0 FAIL, in 10 min with the install, whose step passed 56. This run follows the rebase onto the proxy and keys brokers: the git service dials through the shared dialer, loads the token that `secret set` stored, runs its own seccomp filter, and takes its daily push cap from `budget set`. The run before it, at `f2da1d4`, failed only the 404 floor's timing check: curl saw 188 ms. chrony was slewing the fresh boot's clock, and curl times on a clock that the slew doesn't move, unlike the service's. The gate now times that request on the service's own clock, and saw 204 and 210 ms. Run a second time on the same box, the gate fails its merge taint check: the first run's taint on `main` stays, by design. Before the rebase, it passed at `823f6bb` with 40 PASS. | `65c9082`, on the branch of pull request #305, before it merged |
| `m5-keys` again (issues #105, #291) | Passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 73 PASS, 0 FAIL, in 17 min with the install, whose step passed 56, and the `apply` step. Three checks are new: a model request with the task's canary in its body, raw or base64, reached the vendor and raised one alert and one taint for its task, though the task sent it twice. A clean request raised none, though its auth header held the canary. The Claude Code and Codex tasks raised no canary alert either. | `0022a1e`, on the branch of pull request #305, before it merged |
| `m5-gocache` (issues #21, #286, #299, #301) | Passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 75 PASS, 0 FAIL, in 14 min with the install, whose step passed 56. The second Go task's `go mod download` took 132 ms, against 11.4 s for the first. It is the first passing run, and the first against the release's own proxy instead of a stand-in. The first run against that proxy failed 15 checks, from one real bug and four bugs in the gate script. The real bug: the proxy's unit sets a umask for its 0660 sockets, and under it the cache made its directories with no search bit, so it stored no file and every request fell back to the tunnel. The gate script matched the proxy's log lines without their timestamp, gave an nft chain a keyword for a name, put the test builds' log where they could not write, and lost a loop variable in a helper. A second run on the same box failed 2 checks, both in the gate script. | `032c9e1`, on the branch for issue #21, before it merged |
| `m5-proxy` again (issue #299) | Passed on the box of that `m5-gocache` run, with the proxy that serves the cache and installs its own seccomp filter: 83 PASS, 0 FAIL for `checks`. | `032c9e1`, on the branch for issue #21, before it merged |
| `m5-keys` again (issue #21) | Passed on the same box, with its own release of the branch: 60 PASS, 0 FAIL for `checks`. One check is new: with `HTTPS_PROXY` and `NO_PROXY` set, the Claude Code and Codex tasks sent the proxy no request. | `c878be3`, on the branch for issue #21, before it merged |
| `m5-gocache` as its suite, from a fresh worktree (issue #21) | The first run failed 1 of 75 checks, at `2d8c0fd`. The failed check stops agentboxd and expects `go` to use the tunnel. It stopped agentboxd before the task had fetched its prompt, which agentboxd keeps in memory. So the task got no prompt and ended with no result. The check now waits until the task's script runs. The second run passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on: 75 PASS, 0 FAIL, in 13 min with the install, whose step passed 56. `m5-proxy` `checks` then passed on the same box: 83 PASS, 0 FAIL. The second Go task's `go mod download` took 125 ms, against 11.4 s for the first. | `005ebc4`, on the branch for issue #21, before it merged |
| Fuzz tests for the Go module cache (issue #21) | On macOS, 10 minutes each with 2 workers, all four at once: `FuzzRequest`, `FuzzInfo`, `FuzzZip` and `FuzzSumdb`. No crash. | `b99f6b4`, on the branch for issue #21, before it merged |
| Nightly fuzz schedule (issue #294) | GitHub runs at most 20 of this account's hosted jobs at once. The first nightly run had no job limit of its own and held exactly 20, at `a6897c0`. A replay put the 2,483 `ci`, `wiki`, `host-gates`, CodeQL and Dependabot jobs of 2026-11-22 to 2026-11-29 beside a fixed number of fuzz jobs. Beside 9, the longest wait was 2.9 minutes, and 11 minutes at twice that load. Beside 12 fuzz jobs it was 8 minutes, and beside 13 it was 13 minutes. The replay starts jobs in the order they arrive. Beside 8 fuzz jobs it gave 2.5 minutes, where a real CodeQL job waited 3.7. In the nightly run at `00ce56f`, with 3 hours per test, 56 tests got 11.6 to 12.0 CPU-hours each. Six got less: `FuzzHandle` 3.6, `FuzzZip` 5.1, `FuzzRequest` in `internal/rootd` 5.2, `FuzzCheckRelease` 6.3, `FuzzCheck` 9.5 and `FuzzCheckParts` 10.0. `FuzzParseSSHFrom` failed with no crash input (issue #337). | Actions runs of 2026-11-22 to 2026-11-29, CodeQL run 45552457879; `fuzz` run 46130348809 at `00ce56f` |
| Regression for pull request #305 | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 56. `m4-tasks` 92 and `m4-taskenv` 44 PASS, 0 FAIL: their exact listings of a fresh task's home now include the canary's decoy files. `m4-cli` failed one check, 25 PASS and 1 FAIL: its pinned list of Claude Code's tools predates the keys broker, whose tasks turn Claude Code's experimental betas off, and with them tool search (issue #306). With the pin fixed, `m4-cli` passed: 26 PASS, 0 FAIL. | `0022a1e`; `m4-cli` again at `5cd013f` |
| `m5-dial` and `w3-rootd` again (issue #314) | Each passed on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 56. `m5-dial`: 61 PASS, 0 FAIL, in 13 min with the install. Eight checks are new: the box took a SLAAC address under a prefix the router announced off-link, with no route for that prefix, and rootd refused a neighbor in it as `own_prefix`; it also refused the box's own IPv4 and an on-link IPv4 neighbor inside NAT64 addresses. `w3-rootd`: 118 PASS, 0 FAIL, in 12 min with the install, after its own IPv6 moved out of a test name's /64. | `bb94f71`, on the branch for issue #314, before it merged |
| Code review of `main` at `dfbc4bd` (issues #313 to #317) | The review covered `secret set`, the resolver, the keys broker, the git service and the Go module cache's tests. Pull requests #318 to #322 fixed every finding, each with a test or a gate check. Pull requests #324, #326 and #328 fixed four races in unit tests (issues #323, #325, #327 and #329). | reviewed at `dfbc4bd`; fixes on `main` by `00ce56f` |
| Review of the brokers after those fixes (issues #330 to #332) | 7 findings, in rootd's `secret set` and agent names, the git service's fetch taint and push outcome, and the keys broker's local model, server tools and replay corpus. Pull requests #333 to #335 fixed all 7, each with a test that fails on the old code. On their branches, `m4-accounts` 52 and `m5-keys` 75 PASS, 0 FAIL, and `m5-git` passed every check. The keys gate's stand-in now answers each CLI's first request with a tool call, so the replay corpus holds a tool turn of Claude Code and of Codex. | the branches of pull requests #333 to #335, before they merged |
| Regression at `05f6077`, after both reviews | Every suite passed, three of them on a second run, each VM gate on a fresh arm64 UEFI install with Secure Boot on. The mode was `tpm2+tang` for `gates-tpm2-tang-down-typed-recovery`, `tpm2` for the two `os-apply` suites and `m5-keys-tpm2`, and `none` for the rest. Each install step passed 56, or 66 in `tpm2`. Milestone 5: `m5-dial` 61, `m5-proxy` 84, `m5-gocache` 77 (and `m5-proxy` `checks` 83 on the same box), `m5-keys` 75, `m5-keys-tpm2` 76 and `m5-git` 44 PASS, 0 FAIL. Milestone 4: `m4-accounts` 52, `m4-tasks` 92, `m4-attach` 51, `m4-taskenv` 44, `m4-cli` 26 and `m4-image` 17 PASS, 0 FAIL. Milestones 2 and 3: `w3-firewall` 79, `w3-auditd` 118, `w3-rootd` 118, `w3-quota-ntfy` 62, `w4-registry` 12, `w4-agentboxd` 30 and `w4-sockets` 38 PASS, 0 FAIL. Milestone 1: `gates-none` 56, `gates-tpm2-tang-down-typed-recovery` 71, `os-apply-cycles-tpm2` 104 and `os-apply-breaks-tpm2` 113 PASS, 0 FAIL, and `zero-touch-iso` passed. The amd64 host gates in CI run 46257885364: install 55, sockets 38, registry 11, agentboxd 29, firewall 78, audit 62, rootd 118 and quota-ntfy 61 PASS, 0 FAIL. The three first runs that did not pass: `gates-none` stopped in the install, when curtin's `apt-get update` failed. The first `m4-taskenv` run did not pass, and its rerun replaced the log. The first amd64 host gates run, CI run 46253801304, failed only the audit gate's `SO_PEERCRED` check, 451 PASS and 1 FAIL, on the client race of issue #170: the client got a broken pipe before it read auditd's `NOT_ALLOWED`. | `05f6077` |
| Nightly fuzz at `05f6077` (issues #337, #367) | 61 of the 63 jobs passed, 3 h each. `FuzzRequest` in `internal/rootd` failed on a worker hang, 17 minutes in, after 13 s at 0 runs a second. Its input passes when replayed on macOS (issue #367). `FuzzParse` in `internal/rootd/nl` ended with `context deadline exceeded` and wrote no crash input (issue #337). Under the hang rule above, `05f6077` does not pass the 24 h gate. | `fuzz` run 46247033588 at `05f6077` |
| The two nightly hang inputs on Linux (issue #367) | The inputs are `cefceaf13b02c95a` of `FuzzCheckParts` in `internal/image`, from `fuzz` run 45797198674, and `f2bcbecfb480f1a5` of `FuzzRequest` in `internal/rootd`. On `ubuntu-26.04` amd64 and arm64, each passed 200 of 200 runs under `go test -race`. Each also passed 200 of 200 runs as a bare test binary, with `GOTRACEBACK=all` and a 60 s timeout. No run raced or timed out, so there was no goroutine dump. Each test then fuzzed for 10 minutes from its nightly corpus, alone and beside a process that writes and syncs 4 GiB files in a loop. With the busy disk, `FuzzCheckParts` ran 21 times fewer inputs and `FuzzRequest` 46 times fewer, and neither test hung. The cause is still unknown, so the hang rule above stands. A dispatched `fuzz` run with the replay step, at 1 minute per test, passed all 63 jobs. | runs 46415431545 at `03eccf6` and 46416885113 at `ffba855`, from temporary branches; `fuzz` run 46422357045 at `0449088`, on the branch of pull request #388, before it merged |
| `m5-proxy`, `w4-agentboxd` and `m5-gocache` for the connection and head caps (issues #115, #285) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 56. `m5-proxy`: 91 PASS, 0 FAIL. A CONNECT head over 16 KiB got `431` at once, a head that stopped got `408` after 10.0 s, and a head cut short got no reply. With 64 tunnels held, a 65th CONNECT on the proxy socket got `429 CAP_REACHED{connections}` at once. Through the forwarder, a 65th CONNECT got its tunnel 2.6 s after it was sent, once a held tunnel closed at 2 s, and `429` after 5.5 s with every tunnel held. npm held 25 tunnels open at once against the registry's 1 s delay. `w4-agentboxd`: 33 PASS, 0 FAIL; a ninth gate connection got `CAP_REACHED{connections}` at once and closed, and another task's socket answered. `m5-gocache`: 78 PASS, 0 FAIL, and `m5-proxy` `checks` on the same box 90; a cold `go mod download` with `GOMAXPROCS=128` filled all 128 files through the cache, and the proxy refused no connection. `m4-taskenv` 44 and `m4-tasks` 92 PASS, 0 FAIL. | `9f8427d`, on the branch of pull request #376, before it merged |
| `m5-proxy` and `m4-taskenv` for the forwarders' denial log (issue #223) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57. `m5-proxy`: 91 PASS, 0 FAIL. In the task, `agentbox why` showed the deputy host's refusal as `EGRESS_NOT_ALLOWLISTED{deputy_host}`, with `agentbox egress allow` for a human to run. Before the fix it showed a `net.allow_domain` ask. With every tunnel held, the forwarder's `429` showed `CAP_REACHED{connections}`, "over a cap of 64" and "retry after 1000 ms". Before, it showed "over a cap of ?" and a human remedy. `m4-taskenv`: 44 PASS, 0 FAIL. | `1eab48d`, on the branch of pull request #398, before it merged |
| `m5-dial` under the release's keys broker and git service, and on amd64 BIOS (issue #296) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57: `m5-dial` 76 PASS, 0 FAIL, in 22 min with the install. The keys broker's six model requests got 200 past a reset to the next address, 200 over IPv6 alone, `504 KEYS_UPSTREAM{timeout}` after 10.03 s for a dropped SYN, 200 after 5.03 s for a dropped SYN and then a good address, 200 from DNS's address with a conflicting `/etc/hosts` line, and `502 KEYS_UPSTREAM{unreachable}` for a trusted certificate of another name. The git service's `remote set` failed on GitHub's redirect, and rootd was never asked for its target. A build whose keys broker looks names up itself and whose git service follows redirects failed 8 of the 9 new checks. The amd64 host gates in CI run 46519346160, with the dialing gate last: install 56, sockets 38, registry 11, agentboxd 32, firewall 87, audit 62, rootd 118, quota-ntfy 61 and dialing 76 PASS, 0 FAIL. With the dialing gate before quota-ntfy, quota-ntfy failed: its agent made it fail `no failed units` (issue #409), and with the agent removed it hung (issue #412). | `0838126`, on the branch of pull request #411, before it merged |
| `w3-quota-ntfy` and `m5-git` with the git service under the quota fence (issue #311) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57. `w3-quota-ntfy`: 62 PASS, 0 FAIL. `m5-git`: 44 PASS, 0 FAIL. Neither run raised the fence. `TestQuotaFence` checks that the fence freezes the git service and refuses approvals and `remote set` with `BUSY`. | `w3-quota-ntfy` at `769eae2` and `m5-git` at `dd190a9`, on the branch of pull request #422, before it merged |
| `m5-proxy` and `m5-keys` for an attach session's refusals (issue #90) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57. `m5-proxy`: 91 PASS, 0 FAIL. `m5-keys`: 78 PASS, 0 FAIL, with the `apply` step. Both still run tasks only: rootd makes no session socket until the rest of issue #90 lands. Unit tests cover the refusals. On a session's socket, every CONNECT got 403 `EGRESS_NOT_ALLOWLISTED{session}`, or 400 `llm_vendor` for a vendor host. `/_cache/` got a bare 404 or 405. Nothing dialed, tainted or reached the cache. | `9d655fa`, on the branch of pull request #424, before it merged |
| The Go module cache against the real `proxy.golang.org`, on a GitHub-hosted runner (`gofacts`, issues #309 and #445) | `TestLiveFacts` passed. Through the proxy's tunnel, the `.zip` of `golang.org/x/text v0.3.0` answered `200` over HTTP/2, with no redirect. The TLS handshake picked `h2`. `github.com/boltdb-go/bolt v1.3.1`, a backdoored module the Go team took down, answered `403 Forbidden` on `.info`, with the body `SECURITY ERROR`. That refuses it, since the filter's live check accepts only `200`. `sum.golang.org` still holds the version's checksum line, so the proxy once served it. `TestLiveFill` failed. Every path under `proxy.golang.org/sumdb/sum.golang.org/` answered `404`, and `sum.golang.org` itself answered `200`. So the cache's checksum check failed, and it stored nothing (issue #445). | `gofacts` run 46590889443, on the branch of pull request #444, before it merged |
| `w4-agentboxd` and `m4-tasks` for the probe state across an agentboxd restart (issue #221) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57. `w4-agentboxd`: 32 PASS, 0 FAIL. `m4-tasks`: 95 PASS, 0 FAIL. Its new check restarts agentboxd while a task waits after its probe passed. The task then posts a probe failure itself. It failed, the new agentboxd did not pass the failure on, and rootd raised no alert. The first `m4-tasks` run failed 1 check: 2 of the 20 timed launches took 334 and 380 ms. Minutes after the run, the host's load average was 53, on 18 CPUs. The last 33 launches that run logged had a median of 109 ms, against 26 to 53 ms in five earlier runs. In the rerun, their median was 35 ms, and the slowest took 173 ms. | `88daecd`, on the branch of pull request #443, before it merged |
| `m5-git` and `w3-auditd` for GitHub reads (issue #288) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57. `m5-git`: 53 PASS, 0 FAIL. Four checks are new. While the stand-in for GitHub held the read's request for issue 7, the reading task was already tainted and had no byte of the reply. Then the task had the issue and the pull request. The issue body's marker was in no audit record or journal line, and each result record kept only the text's hash and length. Another agent's remote and a missing one gave the same `NOT_FOUND_OR_NOT_OWNED`, 202 and 201 ms after the request. The git service asked for no timeline or events. `w3-auditd`: 119 PASS, 0 FAIL. | `cbe493c`, on the branch of pull request #472, before it merged |
| `m5-keys`, `m4-attach`, `m5-proxy` and `m5-gocache` for an attach session's model route and sockets (issue #90) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 57. `m5-keys`: 95 PASS, 0 FAIL, with the `apply` step. Attach sessions with Claude Code's `-p`, Codex's `exec` and an interactive Claude turn reached the stand-in through the keys broker. Each used the box key and a trace of its own, and got 0 refusals. In a bash session, the proxy socket refused every CONNECT with `EGRESS_NOT_ALLOWLISTED{session}` or `llm_vendor`. Its `/_cache/` answered a bare `404` and `405`. The session's sockets rebound across a restart of both brokers and were gone at its end. After rootd was killed mid-session, its start revoked the session's sockets, and `attach rescan` stopped it. Two earlier runs on the branch failed on gate bugs, which the branch fixed. At `de28d3f`, 10 checks failed. The interactive Claude session never ended: its Ctrl-C presses came a second apart, too slow for Claude Code's double press. Each later session was then refused while it ran. At `01728fb`, 1 check failed: it hashed the Go module cache store after the gate's own proxy restart, which sweeps the stores. `m4-attach`: 51 PASS, 0 FAIL. Its Claude sessions reached the keys broker, which has no key on that box. `m5-proxy`: 94 PASS, 0 FAIL. `m5-gocache`: 80 PASS, 0 FAIL, and `m5-proxy` `checks` on the same box 93. | `33a506f`, on the branch of pull request #460, before it merged |
| Fuzz tests for the git service (issues #366, #479) | On macOS, 10 minutes each with 3 workers, all three at once: `FuzzWants`, `FuzzParseRefUpdates` and `FuzzCredential`. No crash. Before the fix, `FuzzParseRefUpdates`' seeds failed. The push hook cut a trailing Unicode space, such as U+00A0, off a branch name. So a push to such a name passed the namespace check. git created the full name, and no taint record named it (issue #479). | `a6683e1`, on the branch for issue #366, before it merged |
| `m4-attach` for the files a git config includes (issue #193) | On a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 58: 54 PASS, 0 FAIL. Three checks are new. Git read an alias through two includes: the repo's config named a file, and that file named another. The attach named `.git/config` and both included files. Once acknowledged, an edit to the second file alone refused the next attach, naming only it. A first run, at `e6c6e80`, stopped in the install step: the guest could not resolve the Ubuntu archive for `apt-get install ntfy`. | `8a21150`, on the branch of pull request #478, before it merged |
| `m4-accounts`, `m5-proxy` and `m5-git` for what a removed agent leaves behind (issue #363) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 58. `m4-accounts`: 54 PASS, 0 FAIL. Two checks are new. Removing an agent moved its allowlist and its private module paths into its archive, and the git service moved its repo dir to `git/.retired/<name>#<N>`. Adding the name again deleted an allowlist left in the egress dir, and logged it. The first run failed those two checks on a gate bug: it wrote the allowlist before the egress dir existed, which rootd makes at the first egress edit. `m5-proxy`: 98 PASS, 0 FAIL. `m5-git`: 67 PASS, 0 FAIL. Its grants on the proxy's list still scanned the workspace. | `m4-accounts` and `m5-proxy` at `862b374`, `m5-git` at `38bd07d`, on the branch of pull request #470, before it merged; the first `m4-accounts` run at `4bd40f0` |
| `m4-accounts` and `w3-quota-ntfy` for accounts and the disk reserve (issue #209) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 58. `m4-accounts`: 66 PASS, 0 FAIL. Twelve checks are new. A removal moved an undo leftover beside the workspace into the archive. It also moved the root-owned stores an add cut short left, one of them in no quota group. Adding the name again gave new stores, in the new quota group alone. A later accounts run kept the new agent's linger file. With quotas turned off, rootd said fenced, froze the agent's slice and logged one alert. Reconcile turned quotas back on. The stores, a snapshot and an undo leftover were back in the agent's quota group, with the 64 MiB its add asked for, and the archives were straight under `2/0`. rootd's next check thawed. A subvolume in `data/` outside `2/0` stopped reconcile, which passed once it was deleted. `w3-quota-ntfy`: 76 PASS, 0 FAIL. | `e8629ae`, on the branch of pull request #489, before it merged; the first `m4-accounts` run, at `a194c97`, passed without the store in no quota group |
| `m4-cli` and `m4-attach` for the admin's name and email (issue #137) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 58. `m4-cli`: 33 PASS, 0 FAIL. Seven checks are new. A made-up name and email were set in four places: the admin's full name, the system's and the admin's git identity, and a seeded SSH key's comment. A scan in a task found neither in any file or process environment the task could read. The task's git config named neither. The Claude Code and Codex tasks' model requests carried their CLI's `User-Agent` and neither string, headers included. The same held for Claude Code and Codex run by hand in an attach session, whose requests came through the session's own keys socket. That session's environment and git config named neither, and session-home held neither. `m4-attach`: 54 PASS, 0 FAIL. | `7ef9ea4`, on the branch of pull request #484, before it merged |
| `m4-taskenv` and `m5-proxy` for the task image's pins (issue #283) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 58. `m4-taskenv`: 44 PASS, 0 FAIL. `m5-proxy`: 100 PASS, 0 FAIL. Each built `image/task` on the box from the base image's digest, the Ubuntu archive snapshot and `mise.lock`, with `locked = true`. The snapshot is apt's only source, and locked mode fails on a tool with no lock entry. In `m4-taskenv`, a task ran the pinned Go 1.27.4. | `m4-taskenv` at `181b2d0`, `m5-proxy` at `db00933`, on the branch of pull request #488, before it merged |
| `m4-tasks` and `m4-attach` for the credential scan's acknowledgments and names (issue #224) | Each on a fresh `none`-mode install, arm64 UEFI, Secure Boot on, whose install step passed 58. `m4-tasks`: 99 PASS, 0 FAIL. Three checks are new. Acknowledged again, the token's task started and completed. A different token written at the same file and line then refused the next task, after a `pypi.org` grant scanned again: the refusal named the file, never the token. A token only in a file name refused the next task, shown as `(a name holding a github-pat)`, and no reply, journal, audit file or `rootd.db` held it. `m4-attach`: 54 PASS, 0 FAIL. | `m4-tasks` at `4f475a4`, `m4-attach` at `dc7c24c`, on the branch of pull request #493, before it was rebased and merged |

## Troubleshooting

- **`vm.sh: install failed or timed out; see .../.vm/install.log`.** Search `install.log` for `An error occurred`. Failures seen so far: package downloads from the Ubuntu archive failed, or the Mac went to sleep during the install. The `os.apply` gates need the archive too, because `os plan` downloads packages.
- **`vm.sh: ... does not match hack/SHA256SUMS`.** The ISO is not the pinned file. Download it again, under its exact name.
- **`vm.sh: a VM is running`.** A QEMU from this checkout is still up. Stop it with `pkill -F .vm/qemu.pid -f qemu-system`.
- **`powercut.sh: ... is the disk a killed 'boot' set aside; move it back`.** An interrupted `powercut.sh boot` left the original disk at `.vm/disk.qcow2.powercut`. Move it back to `.vm/disk.qcow2`.
- **To look inside a VM after a gate,** boot it with `hack/vm.sh boot &`, then log in with `hack/vm.sh ssh`. The `sudo` password is `x`. For a `tpm2+tang` box, run `hack/vm.sh tang up` first.

## See also

- [Getting Started](Getting-Started.md): set up the Mac and run a first gate.
- [Generations and Updates](Generations-and-Updates.md): what `os plan` and `os apply` do.
- [Encryption and Recovery](Encryption-and-Recovery.md): the encryption modes, Tang and the recovery key.
- [Release Pipeline](Release-Pipeline.md): `make release` and firstboot.
- [Contributing](Contributing.md): how to send a change, and which gate covers which code.
- [Roadmap](Roadmap.md): the milestone each gate ends.
