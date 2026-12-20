package llm

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"agentbox/internal/fw"
)

// unit is a unit file's settings: "[Section]Key" to its values, in order, and its lines but comments, in order.
type unit struct {
	keys  map[string][]string
	lines []string
}

func readUnit(t *testing.T, name string) unit {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "systemd", name))
	if err != nil {
		t.Fatal(err)
	}
	u, sec := unit{keys: map[string][]string{}}, ""
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		u.lines = append(u.lines, l)
		if strings.HasPrefix(l, "[") {
			sec = l
		} else if k, v, ok := strings.Cut(l, "="); ok {
			u.keys[sec+k] = append(u.keys[sec+k], v)
		}
	}
	return u
}

func (u unit) one(t *testing.T, name, key string) string {
	t.Helper()
	if v := u.keys[key]; len(v) == 1 {
		return v[0]
	}
	t.Errorf("%s: %s = %q, want one value", name, key, u.keys[key])
	return ""
}

// The flags both instances run llama-server with (§2, #287): the pinned model by -m, so no router starts; no slots
// endpoint, web UI or its MCP proxy; no prompt cache in RAM or across requests; one slot; no network fetch; no fit probe.
var llamaArgv = "/usr/bin/llama-server --host 127.0.0.1 --port 8080 -m " + Model +
	" --no-slots --no-webui --no-webui-mcp-proxy --no-cache-prompt --cache-ram 0 -np 1 --offline -c 8192 --fit off"

// The unit-file pair (#287): agentbox-llm@task and @decide are one unit but for the user, the description and decide's
// [Install], and so are their two socket proxies. Each instance runs exactly the pinned llama-server argv, skipped
// until the model is in place, with no environment file, its own network namespace, no devices and 2 GiB, and no view
// of agentbox state; each proxy joins its own instance's namespace and nothing else.
func TestUnitPair(t *testing.T) {
	norm := func(u unit, inst, user string) []string {
		var out []string
		for _, l := range u.lines {
			l = strings.ReplaceAll(l, "User="+user, "User=U")
			l = strings.ReplaceAll(l, "Group="+user, "Group=U")
			l = strings.ReplaceAll(l, "@"+inst, "@I")
			l = strings.ReplaceAll(l, inst+" instance", "I instance")
			out = append(out, l)
		}
		return out
	}
	for _, pair := range [][2]string{{TaskUnit, DecideUnit}, {TaskProxy, DecideProxy}} {
		task, decide := readUnit(t, pair[0]), readUnit(t, pair[1])
		d := norm(decide, "decide", "agentbox-llm-decide")
		if n := len(d); n < 3 || pair[1] == DecideUnit && !slices.Equal(d[n-2:], []string{"[Install]", "WantedBy=multi-user.target"}) {
			t.Fatalf("%s: want it to end with [Install] WantedBy=multi-user.target: %q", pair[1], d)
		}
		if pair[1] == DecideUnit {
			d = d[:len(d)-2] // decide's instance runs from boot; the task instance starts on first use
		}
		if tl := norm(task, "task", "agentbox-llm"); !slices.Equal(tl, d) {
			t.Errorf("%s and %s differ but for their instance and user:\n%q\n%q", pair[0], pair[1], tl, d)
		}
	}
	for _, name := range []string{TaskUnit, DecideUnit} {
		u := readUnit(t, name)
		for k, want := range map[string]string{"[Service]ExecStart": llamaArgv, "[Unit]ConditionPathExists": Model,
			"[Service]PrivateNetwork": "yes", "[Service]PrivateDevices": "yes", "[Service]MemoryMax": "2G", "[Service]Type": "exec",
			"[Service]RestrictAddressFamilies": "AF_INET", "[Service]ExecStartPost": "/var/lib/agentbox/current/bin/agentbox model ready",
			"[Service]TemporaryFileSystem": "/var/lib/agentbox:ro /run:ro /srv:ro", "[Service]CapabilityBoundingSet": "",
			"[Service]BindReadOnlyPaths": Model + " /var/lib/agentbox/current/bin/agentbox", "[Service]NoNewPrivileges": "yes"} {
			if got := u.one(t, name, k); got != want {
				t.Errorf("%s: %s = %q, want %q", name, k, got, want)
			}
		}
		for _, k := range []string{"EnvironmentFile", "Environment", "PassEnvironment", "BindPaths", "ReadWritePaths", "SupplementaryGroups", "DeviceAllow"} {
			if v, ok := u.keys["[Service]"+k]; ok {
				t.Errorf("%s: %s=%q: the instance gets no environment, no writable path and no device", name, k, v)
			}
		}
	}
	for inst, proxy := range map[string]string{TaskUnit: TaskProxy, DecideUnit: DecideProxy} {
		u := readUnit(t, proxy)
		sock := strings.TrimSuffix(proxy, ".service") + ".socket"
		for k, want := range map[string]string{"[Unit]JoinsNamespaceOf": inst, "[Unit]Requires": inst + " " + sock, "[Unit]After": inst + " " + sock,
			"[Service]ExecStart": "/usr/lib/systemd/systemd-socket-proxyd -c 16 " + Listen, "[Service]PrivateNetwork": "yes",
			"[Service]RestrictAddressFamilies": "AF_INET"} {
			if got := u.one(t, proxy, k); got != want {
				t.Errorf("%s: %s = %q, want %q", proxy, k, got, want)
			}
		}
		if _, ok := u.keys["[Install]WantedBy"]; ok {
			t.Errorf("%s: socket-activated, so no [Install]", proxy)
		}
	}
	if !slices.Contains(readUnit(t, TaskUnit).keys["[Service]User"], "agentbox-llm") || !slices.Contains(readUnit(t, DecideUnit).keys["[Service]User"], "agentbox-llm-decide") {
		t.Error("the instances run as agentbox-llm and agentbox-llm-decide")
	}
}

// The fetch (#287): its own unprivileged user, IPv4 and IPv6 only, Appendix B's private ranges denied but resolved's
// stub, skipped once the model is in place, and a root step that installs; the timer retries every 15 min. The root
// step runs in the unit's mount namespace too: systemd applies TemporaryFileSystem= and BindPaths= to a + command, so
// the bind is the models dir itself (root's, 0711), or the step finds models/ read-only, as the first VM run did.
func TestFetchUnit(t *testing.T) {
	u := readUnit(t, FetchUnit)
	for k, want := range map[string]string{"[Service]User": FetchUser, "[Service]Group": FetchUser, "[Service]Type": "oneshot",
		"[Unit]ConditionPathExists": "!" + Model, "[Service]RestrictAddressFamilies": "AF_INET AF_INET6",
		"[Service]IPAddressDeny": strings.Join(append(slices.Clone(fw.Private4), fw.Private6...), " "), "[Service]IPAddressAllow": "127.0.0.53",
		"[Service]ExecStart": "/var/lib/agentbox/current/bin/agentbox model fetch", "[Service]ExecStartPost": "+/var/lib/agentbox/current/bin/agentbox model install",
		"[Service]BindPaths": ModelsDir, "[Service]TemporaryFileSystem": "/var/lib/agentbox:ro", "[Service]NoNewPrivileges": "yes",
		"[Service]CapabilityBoundingSet": ""} {
		if got := u.one(t, FetchUnit, k); got != want {
			t.Errorf("%s: %s = %q, want %q", FetchUnit, k, got, want)
		}
	}
	hidden := strings.Fields(u.one(t, FetchUnit, "[Service]InaccessiblePaths"))
	for _, p := range []string{"/run/agentbox-rootd", "/run/systemd/private", "/run/agentbox"} {
		if !slices.Contains(hidden, p) {
			t.Errorf("%s: InaccessiblePaths= lacks %s", FetchUnit, p)
		}
	}
	tm := readUnit(t, FetchTimer)
	if tm.one(t, FetchTimer, "[Timer]OnUnitInactiveSec") != "15min" || tm.one(t, FetchTimer, "[Install]WantedBy") != "timers.target" {
		t.Errorf("%s: %v", FetchTimer, tm.keys)
	}
}

// The gates' copies of the pin (#287): hack/llm-gate/model.sh's host cache, the box half of hack/llm-gate.sh and
// hack/keys-gate.sh name the same URL, size, hash and path as the Go constants, so no gate checks another model.
func TestGatePin(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	m := read("hack/llm-gate/model.sh")
	for _, l := range []string{"MODEL_URL=" + ModelURL + "\n", "MODEL_BYTES=" + strconv.Itoa(ModelBytes) + "\n", "MODEL_SHA256=" + ModelSHA256 + "\n"} {
		if !strings.Contains(m, l) {
			t.Errorf("hack/llm-gate/model.sh lacks %q", l)
		}
	}
	c := read("hack/llm-gate/checks.sh")
	flags := strings.ReplaceAll(strings.TrimPrefix(llamaArgv, "/usr/bin/llama-server "), Model, "$M")
	if !strings.Contains(c, "SHA="+ModelSHA256+" BYTES="+strconv.Itoa(ModelBytes)+"\n") || !strings.Contains(c, "M=/var/lib/agentbox/models/$SHA.gguf ") ||
		!strings.Contains(c, `FLAGS="`+flags+`"`+"\n") {
		t.Error("hack/llm-gate/checks.sh: its SHA, BYTES, M or FLAGS differ from the pin and the units' argv")
	}
	if k := read("hack/keys-gate.sh"); !strings.Contains(k, "LM="+Model+"\n") {
		t.Error("hack/keys-gate.sh: LM is not the pinned model's path")
	}
}
