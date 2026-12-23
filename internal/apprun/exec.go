package apprun

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// MaxArgv bounds the argv rootd puts in an app's unit: the image's entrypoint and command, JSON, before base64.
const MaxArgv = 64 << 10

// Argv is the command podman would run for an image with this entrypoint and command and no override of either
// (podman's makeCommand): the entrypoint, but for a lone empty string, then the command. It is base64 of its JSON
// array, so the one argument app-exec takes in the unit holds no byte systemd or Quadlet would read (no quote, space,
// % or $): rootd never writes the image's own strings into a unit. An empty command, a NUL and one past MaxArgv are
// refused.
func Argv(entrypoint, cmd []string) (string, error) {
	var argv []string
	if len(entrypoint) != 1 || entrypoint[0] != "" {
		argv = append(argv, entrypoint...)
	}
	argv = append(argv, cmd...)
	if len(argv) == 0 || argv[0] == "" {
		return "", errors.New("the image has no entrypoint and no command")
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return "", errors.New("the image's command holds a NUL")
		}
	}
	b, _ := json.Marshal(argv)
	if len(b) > MaxArgv {
		return "", fmt.Errorf("the image's entrypoint and command are %d bytes, over %d", len(b), MaxArgv)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// DecodeArgv reads Argv's form back.
func DecodeArgv(s string) ([]string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	var argv []string
	if err == nil {
		err = json.Unmarshal(b, &argv)
	}
	if err == nil && (len(argv) == 0 || argv[0] == "") {
		err = errors.New("empty")
	}
	return argv, err
}

// Exec is app-exec, the app container's entrypoint (§4.2): the boundary check, then READY to systemd (the unit is
// Notify=true, so its start ends only here, past the check), then the image's own entrypoint and command in place of
// this process, with NOTIFY_SOCKET gone from the environment as podman leaves it for a unit that is not Notify.
// argv[0] is found on the PATH of the environment podman gave the container, as crun finds it. A failed check
// returns ExitBoundary before any of the app's code runs; a command that can't run returns 127, as crun's does. proxy
// is the shim's egress listener, "" for an app with no egress: the shim starts only after READY, so the command waits
// for that listener, and the app's first request finds its HTTPS_PROXY. One that isn't there in egressWait doesn't
// keep the app from running.
func Exec(arg, proxy string, check func() error, ready func() error, execve func(string, []string, []string) error) int {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-exec:", err)
		return ExitBoundary
	}
	argv, err := DecodeArgv(arg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-exec: the command rootd wrote:", err)
		return 127
	}
	path, err := exec.LookPath(argv[0])
	if errors.Is(err, exec.ErrDot) {
		err = nil // a relative PATH entry: crun runs what it finds there
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-exec:", err)
		return 127
	}
	if err := ready(); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-exec: READY:", err)
		return 127
	}
	if err := waitProxy(proxy); err != nil {
		fmt.Fprintf(os.Stderr, "agentbox app-exec: no egress proxy after %v: %v; the command runs without it\n", egressWait, err)
	}
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "NOTIFY_SOCKET=") {
			env = append(env, e)
		}
	}
	err = execve(path, argv, env)
	fmt.Fprintln(os.Stderr, "agentbox app-exec:", err)
	return 127
}

// egressWait bounds waitProxy: podman takes about a second to start the shim, and longer on a busy box. A var for tests.
var egressWait = 30 * time.Second

// waitProxy waits until addr takes a connection; "" is no wait.
func waitProxy(addr string) error {
	for end := time.Now().Add(egressWait); addr != ""; time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			return c.Close()
		}
		if time.Now().After(end) {
			return err
		}
	}
	return nil
}

// Ready sends READY=1 to $NOTIFY_SOCKET, conmon's relay to the unit: a Notify=true unit is started only then.
func Ready() error {
	p := os.Getenv("NOTIFY_SOCKET")
	if p == "" {
		return errors.New("no NOTIFY_SOCKET")
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}
