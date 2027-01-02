package main

import (
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/ntfy"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/sockets"
)

// cmdFW runs `agentbox fw load|check` and `agentbox fwcheck` as root on the box (ARCHITECTURE.md §6.1).
func cmdFW(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("fw: expected load or check\n%s", usage)
	}
	fs := flag.NewFlagSet("fw "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "load":
		only := fs.Bool("c", false, "write the ruleset and sysctl files and nft -c them; load nothing (install.sh)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *only {
			return fw.WriteConfig()
		}
		return fw.Load()
	case "check":
		return cmdFWCheck(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return flag.ErrHelp
	}
	return fmt.Errorf("fw: unknown subcommand %q", args[0])
}

// cmdFWCheck is fwcheck: every ExecStartPre=+ of a unit that needs the firewall, and agentbox-health.service with
// --repair, which alerts and restarts agentbox-firewall.service (Requires= restarts rootd, the brokers and the agents),
// then starts the units that an earlier failed load stopped. --repair also alerts on a resolve hook the box does not
// expect (#297). Until the first boot is done, --repair leaves ntfy's unit, which reconcile sets up, to ntfy's own
// ExecStartPre=+ fwcheck, and starts no unit but the firewall: firstboot starts them once reconcile has run (#532).
// A repair leaves fwRepaired, and no trial commits in a boot that needed one (#741). Before all that, --repair restarts
// a box whose disk turned read-only (#936). While that waits, it repairs only a firewall that it finds altered: rootd.db may
// be unreadable there, and a repair stops rootd and ntfy, which can't start again.
func cmdFWCheck(args []string) error {
	fs := flag.NewFlagSet("fwcheck", flag.ContinueOnError)
	repair := fs.Bool("repair", false, "on a mismatch or a failed agentbox-firewall.service: alert, restart it, start the units that need it, check again; alert on a resolve hook the box does not expect")
	if err := parse(fs, args); err != nil {
		return err
	}
	readOnly := false
	if *repair {
		var restart bool
		if readOnly, restart = checkReadOnly(); restart {
			return healthBox.fallBack()
		}
	}
	booted := !*repair || firstbootOver()
	bad, err := fwCheck(booted)
	if *repair {
		checkResolveHooks()
		// a failed load stopped every unit that Requires= the firewall; a table that checks out would leave them down (#218)
		if _, e := os.Stat(fwFailed); e == nil {
			bad = append(bad, "agentbox-firewall.service failed")
		}
	}
	if err == nil && len(bad) == 0 {
		if *repair {
			alertClear("firewall")
		}
		return nil
	}
	altered := len(bad)
	if err != nil {
		bad = append(bad, err.Error())
	}
	if !*repair || readOnly && altered == 0 {
		return errors.New("fwcheck: " + strings.Join(bad, "; "))
	}
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: firewall altered: %s; restarting agentbox-firewall.service\n", strings.Join(bad, "; "))
	if err := os.WriteFile(fwRepaired, nil, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: %v: a trial that runs may commit in spite of this repair\n", err)
	}
	// before the restart, which restarts ntfy too (Requires=)
	alert("firewall", "agentbox: firewall", "the firewall was altered at runtime: fwcheck restarts it, and with it rootd, the brokers and the agents, which kills running tasks")
	if out, err := systemctl("restart", "agentbox-firewall.service"); err != nil {
		return fmt.Errorf("fwcheck: restart agentbox-firewall.service: %v: %s", err, strings.TrimSpace(string(out)))
	}
	os.Remove(fwFailed) // before the starts: one that fails must not have each run restart the firewall, which ends every task
	// The restart restarts only the units that run: start the ones an earlier failed load or start left down (#218),
	// the TCP sockets that Require= the firewall among them: approvald's and the ntfy front's (#354). rootd first: its
	// READY=1 waits for its refill, which ntfy's own fwcheck compares. It starts the user managers of agents and apps
	// itself (#898). On the first boot firstboot starts these units, after reconcile.
	for _, u := range [][]string{{"agentbox-rootd.service"}, append([]string{"agentbox-auditd.service", "agentboxd.service", "agentbox-keys.service", "ntfy.service"}, tcpSockets()...)} {
		if !booted {
			break
		}
		if out, err := systemctl(append([]string{"start"}, u...)...); err != nil {
			return fmt.Errorf("fwcheck: start %s: %v: %s", strings.Join(u, " "), err, strings.TrimSpace(string(out)))
		}
	}
	for i := 0; i < 15; i++ {
		if bad, err = fwCheck(booted); err == nil && len(bad) == 0 {
			fmt.Fprintln(os.Stderr, "agentbox: firewall restored")
			alertClear("firewall")
			return nil
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		bad = append(bad, err.Error())
	}
	return errors.New("fwcheck: still altered after the restart: " + strings.Join(bad, "; "))
}

// tcpSockets are the inventory's TCP socket units, which PID 1 binds only while the firewall is up (§2.1), and each
// live app's instance of the template agentbox-ingress@.socket, from rootd.db's apps table. A rootd.db that can't be
// read adds no app: their sockets start again with the next app start.
func tcpSockets() []string {
	var out []string
	for _, e := range sockets.Inventory() {
		if e.TCP() && e.Unit() != "" && !strings.Contains(e.Path, "<") {
			out = append(out, e.Unit())
		}
	}
	if _, err := os.Stat(alertDB); err != nil {
		return out
	}
	db, err := rootd.OpenReader(alertDB)
	if err != nil {
		return out
	}
	defer db.Close()
	apps, _ := accounts.ListApps(db)
	for _, a := range apps {
		if a.Live() {
			out = append(out, a.IngressSocket())
		}
	}
	return out
}

// fwCheck is the table and set checks, plus ntfy's with ntfyToo: its unit and its running process are _ntfy, the uid
// the ruleset names. A var, like systemctl, so tests can stand in for the box.
var fwCheck = func(ntfyToo bool) ([]string, error) {
	bad, err := fw.Check(fw.RootdDB, time.Now())
	if !ntfyToo {
		return bad, err
	}
	if err := ntfy.CheckUser(); err != nil {
		bad = append(bad, strings.TrimPrefix(err.Error(), "fwcheck: "))
	}
	return bad, err
}

// firstbootDone is the mark the seed's agentbox-firstboot writes last (internal/seed); a var for tests.
var firstbootDone = "/var/lib/agentbox/.firstboot-done"

// firstbootOver reports whether the first boot is done. Firstboot starts the health timer before reconcile, which writes
// ntfy's drop-in (#218, #532), so what health runs checks ntfy's unit only from then on.
func firstbootOver() bool {
	_, err := os.Stat(firstbootDone)
	return err == nil
}

// fwRepaired is what fwcheck --repair leaves when it repairs. On tmpfs, so it lasts for the boot; a var for tests.
var fwRepaired = "/run/agentbox-firewall-repaired"

// fwFailed is what agentbox-firewall.service leaves when its start fails (ExecStopPost=). The unit's own state doesn't last:
// what starts a unit that Requires= the firewall, a call on its socket for one, starts the firewall too, and then it isn't
// failed any more (#1109). On tmpfs; a var for tests.
var fwFailed = "/run/agentbox-firewall-failed"

var systemctl = func(args ...string) ([]byte, error) { return exec.Command("systemctl", args...).CombinedOutput() }

// resolveHookDir holds systemd 259's resolve hooks: resolved asks the service behind each socket there before DNS
// (#145). A var so tests can stand in for the box.
var resolveHookDir = "/run/systemd/resolve.hook"

// shortcut: names only, so a hook bound under one of these names passes; check the socket's owner if that matters.
var stockHooks = []string{"io.systemd.Network", "io.systemd.Machine"} // networkd's and machined's

// checkResolveHooks alerts once while resolveHookDir holds anything but the stock hooks (#297). A hook never restarts
// the firewall: rootd refuses hook answers for the brokers (#145), and the rest of the box is the human's call.
func checkResolveHooks() {
	ents, err := os.ReadDir(resolveHookDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "agentbox: resolve hooks not checked: %v\n", err)
		return
	}
	var odd []string
	for _, e := range ents {
		if !slices.Contains(stockHooks, e.Name()) {
			odd = append(odd, e.Name())
		}
	}
	if len(odd) == 0 {
		alertClear("resolve-hook")
		return
	}
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: resolve hooks the box does not expect in %s: %q\n", resolveHookDir, odd)
	alert("resolve-hook", "agentbox: resolve hook", "a resolve hook the box does not expect is in /run/systemd/resolve.hook/: programs other than the brokers take its answers in place of DNS. journalctl -u agentbox-health.service names it")
}

// alertDir holds one empty file per standing condition whose alert went out or was queued. It is on tmpfs, so each
// boot alerts again.
var alertDir = "/run/agentbox-alerts"

// alertSock, alertToken and alertTopic are ntfy's socket, agentbox's token for it and the file with the box's alert
// topic, and alertDB the rootd.db whose outbox takes an alert ntfy doesn't; tests point them at a stand-in.
var alertSock, alertToken, alertTopic, alertDB = ntfy.Socket, ntfy.TokenPath, ntfy.TopicPath, fw.RootdDB

// notInstalled is whether this program's release only comes, with an update: rootd.db is then still the older release's,
// and opening it would bring it to this one's form.
var notInstalled bool

// openAlertDB opens alertDB for its outboxes.
func openAlertDB() (*sql.DB, error) {
	if notInstalled {
		return nil, errors.New("rootd.db is the older release's until the restart")
	}
	return rootd.OpenDB(alertDB)
}

// alert sends an ALERT on to the human through ntfy, as rootd does, with fixed text: the caller printed the details
// for the journal. A keyed alert names a condition the 50 s health timer sees at each run: it goes out once, and again
// only after alertClear(key). An alert ntfy doesn't take goes in rootd.db's outbox, which rootd sends until ntfy takes
// it (#220). One that can't be queued either is printed, and a keyed one is tried again at the next run.
func alert(key, title, msg string) {
	mark := filepath.Join(alertDir, key)
	if key != "" {
		if _, err := os.Stat(mark); err == nil {
			return
		}
	}
	if err := ntfy.Alert(alertSock, alertToken, alertTopic, title, msg, ""); err == nil {
		fmt.Fprintln(os.Stderr, "agentbox: alert sent:", msg)
	} else if errors.Is(err, ntfy.ErrNotStored) { // on a full or read-only disk, say (#936)
		queued := "queued for one that wasn't"
		if err := queueAlert(rootd.QueueUnstored, title, msg); err != nil { // the next run could do no more
			queued = fmt.Sprintf("not queued: %v", err)
		}
		fmt.Fprintf(os.Stderr, "agentbox: alert sent: %s; %v; %s\n", msg, err, queued)
	} else if qerr := queueAlert(rootd.QueueAlert, title, msg); qerr == nil {
		fmt.Fprintf(os.Stderr, "agentbox: alert not sent: %v; queued for rootd to send: %s\n", err, msg)
	} else {
		fmt.Fprintf(os.Stderr, "agentbox: alert not sent: %v; not queued: %v\n", err, qerr)
		return
	}
	if key == "" {
		return
	}
	err := os.MkdirAll(alertDir, 0o700)
	if err == nil {
		err = os.WriteFile(mark, nil, 0o600)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: %v: the next run alerts again\n", err)
	}
}

// alertClear ends key's condition, so its next ALERT goes out.
func alertClear(key string) { os.Remove(filepath.Join(alertDir, key)) }

// auditRecord has rootd append rec to the audit log, from its outbox (ARCHITECTURE.md §9).
func auditRecord(rec map[string]any) {
	db, err := openAlertDB()
	if err == nil {
		defer db.Close()
		err = rootd.QueueAudit(db, rec)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: the audit log misses the ALERT %v: %v\n", rec["reason"], err)
	}
}

// reportOnce has rootd append rec, an ALERT, to the audit log and send its alert, once for key whatever restarts meanwhile.
// first is whether this call did.
func reportOnce(key, title, msg string, rec map[string]any) (first bool, err error) {
	db, err := openAlertDB()
	if err != nil {
		return false, err
	}
	defer db.Close()
	return rootd.QueueOnce(db, key, title, msg, rec)
}

// queueAlert puts one alert in rootd.db's outbox (ARCHITECTURE.md §11), with queue.
func queueAlert(queue func(db *sql.DB, title, msg string) error, title, msg string) error {
	db, err := openAlertDB()
	if err != nil {
		return err
	}
	defer db.Close()
	return queue(db, title, msg)
}
