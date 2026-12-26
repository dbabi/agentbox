package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"agentbox/internal/policy"
)

// cmdPolicy is the Cedar policy CLI (§5.2): policy check [--file F] and policy set --file F. With --file, check loads
// F as custom.cedar right here, on the box or a laptop, with no daemon: the remedy when a bad custom.cedar stops rootd
// and agentboxd.
func cmdPolicy(args []string) error {
	if len(args) == 0 {
		return errors.New("policy: expected check or set")
	}
	fs := flag.NewFlagSet("policy "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "check":
		file := fs.String("file", "", "load this file as custom.cedar here, with no daemon (default: ask rootd about the set in force and custom.cedar)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *file == "" {
			return adminCall(map[string]any{"op": "policy.check"}, "policy check")
		}
		b, err := readUpTo(*file, policy.MaxCustom)
		if err != nil {
			return err
		}
		rep := map[string]any{"ok": true, "errors": []string{}}
		set, err := policy.Load(b)
		if err != nil {
			rep["ok"], rep["errors"] = false, policy.Problems(err)
		} else {
			rep["policyDigest"] = set.Digest()
		}
		fmt.Print(printable(string(encodeLine(rep))))
		if err != nil {
			return errors.New("policy check: " + *file + " does not load")
		}
		return nil
	case "set":
		file := fs.String("file", "", "the new custom.cedar, whole: custom forbids only (/dev/null restores Appendix D alone)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *file == "" {
			return errors.New("policy set: --file is required (--file /dev/null restores Appendix D alone)")
		}
		b, err := readUpTo(*file, policy.MaxCustom)
		if err != nil {
			return err
		}
		if !utf8.Valid(b) { // JSON would carry U+FFFD in its place: rootd would load other text than the file's
			_, err := policy.Load(b)
			return fmt.Errorf("policy set: %s is not valid UTF-8, so nothing was sent: %s", *file, strings.Join(policy.Problems(err), "; "))
		}
		return adminCall(map[string]any{"op": "policy.set", "policy": string(b)}, "policy set")
	}
	return fmt.Errorf("policy: unknown subcommand %q", args[0])
}

// readUpTo reads at most one byte past limit, so the check of what it returns refuses a longer file by its length.
func readUpTo(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}
