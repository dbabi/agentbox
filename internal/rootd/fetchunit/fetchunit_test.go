package fetchunit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Run's answer for each end a unit can have, with a fake systemd-run that does what the unit does in its work dir. The
// dir holds what an earlier unit left there: an end that says its work was done.
func TestRun(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\necho \"$@\" > \"$ARGS\"\neval \"$UNIT\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	host := filepath.Join(t.TempDir(), "host.json")
	os.WriteFile(host, []byte(`{"ok":true}`), 0o600)
	// written is what End writes in a unit that ended with err
	written := func(code string, err error) string {
		d := t.TempDir()
		if got := End(d, code, err); (got == nil) != (err == nil) || err != nil && !errors.Is(got, err) {
			t.Fatalf("End(%v) = %v", err, got)
		}
		return "cp " + filepath.Join(d, File) + " ."
	}
	refused := errors.New("dial tcp 192.0.2.1:443: connect: connection refused")
	for name, c := range map[string]struct {
		unit         string
		want, wantIn string // the error, or a part of it
		code         string
	}{
		"its work is done": {unit: written("", nil)},
		"an error":         {unit: written("", refused), want: "osbuild-pull@b1.service: " + refused.Error()},
		"a typed refusal":  {unit: written("IMAGE_CONFIG", errors.New("IMAGE_CONFIG: OnBuild")), want: "osbuild-pull@b1.service: IMAGE_CONFIG: OnBuild", code: "IMAGE_CONFIG"},
		"a signed redirect": {unit: written("", fmt.Errorf("the layer: %w", &url.Error{Op: "Get", URL: "https://cdn.example/x?sig=" + strings.Repeat("a", 3000), Err: refused})),
			want: `osbuild-pull@b1.service: the layer: Get "https://cdn.example/x": ` + refused.Error()},
		"text a terminal acts on":       {unit: written("", errors.New("\x1b[2J\xff")), want: `osbuild-pull@b1.service: \u{001B}[2J` + "\ufffd"},
		"64 KiB of it":                  {unit: written("", errors.New(strings.Repeat("\x1b", 64<<10))), want: "osbuild-pull@b1.service: " + strings.Repeat(`\u{001B}`, 128)},
		"a rune across the cut":         {unit: written("", errors.New("a"+strings.Repeat("é", 1024))), want: "osbuild-pull@b1.service: a" + strings.Repeat("é", 511)},
		"it was stopped":                {unit: ":", wantIn: "ended without saying how"},
		"its disk is full":              {unit: ": > end.json", wantIn: "ended without saying how"},
		"a link to a file of the host":  {unit: "ln -s " + host + " end.json", wantIn: "ended without saying how"},
		"a dir":                         {unit: "mkdir end.json", wantIn: "ended without saying how"},
		"a pipe":                        {unit: "mkfifo end.json", wantIn: "ended without saying how"},
		"over 8 KiB":                    {unit: `printf '{"ok":true,"error":"%9000s"}' x > end.json`, wantIn: "ended without saying how"},
		"it ran past its RuntimeMaxSec": {unit: "echo no luck; exit 1", want: `osbuild-pull@b1.service: exit status 1: "no luck"`},
		"it crashed at its end":         {unit: written("", nil) + "; exit 2", want: `osbuild-pull@b1.service: exit status 2: ""`},
	} {
		t.Run(name, func(t *testing.T) {
			work, args := t.TempDir(), filepath.Join(t.TempDir(), "args")
			if err := End(work, "", nil); err != nil {
				t.Fatal(err)
			}
			t.Setenv("ARGS", args)
			t.Setenv("UNIT", "cd "+work+"; "+c.unit)
			err := Run(context.Background(), time.Minute, []string{"systemd-run", "--unit=osbuild-pull@b1.service", "--wait", "x"}, work)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if c.wantIn == "" && got != c.want || !strings.Contains(got, c.wantIn) {
				t.Errorf("got %q, want %q", got, c.want+c.wantIn)
			}
			var f *Failed
			if errors.As(err, &f) && f.Code != c.code || f == nil && c.code != "" {
				t.Errorf("%#v, want code %q", err, c.code)
			}
			if a, _ := os.ReadFile(args); string(a) != "-p SuccessExitStatus=1 --unit=osbuild-pull@b1.service --wait x\n" {
				t.Errorf("systemd-run got %q", a)
			}
			// what the unit left there is no trouble for the next one
			t.Setenv("UNIT", "cd "+work+"; "+written("", nil))
			if err := Run(context.Background(), time.Minute, []string{"systemd-run", "--unit=osbuild-pull@b2.service"}, work); err != nil {
				t.Errorf("the next unit in that dir: %v", err)
			}
		})
	}
	// a dir with something in it takes the place of an end that this unit can write, so no unit starts
	work, ran := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	os.MkdirAll(filepath.Join(work, File, "x"), 0o700)
	t.Setenv("ARGS", ran)
	if err := Run(context.Background(), time.Minute, []string{"systemd-run", "--unit=osbuild-pull@b3.service"}, work); err == nil {
		t.Error("a unit whose end is a dir that isn't empty has no error")
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("... and it ran")
	}
	// a dir its unit can't write: the journal gets both errors
	if err := End(filepath.Join(t.TempDir(), "none"), "", refused); !errors.Is(err, refused) || !errors.Is(err, syscall.ENOENT) {
		t.Errorf("End with no dir: %v", err)
	}
}
