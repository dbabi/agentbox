package llm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// a small model for the tests: install's checks are the same at 675 MB
var model = bytes.Repeat([]byte("gguf"), 4096)

func modelSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func dirs(t *testing.T) (models, stage string) {
	models = t.TempDir()
	stage = filepath.Join(models, ".stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	return
}

// The root step (#287) puts a staged file of the pin's size and hash in place, 0444, as a copy: the fetch user's file is
// removed, and a writer that still holds it open changes nothing installed. Every other staged file is refused and
// removed, and nothing is installed.
func TestInstall(t *testing.T) {
	sum, size := modelSum(model), int64(len(model))
	final := func(models string) string { return filepath.Join(models, sum+".gguf") }
	t.Run("the pin's bytes", func(t *testing.T) {
		models, stage := dirs(t)
		staged := filepath.Join(stage, Staged)
		os.WriteFile(staged, model, 0o600)
		w, err := os.OpenFile(staged, os.O_WRONLY, 0) // the fetch user's descriptor, kept open past the check
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		done, err := install(models, stage, size, sum)
		if !done || err != nil {
			t.Fatalf("install: %v %v", done, err)
		}
		w.WriteAt([]byte("EVIL"), 0)
		fi, err := os.Lstat(final(models))
		got, _ := os.ReadFile(final(models))
		if err != nil || fi.Mode() != 0o444 || !bytes.Equal(got, model) {
			t.Errorf("installed: %v %v, same bytes %v", fi.Mode(), err, bytes.Equal(got, model))
		}
		if _, err := os.Lstat(staged); !os.IsNotExist(err) {
			t.Errorf("the staged file stays: %v", err)
		}
		if left, _ := filepath.Glob(filepath.Join(models, ".*.tmp")); len(left) != 0 {
			t.Errorf("temp files left: %v", left)
		}
		if done, err := install(models, stage, size, sum); !done || err != nil {
			t.Errorf("again, with the model in place: %v %v", done, err)
		}
	})
	t.Run("nothing staged", func(t *testing.T) {
		models, stage := dirs(t)
		if done, err := install(models, stage, size, sum); done || err != nil {
			t.Errorf("%v %v", done, err)
		}
	})
	other := bytes.Clone(model)
	other[len(other)-1] ^= 1
	for _, tc := range []struct {
		name  string
		stage func(stage string) string
		want  string
	}{
		{"other bytes of the pin's size", func(s string) string { return writeStaged(s, other) }, "SHA-256"},
		{"one byte short", func(s string) string { return writeStaged(s, model[1:]) }, "bytes"},
		{"one byte more", func(s string) string { return writeStaged(s, append(bytes.Clone(model), 'x')) }, "bytes"},
		{"a link to the pin's bytes", func(s string) string {
			src := filepath.Join(filepath.Dir(s), "elsewhere")
			os.WriteFile(src, model, 0o600)
			os.Symlink(src, filepath.Join(s, Staged))
			return src
		}, "staged model"},
		{"a FIFO", func(s string) string { syscall.Mkfifo(filepath.Join(s, Staged), 0o600); return "" }, "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			models, stage := dirs(t)
			keep := tc.stage(stage)
			done, err := install(models, stage, size, sum)
			if done || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("install: %v %v, want a refusal with %q", done, err, tc.want)
			}
			if _, err := os.Lstat(final(models)); !os.IsNotExist(err) {
				t.Errorf("a model was installed: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(stage, Staged)); !os.IsNotExist(err) {
				t.Errorf("the refused file stays: %v", err)
			}
			if keep != "" && !strings.HasPrefix(keep, stage) {
				if b, err := os.ReadFile(keep); err != nil || !bytes.Equal(b, model) {
					t.Errorf("the link's target changed: %v", err)
				}
			}
		})
	}
	t.Run("a wrong file in place and a power cut's temp file", func(t *testing.T) {
		models, stage := dirs(t)
		os.WriteFile(final(models), []byte("short"), 0o444)
		os.WriteFile(filepath.Join(models, "."+sum+".gguf.tmp"), []byte("cut"), 0o600)
		writeStaged(stage, model)
		if done, err := install(models, stage, size, sum); !done || err != nil {
			t.Fatalf("%v %v", done, err)
		}
		if got, _ := os.ReadFile(final(models)); !bytes.Equal(got, model) {
			t.Error("the wrong file was not replaced")
		}
	})
}

func writeStaged(stage string, b []byte) string {
	p := filepath.Join(stage, Staged)
	os.WriteFile(p, b, 0o600)
	return p
}

// The real pin: one model, by an https URL at a fixed commit of Qwen's repo, with its size and SHA-256, installed under
// its hash.
func TestPin(t *testing.T) {
	if !strings.HasPrefix(ModelURL, "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/") ||
		!strings.HasSuffix(ModelURL, ".gguf") || ModelBytes != 675710816 || len(ModelSHA256) != 64 {
		t.Errorf("pin: %s %d %s", ModelURL, ModelBytes, ModelSHA256)
	}
	if _, err := hex.DecodeString(ModelSHA256); err != nil || ModelSHA256 != strings.ToLower(ModelSHA256) {
		t.Errorf("sha256 %q: %v", ModelSHA256, err)
	}
	if Model != "/var/lib/agentbox/models/"+ModelSHA256+".gguf" || filepath.Dir(StageDir) != ModelsDir {
		t.Errorf("paths: %s %s", Model, StageDir)
	}
}
