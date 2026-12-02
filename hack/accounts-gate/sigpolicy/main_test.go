package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// ubuntuPolicy is resolute's /etc/containers/policy.json, byte for byte (golang-github-containers-common,
// debian/etc/containers/policy.json). The package ships no registries.d.
const ubuntuPolicy = `{
    "default": [
        {
            "type": "insecureAcceptAnything"
        }
    ]
}
`

// TestCheck: Ubuntu's default policy.json passes, and so does a dir with no config. A signedBy requirement, and a key
// path or key data anywhere in policy.json, fail and are named; so does a lookaside, or its old name sigstore, in a
// registries.d .yaml file, in block or flow style, quoted or not. A comment, use-sigstore-attachments and a file podman
// doesn't read pass. A policy.json that isn't JSON is an error.
func TestCheck(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		read  []string // relative to the dir
		bad   []string // each as "<file relative to the dir>: <what>"
	}{
		{"ubuntu", map[string]string{"policy.json": ubuntuPolicy}, []string{"policy.json"}, nil},
		{"no config", nil, nil, nil},
		{"signedBy", map[string]string{"policy.json": `{"default": [{"type": "reject"}], "transports": {"docker": {"registry.example.com":
			[{"type": "signedBy", "keyType": "GPGKeys", "keyPath": "/etc/pki/example.gpg"}]}}}`}, []string{"policy.json"},
			[]string{"policy.json: transports.docker.registry.example.com[0] is a signedBy requirement",
				"policy.json: transports.docker.registry.example.com[0].keyPath"}},
		{"keyPaths", map[string]string{"policy.json": `{"default": [{"type": "signedBy", "keyType": "GPGKeys", "keyPaths": ["/a", "/b"]}]}`},
			[]string{"policy.json"}, []string{"policy.json: default[0] is a signedBy requirement", "policy.json: default[0].keyPaths"}},
		{"keyData", map[string]string{"policy.json": `{"default": [{"type": "sigstoreSigned", "keyData": "AAAA"}]}`},
			[]string{"policy.json"}, []string{"policy.json: default[0].keyData"}},
		{"lookaside", map[string]string{"registries.d/default.yaml": "default-docker:\n  lookaside: https://example.com/sigs\n"},
			[]string{"registries.d/default.yaml"}, []string{"registries.d/default.yaml:2: lookaside"}},
		{"sigstore-staging, as Fedora ships it", map[string]string{"registries.d/default.yaml": "# lookaside: read and write\ndefault-docker:\n#  sigstore: file:///var/lib/containers/sigstore\n  sigstore-staging: file:///var/lib/containers/sigstore\n"},
			[]string{"registries.d/default.yaml"}, []string{"registries.d/default.yaml:4: sigstore-staging"}},
		{"flow style, quoted", map[string]string{"registries.d/a.yaml": `docker: {"registry.example.com": {'lookaside-staging': file:///x}}` + "\n",
			"registries.d/b.yaml": "docker:\n  ? sigstore\n  : https://example.com/s\n"},
			[]string{"registries.d/a.yaml", "registries.d/b.yaml"}, []string{"registries.d/a.yaml:1: lookaside-staging", "registries.d/b.yaml:2: sigstore"}},
		{"comments, attachments, files podman doesn't read", map[string]string{
			"registries.d/default.yaml":      "# lookaside: https://example.com\ndefault-docker:\n  use-sigstore-attachments: true # no lookaside\n",
			"registries.d/old.yaml.dpkg-old": "default-docker:\n  lookaside: https://example.com\n",
			"registries.d/x.yml":             "default-docker:\n  lookaside: https://example.com\n"},
			[]string{"registries.d/default.yaml"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := t.TempDir()
			for f, s := range c.files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(d, f)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d, f), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			read, bad, err := check([]string{d, filepath.Join(d, "missing")})
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range [][]string{read, bad} {
				for i := range l {
					l[i] = strings.TrimPrefix(l[i], d+"/")
				}
			}
			if !reflect.DeepEqual(read, c.read) || !reflect.DeepEqual(bad, c.bad) {
				t.Errorf("read %q, found %q; want %q and %q", read, bad, c.read, c.bad)
			}
		})
	}
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "policy.json"), []byte(`{"default": [`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := check([]string{d}); err == nil {
		t.Error("a policy.json that isn't JSON: no error")
	}
}
