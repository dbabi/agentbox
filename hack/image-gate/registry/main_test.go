package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/image"
)

// Each repo is what the bases phase expects it to be, by the image package's own checks, so a VM FAIL is rootd's or
// the pull's, not the registry's.
func TestRepos(t *testing.T) {
	rs := repos("arm64", "127.0.0.1:5443")
	code := func(err error) string { c, _ := image.IsRefused(err); return c }
	// walk is a pull's checks of a repo's pinned content: the platform's manifest, then its config
	walk := func(r *repo) (cfg []byte, layer string, err error) {
		top := r.manifests[r.pin]
		m := top
		if strings.Contains(string(top), `"manifests"`) {
			if len(top) > image.MaxJSON {
				return nil, "", &image.Refused{Code: image.BadArchive, Detail: "big"}
			}
			var d string
			if d, _, err = image.Platform(top, "arm64"); err != nil {
				return nil, "", err
			}
			m = r.manifests[d]
		}
		var mt struct{ MediaType string }
		json.Unmarshal(m, &mt)
		if mt.MediaType != manifestType {
			return nil, "", &image.Refused{Code: image.BadArchive, Detail: mt.MediaType}
		}
		parts, err := image.ParseManifest(m)
		if err != nil {
			return nil, "", err
		}
		return r.blobs[parts[0].Digest], parts[1].Digest, image.CheckConfig(r.blobs[parts[0].Digest])
	}
	for name, want := range map[string]string{"good": "", "swapped": "", "diffids": "", "onbuild": image.ConfigKey, "label": image.Label,
		"zstd": image.BadArchive, "dockerv2": image.BadArchive, "big": image.BadArchive, "httpredir": "", "privredir": "", "realmhttp": "",
		"realmpriv": "", "slow": "", "whiteout": "", "rootfile": ""} {
		r := rs[name]
		if r == nil {
			t.Fatalf("no repo %s", name)
		}
		_, layer, err := walk(r)
		if code(err) != want || (err != nil) != (want != "") {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
		if want == "" && layer != r.layerOf() {
			t.Errorf("%s: its layer is %s, layerOf says %s", name, layer, r.layerOf())
		}
	}
	// these two layers are ones rootd's own check refuses, after the pull fetched them (#816, #873)
	for _, name := range []string{"whiteout", "rootfile"} {
		zr, err := gzip.NewReader(bytes.NewReader(rs[name].blobs[rs[name].layerOf()]))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(zr)
		p := filepath.Join(t.TempDir(), "a.tar")
		os.WriteFile(p, image.Build([][]byte{raw}, image.Config{}, "x"), 0o644)
		if _, err := image.ArchiveCheck(p); code(err) != image.LayerName {
			t.Errorf("%s's layer: %v, want %s", name, err, image.LayerName)
		}
	}
	if d := rs["swapped"].layerOf(); sha(rs["swapped"].blobs[d]) == d {
		t.Error("swapped serves its layer's own bytes")
	}
	if !strings.Contains(string(rs["diffids"].blobs[configOf(rs["diffids"])]), sha([]byte("another layer"))) {
		t.Error("diffids' config names its own layer")
	}
	if rs["privredir"].redirect[rs["privredir"].layerOf()] != "https://127.0.0.2:5443/elsewhere" || rs["realmpriv"].realm != "https://127.0.0.2:5443/token" ||
		rs["httpredir"].redirect[rs["httpredir"].layerOf()] != "http://127.0.0.1:5443/elsewhere" || rs["realmhttp"].realm != "http://127.0.0.1:5443/token" {
		t.Error("a redirect or realm points elsewhere")
	}
	if len(rs["slow"].blobs[rs["slow"].slow]) < 8<<20 {
		t.Error("the slow layer is small")
	}
	for name, r := range rs {
		if _, err := image.ParseRef("127.0.0.1:5443/gate/" + name + ":1@" + r.pin); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func configOf(r *repo) string {
	for d, b := range r.blobs {
		if strings.HasPrefix(string(b), `{"architecture"`) {
			return d
		}
	}
	return ""
}
