// Command taskimage makes a release's task image on this host the way rootd makes it on a box (#757): the same pinned
// inputs, units and checks (internal/image/build). The task-image workflow runs it as root on an amd64 and on an arm64
// runner, which need systemd 257 or later, podman and the agentbox-pull user. It prints the archive's path and config digest.
//
//	taskimage -release DIR -dir DIR -agentbox PATH
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"agentbox/internal/image"
	"agentbox/internal/image/build"
	"agentbox/internal/image/pull"
	"agentbox/internal/seccomp"
	"agentbox/internal/task"
)

func main() {
	rel := flag.String("release", "", "the release dir: SHA256SUMS, apt/ and image/task/")
	dir := flag.String("dir", "", "the dir the image, its base and an unfinished build's inputs go in, on a disk with 12 GB free")
	exe := flag.String("agentbox", "", "the agentbox binary the units run")
	flag.Parse()
	im, err := run(*rel, *dir, *exe)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(im.Archive, im.Config)
}

func run(rel, dir, exe string) (build.Image, error) {
	c, err := build.ReadContext(rel)
	if err != nil {
		return build.Image{}, err
	}
	prof, err := seccomp.Task()
	if err != nil {
		return build.Image{}, err
	}
	sp := filepath.Join(dir, "seccomp-task.json")
	if err := errors.Join(os.MkdirAll(dir, 0o755), os.WriteFile(sp, prof, 0o644)); err != nil {
		return build.Image{}, err
	}
	m := build.Maker{Release: rel, Dir: dir, Exe: exe, Arch: runtime.GOARCH, Seccomp: sp, Logf: log.Printf,
		Base: func(ctx context.Context) (string, string, error) { return base(ctx, dir, exe) }}
	return m.Make(context.Background(), c)
}

// base pulls the Containerfile's FROM, as rootd pulls the release's own base (#173), unless an earlier run did.
func base(ctx context.Context, dir, exe string) (out, cfg string, err error) {
	r, err := image.ParseRef(task.Base)
	if err != nil {
		return "", "", err
	}
	out = filepath.Join(dir, "base-"+r.Hex()+".tar")
	if _, err := os.Lstat(out); errors.Is(err, os.ErrNotExist) {
		// Docker Hub limits the pulls of an address without a login, and the runners share theirs (#886): Google's mirror
		// first, as hack/docker-mirror.conf has podman do. The digest pins the bytes, whoever serves them.
		m := r
		m.Registry = "mirror.gcr.io"
		if err := pullBase(ctx, m, dir, exe, out); err != nil {
			log.Printf("the base from %s: %v: from %s next", m.Registry, err, r.Registry)
			if err := pullBase(ctx, r, dir, exe, out); err != nil {
				return "", "", err
			}
		}
	}
	if cfg, err = image.ArchiveCheck(out); err == nil {
		err = image.CheckPin(out, r, runtime.GOARCH)
	}
	return out, cfg, err
}

func pullBase(ctx context.Context, r image.Ref, dir, exe, out string) error {
	uid, gid, err := pull.Account()
	if err != nil {
		return err
	}
	w, err := os.MkdirTemp(dir, "pull-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(w)
	if err := os.Lchown(w, uid, gid); err != nil {
		return err
	}
	if err := pull.RunUnit(ctx, pull.Unit{ID: "taskimage-base", Work: w, Exe: exe, Arch: runtime.GOARCH, Ref: r}); err != nil {
		return err
	}
	f, err := os.Create(out + ".new")
	if err != nil {
		return err
	}
	if err := errors.Join(image.FromLayout(w, f), f.Close()); err != nil {
		return err
	}
	return os.Rename(out+".new", out)
}
