package depcheck

import (
	"regexp"
	"slices"
	"strings"
)

// The registry that uv takes if nothing else is said, and where that one keeps its files.
const pypi, pypiFiles = "https://pypi.org/simple", "https://files.pythonhosted.org"

// rePyHash is a hash that uv and pip check, by its length. uv takes an MD5 too: that says nothing.
var rePyHash = regexp.MustCompile(`^(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|(?:sha512|blake2b):[0-9a-f]{128}|md5:[0-9a-f]{32})$`)

// UVLock reads a uv.lock of the format 1: one pin for each package, with its name in the PEP 503 form.
//
// Its Hash has the hashes of all its files, and is empty if one of them has none, or only an MD5, because uv can install that file. The
// source says where the package comes from, unless that is PyPI. It has each file too that isn't on the registry's own host, or that has
// another name than the package: uv downloads from the address that stands beside a file, whatever the registry is.
func UVLock(b []byte) ([]Pin, error) { return read("python", b, (*list).uvLock) }

func (l *list) uvLock(b []byte) error {
	packages, root, err := lockTables(b, func(version int64, there bool) bool { return version == 1 }, "version", "revision", "requires-python", "requires-preview-features",
		"resolution-markers", "supported-markers", "required-markers", "conflicts", "options", "manifest", "package")
	if err != nil {
		return err
	}
	direct := map[string]bool{}
	ask := func(names []string) {
		for _, n := range names {
			direct[n] = true
		}
	}
	manifest, ok := get[*table](root, "manifest")
	if ok && manifest != nil {
		var names []string
		if names, ok = groups(manifest, "dependency-groups"); ok {
			ask(names)
		}
	}
	if !ok {
		return &Error{Reason: syntax}
	}
	sources := make([]pySource, len(packages))
	for i, p := range packages {
		deps, ok1 := requests(p.values["dependencies"])
		extras, ok2 := groups(p, "optional-dependencies")
		dev, ok3 := groups(p, "dev-dependencies")
		s, ok4 := sourceOf(p)
		if !ok1 || !ok2 || !ok3 || !ok4 || !p.only("name", "version", "source", "resolution-markers", "default-groups", "dependencies", "optional-dependencies", "dev-dependencies",
			"group-requires-python", "metadata", "sdist", "wheels") {
			return &Error{syntax, lineAt(b, p.at)}
		}
		if sources[i] = s; s.kind == "directory" || s.kind == "editable" || s.kind == "virtual" {
			ask(slices.Concat(deps, extras, dev))
		}
	}
	for i, p := range packages {
		pin, ok := sources[i].pin(p)
		if !ok {
			return &Error{syntax, lineAt(b, p.at)}
		}
		pin.Direct = direct[pin.Name]
		if err := l.onceAt(b, p, pin); err != nil {
			return err
		}
	}
	return nil
}

// requests gives the names in a list of what a package asks for.
func requests(v any) (names []string, ok bool) {
	if v == nil {
		return nil, true
	}
	l, ok := v.([]any)
	for _, v := range l {
		t, isTable := v.(*table)
		if !isTable {
			return nil, false
		}
		s, _ := t.text("name")
		if s = pyName(s); s == "" {
			return nil, false
		}
		names = append(names, s)
	}
	return names, ok
}

// groups gives those of all lists in the table at name in t.
func groups(t *table, name string) (names []string, ok bool) {
	lists, ok := get[*table](t, name)
	if lists == nil || !ok {
		return nil, ok
	}
	for _, v := range lists.values {
		more, ok := requests(v)
		if !ok {
			return nil, false
		}
		names = append(names, more...)
	}
	return names, true
}

// pySource is where uv takes a package from.
type pySource struct{ kind, at, below string }

func sourceOf(p *table) (s pySource, ok bool) {
	t, ok := get[*table](p, "source")
	if t == nil || !ok {
		return s, false
	}
	for _, kind := range []string{"registry", "git", "url", "path", "directory", "editable", "virtual"} {
		if _, there := t.values[kind]; there {
			s.kind = kind // if there are two, the first one is an unknown name below
		}
	}
	names := []string{s.kind}
	if s.kind == "url" {
		names = append(names, "subdirectory")
	}
	var ok1, ok2 bool
	s.at, ok1 = t.text(s.kind)
	s.below, ok2 = t.text("subdirectory")
	return s, ok1 && ok2 && s.at != "" && t.only(names...)
}

// pin gives the pin of the package p, which comes from s.
func (s pySource) pin(p *table) (pin Pin, ok bool) {
	raw, _ := p.text("name")
	version, ok := p.text("version")
	if pin.Name = pyName(raw); pin.Name == "" || !ok {
		return pin, false
	}
	parsed, ok := parsePy(version) // once, and not for each file
	if !ok && version != "" {
		return pin, false
	}
	files, ok := pyFiles(p)
	if !ok {
		return pin, false
	}
	pin.Hash = hashOf(files)
	source := ""
	switch s.kind {
	case "registry":
		if version == "" {
			return pin, false
		}
		host := pypiFiles
		if source = strings.TrimSuffix(s.at, "/"); source == pypi {
			source = ""
		} else if i := strings.Index(source, "://"); i < 0 {
			source, host = "file:"+source, ""
		} else {
			host = hostOf(source)
		}
		var others []string
		for _, f := range files {
			if (f.url == "") == (f.path == "") || f.url == "" && host != "" {
				return pin, false // uv installs no file without its address, and of a url and a path it takes one
			}
			if odd := f.other(pin.Name, parsed, host); odd != "" {
				others = append(others, odd)
			}
		}
		slices.Sort(others)
		if source != "" {
			others = slices.Insert(others, 0, source)
		}
		source = strings.Join(slices.Compact(others), " ")
	case "git":
		source = "git+" + s.at
	case "url":
		source = strings.TrimSpace(s.at + " " + s.below)
	case "path":
		source = "file:" + s.at
	default:
		version, source = "", "file:"+s.at // else each release of the project itself would be a changed package
	}
	pin.Version = from(version, source)
	return pin, true
}

// pyFile is one file of a package.
type pyFile struct{ url, path, hash string }

func pyFiles(p *table) (files []pyFile, ok bool) {
	wheels, ok := get[[]any](p, "wheels")
	if !ok {
		return nil, false
	}
	if sdist, there := p.values["sdist"]; there {
		wheels = append([]any{sdist}, wheels...)
	}
	for _, v := range wheels {
		t, isTable := v.(*table)
		if !isTable || !t.only("url", "path", "filename", "hash", "size", "upload-time") {
			return nil, false
		}
		var f pyFile
		var ok1, ok2, ok3, ok4 bool
		f.url, ok1 = t.text("url")
		f.path, ok2 = t.text("path")
		_, ok3 = t.text("filename")
		f.hash, ok4 = t.text("hash")
		if !ok1 || !ok2 || !ok3 || !ok4 || f.hash != "" && !rePyHash.MatchString(f.hash) {
			return nil, false
		}
		files = append(files, f)
	}
	return files, true
}

// hashOf is the Hash of a package with these files.
func hashOf(files []pyFile) string {
	var hashes []string
	for _, f := range files {
		if f.hash == "" || strings.HasPrefix(f.hash, "md5:") {
			return ""
		}
		hashes = append(hashes, f.hash)
	}
	slices.Sort(hashes)
	return strings.Join(slices.Compact(hashes), " ")
}

// hostOf is the scheme and the host of an address, or "" if it has none. It goes by the text alone.
func hostOf(address string) string {
	scheme, rest, ok := strings.Cut(address, "://")
	host, _, _ := strings.Cut(rest, "/")
	if !ok || scheme == "" || host == "" {
		return ""
	}
	return scheme + "://" + host
}

// other is what is odd about the place of f, a file of the version of a package whose registry keeps its files on host: "" for nothing, the
// host if that is another one, or the whole address if the file isn't this package's by its name, or if the address isn't a plain one.
func (f pyFile) other(name string, version pyVersion, host string) string {
	at := f.url
	if at == "" {
		at = f.path
	}
	file := at[strings.LastIndexByte(at, '/')+1:]
	if f.url != "" {
		file = strings.ReplaceAll(file, "%2B", "+")
	}
	switch {
	case strings.ContainsAny(at, `?#\`) || strings.Contains(file, "%") || !isOf(file, name, version) || f.url != "" && hostOf(at) == "":
		return at
	case f.url != "" && hostOf(at) != host:
		return hostOf(at)
	}
	return ""
}

// isOf is whether file is the name of a wheel or a source package of this version of a package.
func isOf(file, name string, version pyVersion) bool {
	is := func(n, v string) bool {
		w, ok := parsePy(v)
		return ok && pyName(n) == name && w.compare(version) == 0
	}
	if stem, ok := strings.CutSuffix(file, ".whl"); ok {
		n, rest, _ := strings.Cut(stem, "-")
		v, _, tags := strings.Cut(rest, "-")
		return tags && is(n, v)
	}
	stem, ok := strings.CutSuffix(file, ".tar.gz")
	if !ok {
		stem, ok = strings.CutSuffix(file, ".zip")
	}
	i := strings.LastIndexByte(stem, '-')
	return ok && i >= 0 && is(stem[:i], stem[i+1:])
}
