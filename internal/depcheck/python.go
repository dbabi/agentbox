package depcheck

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
)

var (
	// the folder of an installed package: its name and its version, both escaped, so there is one "-"
	reDistInfo      = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._]*[A-Za-z0-9])?)-([A-Za-z0-9.!+_]+)\.dist-info$`)
	rePythonVersion = regexp.MustCompile(`^[A-Za-z0-9.!+_]*$`)
	reNameRuns      = regexp.MustCompile(`[_.]+`)
)

// Record reads the RECORD of one installed package. file is its own path, relative to the environment: the package's
// name, in its PEP 503 form, and its version come from the folder that holds it. Each row for a file in the environment
// is a pin that owns this file. A row's hash is left out, because a task can write that too.
func Record(file string, b []byte) ([]Pin, error) {
	return read("python", b, func(l *list, b []byte) error { return l.record(file, b) })
}

func (l *list) record(file string, b []byte) error {
	if len(file) > maxText || !inside(file) || path.Base(file) != "RECORD" {
		return &Error{Reason: syntax}
	}
	dir := path.Dir(file)
	m := reDistInfo.FindStringSubmatch(path.Base(dir))
	if m == nil {
		return &Error{Reason: syntax}
	}
	name, version := strings.ToLower(reNameRuns.ReplaceAllString(m[1], "-")), m[2]
	for n, s := range lines(b) {
		if n > maxLines {
			return &Error{tooMany, n} // rows that give no pin cost time too
		}
		// an odd number of quotes is a field that goes on in the next line. encoding/csv would take it, and up to a
		// gigabyte for a file of them. It also skips an empty line, on which Python fails. And Python ends a line at some
		// of the characters that aren't plain
		if s == "" || len(s) > maxLine || strings.Count(s, `"`)%2 != 0 || !plain(s) {
			return &Error{syntax, n}
		}
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = 3
	for {
		row, err := r.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				return &Error{syntax, pe.Line}
			}
			return &Error{Reason: syntax}
		}
		line, _ := r.FieldPos(0)
		if row[0] == "" {
			return &Error{syntax, line}
		}
		p := row[0]
		if !path.IsAbs(p) {
			p = path.Join(path.Dir(dir), p)
		}
		if !inside(p) {
			continue // outside the environment, or absolute: where the environment lies isn't known here
		}
		// p can be the start of a much longer text, which the pin would keep
		if err := l.add(line, Pin{Name: name, Version: version, File: strings.Clone(p)}); err != nil {
			return err
		}
	}
}

// PyVenv reads a pyvenv.cfg: one pin for the Python that the file names, with the folder of its program as the source.
func PyVenv(b []byte) ([]Pin, error) { return read("python", b, (*list).pyVenv) }

func (l *list) pyVenv(b []byte) error {
	keys := map[string]string{}
	for n, s := range lines(b) {
		if !plain(strings.ReplaceAll(s, "\t", " ")) {
			return &Error{syntax, n}
		}
		k, v, ok := strings.Cut(s, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || k != "home" && k != "version" && k != "version_info" {
			continue
		}
		if _, twice := keys[k]; twice {
			return &Error{syntax, n} // Python's start takes the first home, and its site module the last
		}
		keys[k] = strings.TrimSpace(v)
		if k != "home" && !rePythonVersion.MatchString(keys[k]) {
			return &Error{syntax, n}
		}
	}
	if keys["home"] == "" {
		return &Error{Reason: syntax}
	}
	return l.add(0, Pin{Name: "python", Version: from(cmp.Or(keys["version_info"], keys["version"]), keys["home"])})
}
