// Package jcs is RFC 8785, the JSON Canonicalization Scheme: the one encoder of the bytes an approval signs
// (ARCHITECTURE.md §5.2). rootd, the laptop CLI and the phone page hash the same bytes, so H is the same on all three.
// testdata/shared is the set the page's own encoder must match byte for byte.
package jcs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/go-json-experiment/json/jsontext"
)

// ErrInvalid is every refusal. Its text never holds a byte of the input, which may be an agent's.
var ErrInvalid = errors.New("jcs: not a canonicalizable JSON value")

// Canonical returns the RFC 8785 form of the one JSON value in b: members sorted by their names' UTF-16 code units,
// no whitespace, numbers as ECMAScript writes them, and strings with only '"', '\' and U+0000 to U+001F escaped. It
// refuses a repeated member name, invalid UTF-8, an escaped lone surrogate, data after the value, NaN or Infinity (no
// JSON number spells them), and a number outside float64's range. b is not changed.
func Canonical(b []byte) ([]byte, error) {
	if err := finite(b); err != nil {
		return nil, err
	}
	v := jsontext.Value(bytes.Clone(b)) // Canonicalize rewrites its value in place
	if err := v.Canonicalize(); err != nil {
		return nil, refused(err)
	}
	return v, nil
}

// finite refuses a number whose float64 parse overflows: Canonicalize would write it as ±MaxFloat64
// (internal/jsonwire/encode.go:284-287 in go-json-experiment/json v1.27.2). One that underflows is 0, as in
// ECMAScript.
func finite(b []byte) error {
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.ReadToken()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return refused(err)
		}
		if tok.Kind() == '0' {
			if _, err := strconv.ParseFloat(tok.String(), 64); err != nil {
				return fmt.Errorf("%w: a number outside float64's range before byte %d", ErrInvalid, d.InputOffset())
			}
		}
	}
}

// refused is ErrInvalid at err's offset: jsontext's own text can quote the input.
func refused(err error) error {
	var se *jsontext.SyntacticError
	if errors.As(err, &se) {
		return fmt.Errorf("%w at byte %d", ErrInvalid, se.ByteOffset)
	}
	return ErrInvalid
}
