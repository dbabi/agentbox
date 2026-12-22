// Package appspec reads the two files of an app.deploy context (ARCHITECTURE.md §5.3, #747): agentbox-app.json, the
// manifest, and the Containerfile, in a closed grammar. rootd reads both only from its own copy of the context, the
// bytes its CAS digest covers, so what P binds is what the build gets.
package appspec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"agentbox/internal/jcs"
	"agentbox/internal/ops"
)

// The two files, at the context's root, and their caps.
const (
	ManifestFile      = "agentbox-app.json"
	ContainerfileFile = "Containerfile"
	MaxManifest       = 16 << 10
	MaxContainerfile  = 64 << 10
)

// ShimPort is the pod shim's egress listener, 127.0.0.1:8080 in the app's network namespace (#750): no app may take it.
const ShimPort = 8080

// Manifest is agentbox-app.json: {v: 1, port, exposure, egress}. Port is the app's own listen port in its pod, exposure
// none, tailnet or service, and egress the host:port entries the app may reach, at most 16, sorted and unique.
type Manifest struct {
	V        int      `json:"v"`
	Port     int      `json:"port"`
	Exposure string   `json:"exposure"`
	Egress   []string `json:"egress"`
}

// Error is a context file's refusal, INVALID_ARGS for the agent: Field is what it refuses, a manifest key ("v", "port",
// "exposure", "egress"), an instruction's keyword ("USER"), or "" for the file as a whole; Expect is "present" for a
// missing one, else "valid". Why is for the journal: it never holds the file's bytes.
type Error struct {
	File, Field, Expect, Why string
}

func (e *Error) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("%s: %s: %s", e.File, e.Field, e.Why)
	}
	return e.File + ": " + e.Why
}

func manifestErr(field, expect, why string) error {
	return &Error{File: ManifestFile, Field: field, Expect: expect, Why: why}
}

// ErrExposure443 is a manifest that would expose the app on port 443 of the box name, approvald's alone (§5.4 Origin
// isolation item 3): exposure tailnet with port 443, or exposure tailnet:443. FLOOR_NEVER{exposure_443}, not a fix.
var ErrExposure443 = errors.New(ManifestFile + ": an exposure on port 443 of the box name")

var manifestKeys = []string{"egress", "exposure", "port", "v"}

// ParseManifest reads the manifest from b, strict JSON of at most MaxManifest bytes: RFC 8785's refusals (a repeated
// key, invalid UTF-8, data after the value), exactly the four keys, each of its type, then ErrExposure443, then each
// value in its grammar, which is the grammar of the bound inputs P binds from it (ops.KindPort, KindExposure,
// KindHostPorts). hash is the hex SHA-256 of the manifest's JCS, manifestHash.
func ParseManifest(b []byte) (m Manifest, hash string, err error) {
	if len(b) > MaxManifest {
		return m, "", manifestErr("", "valid", fmt.Sprintf("%d bytes, over %d", len(b), MaxManifest))
	}
	c, err := jcs.Canonical(b)
	if err != nil {
		return m, "", manifestErr("", "valid", "not one JSON value: "+err.Error())
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(c, &raw) != nil {
		return m, "", manifestErr("", "valid", "not a JSON object")
	}
	for k := range raw {
		if !slices.Contains(manifestKeys, k) {
			return m, "", manifestErr("", "valid", "a key that is not v, port, exposure or egress")
		}
	}
	for _, k := range manifestKeys {
		if _, ok := raw[k]; !ok {
			return m, "", manifestErr(k, "present", "missing")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(c))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && slices.Contains(manifestKeys, te.Field) {
			return m, "", manifestErr(te.Field, "valid", "not a "+te.Type.String())
		}
		return m, "", manifestErr("", "valid", "does not decode")
	}
	if m.Exposure == "tailnet:443" || m.Exposure == "tailnet" && m.Port == 443 {
		return m, "", ErrExposure443
	}
	egress := make([]any, len(m.Egress))
	for i, e := range m.Egress {
		egress[i] = e
	}
	switch {
	case m.V != 1:
		return m, "", manifestErr("v", "valid", "not 1")
	case !ops.KindExposure.Valid(m.Exposure):
		return m, "", manifestErr("exposure", "valid", "not none, tailnet or service")
	case m.Port < 1024 || m.Port > 65535 || m.Port == ShimPort:
		return m, "", manifestErr("port", "valid", fmt.Sprintf("not 1024 to 65535 but %d", ShimPort))
	case m.Egress == nil || !ops.KindHostPorts.Valid(egress):
		return m, "", manifestErr("egress", "valid", "not at most 16 host:port entries, sorted and unique")
	}
	h := sha256.Sum256(c)
	return m, hex.EncodeToString(h[:]), nil
}
