package webauthn_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"agentbox/internal/webauthn"
	"agentbox/internal/webauthn/webauthntest"
)

const box = "agentbox.tail1234.ts.net"

var challenge = bytes.Repeat([]byte{0xa7}, 32)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// #353: the client-data check both ceremonies use. Only the exact origin https://<box> passes: not :443, a path, a
// trailing slash, upper case, http, :8443, another name or the tailnet's parent domain. crossOrigin may be absent or
// the JSON boolean false, never true, a string or null; topOrigin may not be there; type and challenge must be exact.
// Browser-shaped client data, with "crossOrigin":false and the key Chrome adds, passes. A key twice, also spelled with
// an escape, invalid UTF-8, a field of another JSON type, data after the object and anything but an object fail.
func TestClientData(t *testing.T) {
	c := b64(challenge)
	ok := `{"type":"webauthn.create","challenge":"` + c + `","origin":"https://` + box + `","crossOrigin":false}`
	for _, tc := range []struct {
		name, cd string
		want     error
	}{
		{"browser-shaped, crossOrigin false", ok, nil},
		{"no crossOrigin", `{"type":"webauthn.create","challenge":"` + c + `","origin":"https://` + box + `"}`, nil},
		{"Chrome's extra key, keys in any order", `{"origin":"https://` + box + `","type":"webauthn.create","crossOrigin":false,"challenge":"` + c +
			`","other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}`, nil},
		{"spaces", " {\"type\" : \"webauthn.create\",\n\"challenge\":\"" + c + "\", \"origin\":\"https://" + box + "\"} ", nil},
		{"an escaped origin that decodes to it", strings.Replace(ok, `"https://`, `"https:\/\/`, 1), nil},
		{":443", strings.Replace(ok, box+`"`, box+`:443"`, 1), webauthn.BadOrigin},
		{"a path /x", strings.Replace(ok, box+`"`, box+`/x"`, 1), webauthn.BadOrigin},
		{"a trailing slash", strings.Replace(ok, box+`"`, box+`/"`, 1), webauthn.BadOrigin},
		{"upper case", strings.Replace(ok, box, strings.ToUpper(box), 1), webauthn.BadOrigin},
		{"http", strings.Replace(ok, "https://", "http://", 1), webauthn.BadOrigin},
		{":8443, the ntfy front", strings.Replace(ok, box+`"`, box+`:8443"`, 1), webauthn.BadOrigin},
		{"an app's port", strings.Replace(ok, box+`"`, box+`:10001"`, 1), webauthn.BadOrigin},
		{"another name", strings.Replace(ok, box, "other.tail1234.ts.net", 1), webauthn.BadOrigin},
		{"the tailnet's parent domain", strings.Replace(ok, box, "tail1234.ts.net", 1), webauthn.BadOrigin},
		{"a trailing dot", strings.Replace(ok, box+`"`, box+`."`, 1), webauthn.BadOrigin},
		{"no origin", `{"type":"webauthn.create","challenge":"` + c + `"}`, webauthn.BadOrigin},
		{"crossOrigin true", strings.Replace(ok, "false", "true", 1), webauthn.BadCrossOrigin},
		{`crossOrigin "false"`, strings.Replace(ok, "false", `"false"`, 1), webauthn.BadCrossOrigin},
		{"crossOrigin null", strings.Replace(ok, "false", "null", 1), webauthn.BadCrossOrigin},
		{"crossOrigin 0", strings.Replace(ok, "false", "0", 1), webauthn.BadCrossOrigin},
		{"a topOrigin", strings.Replace(ok, "}", `,"topOrigin":"https://`+box+`"}`, 1), webauthn.BadTopOrigin},
		{"an empty topOrigin", strings.Replace(ok, "}", `,"topOrigin":""}`, 1), webauthn.BadTopOrigin},
		{"webauthn.get", strings.Replace(ok, "webauthn.create", "webauthn.get", 1), webauthn.BadType},
		{"no type", strings.Replace(ok, `"type":"webauthn.create",`, "", 1), webauthn.BadType},
		{"another challenge", strings.Replace(ok, c, b64(bytes.Repeat([]byte{1}, 32)), 1), webauthn.BadChallenge},
		{"the challenge padded", strings.Replace(ok, c, base64.URLEncoding.EncodeToString(challenge), 1), webauthn.BadChallenge},
		{"the challenge in standard base64", strings.Replace(ok, c, base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)), 1), webauthn.BadChallenge},
		{"origin twice", strings.Replace(ok, "}", `,"origin":"https://`+box+`"}`, 1), webauthn.BadClientData},
		{"origin twice, one escaped", strings.Replace(ok, "}", `,"orig\u0069n":"https://`+box+`"}`, 1), webauthn.BadClientData},
		{"invalid UTF-8", strings.Replace(ok, `"crossOrigin"`, "\"x\xff\":1,\"crossOrigin\"", 1), webauthn.BadClientData},
		{"origin a number", `{"type":"webauthn.create","challenge":"` + c + `","origin":7}`, webauthn.BadClientData},
		{"type an object", strings.Replace(ok, `"webauthn.create"`, `{"a":"webauthn.create"}`, 1), webauthn.BadClientData},
		{"data after it", ok + "{}", webauthn.BadClientData},
		{"an array", "[" + ok + "]", webauthn.BadClientData},
		{"cut short", ok[:len(ok)-1], webauthn.BadClientData},
		{"empty", "", webauthn.BadClientData},
	} {
		if err := webauthn.ClientData([]byte(tc.cd), "webauthn.create", "https://"+box, challenge); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	// the same check takes webauthn.get for #25's assertions
	get := strings.Replace(ok, "webauthn.create", "webauthn.get", 1)
	if err := webauthn.ClientData([]byte(get), "webauthn.get", "https://"+box, challenge); err != nil {
		t.Errorf("webauthn.get: %v", err)
	}
}

// register runs Register on r's encoding.
func register(r *webauthntest.Registration) (webauthn.Credential, error) {
	cd, att := r.Encode()
	return webauthn.Register(cd, att, box, challenge)
}

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// #353: each finish check, for both algorithms. A registration as a browser sends it passes, with its credential id,
// its COSE key as authData held it, its algorithm, its AAGUID as a UUID and its counter. Each change fails with the
// check's word: the client data, an rpIdHash of the tailnet's parent domain or of another name, UP, UV or AT clear,
// a credential id of 0 or 1024 bytes, another key type or curve, an attestation object with a key more, a key less
// or a key of another type, and bytes after the key. The attestation statement is never checked: a packed one with
// a garbage signature passes.
func TestRegister(t *testing.T) {
	for _, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		k := webauthntest.NewKey(alg)
		c, err := register(k.Register(box, challenge))
		if err != nil || !bytes.Equal(c.ID, k.CredID) || !bytes.Equal(c.COSEKey, k.COSE()) || c.Alg != alg ||
			c.AAGUID != "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" || c.SignCount != 0 {
			t.Fatalf("alg %d: %+v, %v", alg, c, err)
		}
		ec2 := func(alg, crv int64) []byte {
			b, _ := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: 2, Algorithm: alg},
				Curve: crv, XCoord: bytes.Repeat([]byte{1}, 32), YCoord: bytes.Repeat([]byte{2}, 32)})
			return b
		}
		okp := func(alg, crv int64) []byte {
			b, _ := webauthncbor.Marshal(webauthncose.OKPPublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: 1, Algorithm: alg},
				Curve: crv, XCoord: bytes.Repeat([]byte{3}, 32)})
			return b
		}
		for _, tc := range []struct {
			name string
			edit func(r *webauthntest.Registration)
			want error
		}{
			{"a 1-byte credential id", func(r *webauthntest.Registration) { r.CredID = []byte{9} }, nil},
			{"a 1023-byte credential id", func(r *webauthntest.Registration) { r.CredID = bytes.Repeat([]byte{9}, 1023) }, nil},
			{"BE, BS and a counter", func(r *webauthntest.Registration) { r.Flags |= 0x18; r.SignCount = 7 }, nil},
			{"extensions", func(r *webauthntest.Registration) {
				r.Flags |= webauthn.FlagED
				r.Extensions, _ = webauthncbor.Marshal(map[string]any{"credProtect": 2})
			}, nil},
			{"a packed attestation with a garbage signature", func(r *webauthntest.Registration) {
				r.Fmt, r.AttStmt = "packed", map[string]any{"alg": -7, "sig": []byte{1, 2, 3}}
			}, nil},
			{"the origin :443", func(r *webauthntest.Registration) { r.Set("origin", "https://"+box+":443") }, webauthn.BadOrigin},
			{"webauthn.get", func(r *webauthntest.Registration) { r.Set("type", "webauthn.get") }, webauthn.BadType},
			{"crossOrigin true", func(r *webauthntest.Registration) { r.Set("crossOrigin", true) }, webauthn.BadCrossOrigin},
			{"a topOrigin", func(r *webauthntest.Registration) { r.Set("topOrigin", "https://"+box) }, webauthn.BadTopOrigin},
			{"another challenge", func(r *webauthntest.Registration) { r.Set("challenge", b64(make([]byte, 32))) }, webauthn.BadChallenge},
			{"rpIdHash of the tailnet's parent domain", func(r *webauthntest.Registration) { r.RPID = "tail1234.ts.net" }, webauthn.BadRPID},
			{"rpIdHash of another name", func(r *webauthntest.Registration) { r.RPID = "other.tail1234.ts.net" }, webauthn.BadRPID},
			{"rpIdHash of the name in upper case", func(r *webauthntest.Registration) { r.RPID = strings.ToUpper(box) }, webauthn.BadRPID},
			{"UP clear", func(r *webauthntest.Registration) { r.Flags &^= webauthn.FlagUP }, webauthn.BadFlags},
			{"UV clear", func(r *webauthntest.Registration) { r.Flags &^= webauthn.FlagUV }, webauthn.BadFlags},
			{"AT clear", func(r *webauthntest.Registration) { r.Flags &^= webauthn.FlagAT }, webauthn.BadFlags},
			{"no credential id", func(r *webauthntest.Registration) { r.CredID = nil }, webauthn.BadCredential},
			{"a 1024-byte credential id", func(r *webauthntest.Registration) { r.CredID = bytes.Repeat([]byte{9}, 1024) }, webauthn.BadCredential},
			{"ES384", func(r *webauthntest.Registration) { r.COSEKey = ec2(-35, 2) }, webauthn.BadAlg},
			{"ES256 on P-384", func(r *webauthntest.Registration) { r.COSEKey = ec2(-7, 2) }, webauthn.BadAlg},
			{"ES256 with no curve", func(r *webauthntest.Registration) { r.COSEKey = ec2(-7, 0) }, webauthn.BadAlg},
			{"ES256 off the curve", func(r *webauthntest.Registration) { r.COSEKey = ec2(-7, 1) }, webauthn.BadAlg},
			{"Ed25519 by its new number, -19", func(r *webauthntest.Registration) { r.COSEKey = okp(-19, 6) }, webauthn.BadAlg},
			{"EdDSA on Ed448", func(r *webauthntest.Registration) { r.COSEKey = okp(-8, 7) }, webauthn.BadAlg},
			{"an RSA key", func(r *webauthntest.Registration) {
				r.COSEKey, _ = webauthncbor.Marshal(webauthncose.RSAPublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: 3, Algorithm: -257},
					Modulus: bytes.Repeat([]byte{0xc5}, 256), Exponent: []byte{1, 0, 1}})
			}, webauthn.BadAlg},
			{"no COSE key", func(r *webauthntest.Registration) { r.COSEKey = nil }, webauthn.BadAuthData},
			{"bytes after the key, with no ED", func(r *webauthntest.Registration) { r.Extensions = []byte{0xa0} }, webauthn.BadAuthData},
			{"ED with no extensions", func(r *webauthntest.Registration) { r.Flags |= webauthn.FlagED }, webauthn.BadAuthData},
			{"ED with two maps", func(r *webauthntest.Registration) { r.Flags |= webauthn.FlagED; r.Extensions = []byte{0xa0, 0xa0} }, webauthn.BadAuthData},
		} {
			r := k.Register(box, challenge)
			tc.edit(r)
			if c, err := register(r); !errors.Is(err, tc.want) || err == nil && len(c.ID) != len(r.CredID) {
				t.Errorf("alg %d, %s: %+v, %v; want %v", alg, tc.name, c, err, tc.want)
			}
		}
		// the attestation object itself
		cd, _ := k.Register(box, challenge).Encode()
		ad := k.Register(box, challenge).AuthData()
		for name, att := range map[string]any{
			"a key more":          map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad, "x": 1},
			"no attStmt":          map[string]any{"fmt": "none", "authData": ad},
			"fmt a number":        map[string]any{"fmt": 1, "attStmt": map[string]any{}, "authData": ad},
			"attStmt an array":    map[string]any{"fmt": "none", "attStmt": []any{}, "authData": ad},
			"authData a string":   map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": string(ad)},
			"an array, not a map": []any{"none", map[string]any{}, ad},
		} {
			b, _ := webauthncbor.Marshal(att)
			if _, err := webauthn.Register(cd, b, box, challenge); !errors.Is(err, webauthn.BadAttestation) {
				t.Errorf("alg %d, attestation object with %s: %v", alg, name, err)
			}
		}
		good, att := k.Register(box, challenge).Encode()
		if _, err := webauthn.Register(good, append(att, 0), box, challenge); !errors.Is(err, webauthn.BadAttestation) {
			t.Errorf("alg %d, a byte after the attestation object: %v", alg, err)
		}
	}
}

// #353: authenticator data parses as WebAuthn lays it out, for assertions too: 37 bytes with AT and ED clear, then
// nothing; the RP ID hash, flags and counter in place.
func TestParseAuthData(t *testing.T) {
	h := sha256.Sum256([]byte(box))
	b := append(h[:], webauthn.FlagUP|webauthn.FlagUV, 0, 0, 1, 2)
	a, err := webauthn.ParseAuthData(b)
	if err != nil || a.RPIDHash != h || a.Flags != 5 || a.SignCount != 258 || a.CredID != nil || a.COSEKey != nil {
		t.Fatalf("%+v, %v", a, err)
	}
	for name, bad := range map[string][]byte{"36 bytes": b[:36], "a byte more": append(b, 0), "AT and no credential": append(append(h[:], 0x45), 0, 0, 0, 0)} {
		if _, err := webauthn.ParseAuthData(bad); !errors.Is(err, webauthn.BadAuthData) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzRegistration: Register on any client data and attestation object never panics, and a registration it passes
// names a credential id of 1 to 1023 bytes, ES256 or EdDSA, a COSE key go-webauthn parses and an AAGUID as a UUID.
func FuzzRegistration(f *testing.F) {
	for _, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		k := webauthntest.NewKey(alg)
		cd, att := k.Register(box, challenge).Encode()
		f.Add(cd, att)
		r := k.Register(box, challenge)
		r.Flags |= webauthn.FlagED
		r.Extensions = []byte{0xa1, 0x61, 0x78, 0x01}
		cd, att = r.Encode()
		f.Add(cd, att)
		r = k.Register(box, challenge)
		r.RPID = "tail1234.ts.net"
		cd, att = r.Encode()
		f.Add(cd, att)
	}
	f.Add([]byte(`{}`), []byte{0xa0})
	f.Fuzz(func(t *testing.T, cd, att []byte) {
		c, err := webauthn.Register(cd, att, box, challenge)
		if err != nil {
			var r webauthn.Refused
			if !errors.As(err, &r) {
				t.Fatalf("not a Refused: %v", err)
			}
			return
		}
		if len(c.ID) < 1 || len(c.ID) > 1023 || c.Alg != webauthn.AlgES256 && c.Alg != webauthn.AlgEdDSA || !reUUID.MatchString(c.AAGUID) {
			t.Fatalf("passed %+v", c)
		}
		if _, err := webauthncose.ParsePublicKey(c.COSEKey); err != nil {
			t.Fatalf("its COSE key: %v", err)
		}
	})
}

// assert runs Assert on a's encoding, for k's stored key and alg.
func assert(k *webauthntest.Key, a *webauthntest.Assertion) (uint32, error) {
	cd, ad, sig := a.Encode()
	return webauthn.Assert(cd, ad, sig, k.COSE(), k.Alg, box, challenge)
}

// #25: each assertion check, for both algorithms. An assertion as a browser sends it passes, with its counter; so do
// one with no crossOrigin, one with Chrome's extra key, extensions, and the BE and BS flags. Only https://<box> passes:
// not :443, a trailing /, /x, upper case, http, :8443, an app's :10001, another name, or a second origin key. A
// webauthn.create, crossOrigin true, a topOrigin, another challenge (H's hex digits, H padded or in standard base64
// included), an rpIdHash of another name, UP or UV clear, AT set, and authenticator data that doesn't parse are
// refused with their check's word. The key must be the stored alg's: another algorithm's, ES384 or RSA is alg.
func TestAssert(t *testing.T) {
	for _, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		k := webauthntest.NewKey(alg)
		if n, err := assert(k, k.Assert(box, challenge)); n != 0 || err != nil {
			t.Fatalf("alg %d: a browser's assertion: %d, %v", alg, n, err)
		}
		a := k.Assert(box, challenge)
		a.SignCount = 7
		if n, err := assert(k, a); n != 7 || err != nil {
			t.Errorf("alg %d: a counter of 7: %d, %v", alg, n, err)
		}
		attested := append(append(append(make([]byte, 16), 0, 16), k.CredID...), k.COSE()...) // AAGUID, id length, id, key
		for _, tc := range []struct {
			name string
			edit func(a *webauthntest.Assertion)
			want error
		}{
			{"no crossOrigin", func(a *webauthntest.Assertion) { a.Drop("crossOrigin") }, nil},
			{"Chrome's extra key", func(a *webauthntest.Assertion) {
				a.Set("other_keys_can_be_added_here", "do not compare clientDataJSON against a template. See https://goo.gl/yabPex")
			}, nil},
			{"extensions", func(a *webauthntest.Assertion) {
				a.Flags |= webauthn.FlagED
				a.Extensions = []byte{0xa1, 0x61, 0x78, 0x01}
			}, nil},
			{"BE and BS", func(a *webauthntest.Assertion) { a.Flags |= 0x18 }, nil},
			{":443", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+box+":443") }, webauthn.BadOrigin},
			{"a trailing /", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+box+"/") }, webauthn.BadOrigin},
			{"a path /x", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+box+"/x") }, webauthn.BadOrigin},
			{"upper case", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+strings.ToUpper(box)) }, webauthn.BadOrigin},
			{"http", func(a *webauthntest.Assertion) { a.Set("origin", "http://"+box) }, webauthn.BadOrigin},
			{":8443, the ntfy front", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+box+":8443") }, webauthn.BadOrigin},
			{":10001, an app's", func(a *webauthntest.Assertion) { a.Set("origin", "https://"+box+":10001") }, webauthn.BadOrigin},
			{"another name", func(a *webauthntest.Assertion) { a.Set("origin", "https://other.tail1234.ts.net") }, webauthn.BadOrigin},
			{"a second origin key", func(a *webauthntest.Assertion) {
				a.ClientData = append(a.ClientData, webauthntest.Field{Key: "origin", Value: "https://" + box})
			}, webauthn.BadClientData},
			{"webauthn.create", func(a *webauthntest.Assertion) { a.Set("type", "webauthn.create") }, webauthn.BadType},
			{"crossOrigin true", func(a *webauthntest.Assertion) { a.Set("crossOrigin", true) }, webauthn.BadCrossOrigin},
			{"a topOrigin", func(a *webauthntest.Assertion) { a.Set("topOrigin", "https://"+box) }, webauthn.BadTopOrigin},
			{"another challenge", func(a *webauthntest.Assertion) { a.Set("challenge", b64(make([]byte, 32))) }, webauthn.BadChallenge},
			{"H's hex digits", func(a *webauthntest.Assertion) {
				a.Set("challenge", b64([]byte(strings.Repeat("a7", 32))))
			}, webauthn.BadChallenge},
			{"H padded", func(a *webauthntest.Assertion) { a.Set("challenge", base64.URLEncoding.EncodeToString(challenge)) }, webauthn.BadChallenge},
			{"H in standard base64", func(a *webauthntest.Assertion) { a.Set("challenge", base64.StdEncoding.EncodeToString(challenge)) },
				webauthn.BadChallenge},
			{"no challenge", func(a *webauthntest.Assertion) { a.Drop("challenge") }, webauthn.BadChallenge},
			{"rpIdHash of the tailnet's parent domain", func(a *webauthntest.Assertion) { a.RPID = "tail1234.ts.net" }, webauthn.BadRPID},
			{"rpIdHash of another name", func(a *webauthntest.Assertion) { a.RPID = "other.tail1234.ts.net" }, webauthn.BadRPID},
			{"rpIdHash of the origin", func(a *webauthntest.Assertion) { a.RPID = "https://" + box }, webauthn.BadRPID},
			{"UP clear", func(a *webauthntest.Assertion) { a.Flags &^= webauthn.FlagUP }, webauthn.BadFlags},
			{"UV clear", func(a *webauthntest.Assertion) { a.Flags &^= webauthn.FlagUV }, webauthn.BadFlags},
			{"AT set, with attested credential data", func(a *webauthntest.Assertion) { a.Flags |= webauthn.FlagAT; a.Extensions = attested },
				webauthn.BadFlags},
			{"bytes after the counter, with no ED", func(a *webauthntest.Assertion) { a.Extensions = []byte{0xa0} }, webauthn.BadAuthData},
			{"ED with no extensions", func(a *webauthntest.Assertion) { a.Flags |= webauthn.FlagED }, webauthn.BadAuthData},
		} {
			a := k.Assert(box, challenge)
			tc.edit(a)
			if _, err := assert(k, a); !errors.Is(err, tc.want) {
				t.Errorf("alg %d, %s: %v; want %v", alg, tc.name, err, tc.want)
			}
		}
		cd, ad, sig := k.Assert(box, challenge).Encode()
		if _, err := webauthn.Assert(cd, ad[:36], sig, k.COSE(), alg, box, challenge); !errors.Is(err, webauthn.BadAuthData) {
			t.Errorf("alg %d, 36 bytes of authenticator data: %v", alg, err)
		}
		other := webauthntest.NewKey(map[int64]int64{webauthn.AlgES256: webauthn.AlgEdDSA, webauthn.AlgEdDSA: webauthn.AlgES256}[alg])
		es384, _ := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: 2, Algorithm: -35},
			Curve: 2, XCoord: bytes.Repeat([]byte{1}, 48), YCoord: bytes.Repeat([]byte{2}, 48)})
		for name, c := range map[string]struct {
			key []byte
			alg int64
		}{"the stored alg another's": {k.COSE(), other.Alg}, "another algorithm's key": {other.COSE(), alg}, "ES384": {es384, -35}, "no key": {nil, alg}} {
			if _, err := webauthn.Assert(cd, ad, sig, c.key, c.alg, box, challenge); !errors.Is(err, webauthn.BadAlg) {
				t.Errorf("alg %d, %s: %v", alg, name, err)
			}
		}
	}
}

// #25: go-webauthn's COSE code verifies the signature, and only its (true, nil) passes: for both algorithms, an
// assertion valid but for one flipped bit of any one signature byte is refused, and so are one signed by another key
// of the same algorithm, one over the authenticator data alone, one whose counter or client data changed after the
// signature, and an empty signature.
func TestAssertSignature(t *testing.T) {
	for _, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		k := webauthntest.NewKey(alg)
		cd, ad, sig := k.Assert(box, challenge).Encode()
		for i := range sig {
			bad := bytes.Clone(sig)
			bad[i] ^= 0x10
			if _, err := webauthn.Assert(cd, ad, bad, k.COSE(), alg, box, challenge); !errors.Is(err, webauthn.BadSignature) {
				t.Errorf("alg %d, byte %d of the signature flipped: %v", alg, i, err)
			}
		}
		h := sha256.Sum256(cd)
		later := bytes.Clone(ad)
		later[36] = 9
		for name, c := range map[string]struct{ cd, ad, sig []byte }{
			"another key's":                {cd, ad, webauthntest.NewKey(alg).Sign(append(bytes.Clone(ad), h[:]...))},
			"over the authenticator data":  {cd, ad, k.Sign(ad)},
			"a counter changed after it":   {cd, later, sig},
			"client data changed after it": {bytes.Replace(cd, []byte(`"crossOrigin":false`), []byte(`"crossOrigin":false,"x":1`), 1), ad, sig},
			"an empty signature":           {cd, ad, nil},
		} {
			if _, err := webauthn.Assert(c.cd, c.ad, c.sig, k.COSE(), alg, box, challenge); !errors.Is(err, webauthn.BadSignature) {
				t.Errorf("alg %d, %s: %v", alg, name, err)
			}
		}
	}
	// a seed makes the same credential each time: the phone gate's authenticator keeps one across its runs
	seed := bytes.Repeat([]byte{0x42}, 32)
	for _, alg := range []int64{webauthn.AlgES256, webauthn.AlgEdDSA} {
		a, b := webauthntest.KeyFromSeed(alg, seed), webauthntest.KeyFromSeed(alg, seed)
		cd, ad, sig := a.Assert(box, challenge).Encode()
		if !bytes.Equal(a.CredID, b.CredID) || !bytes.Equal(a.COSE(), b.COSE()) {
			t.Errorf("alg %d: a seed made two credentials", alg)
		}
		if _, err := webauthn.Assert(cd, ad, sig, b.COSE(), alg, box, challenge); err != nil {
			t.Errorf("alg %d: one seed's key does not verify the other's assertion: %v", alg, err)
		}
	}
}

// FuzzAssertion: Assert on any client data, authenticator data and signature never panics, refuses with a Refused
// word, and passes only an assertion whose client data is a webauthn.get at https://<box> with the challenge, whose
// authenticator data holds the box's rpIdHash, UP and UV and no AT, and whose signature the standard library verifies
// with the credential's key over authenticatorData || SHA-256(clientDataJSON).
func FuzzAssertion(f *testing.F) {
	keys := []*webauthntest.Key{webauthntest.NewKey(webauthn.AlgES256), webauthntest.NewKey(webauthn.AlgEdDSA)}
	for i, k := range keys {
		cd, ad, sig := k.Assert(box, challenge).Encode()
		f.Add(cd, ad, sig, i == 1)
		a := k.Assert(box, challenge)
		a.Flags |= webauthn.FlagED
		a.Extensions = []byte{0xa1, 0x61, 0x78, 0x01}
		a.SignCount = 3
		cd, ad, sig = a.Encode()
		f.Add(cd, ad, sig, i == 1)
		a = k.Assert(box, challenge)
		a.Set("origin", "https://"+box+":8443")
		cd, ad, sig = a.Encode()
		f.Add(cd, ad, sig, i == 1)
	}
	f.Add([]byte(`{}`), make([]byte, 37), []byte{0x30, 0}, false)
	f.Fuzz(func(t *testing.T, cd, ad, sig []byte, ed bool) {
		k := keys[0]
		if ed {
			k = keys[1]
		}
		n, err := webauthn.Assert(cd, ad, sig, k.COSE(), k.Alg, box, challenge)
		if err != nil {
			var r webauthn.Refused
			if !errors.As(err, &r) {
				t.Fatalf("not a Refused: %v", err)
			}
			return
		}
		a, perr := webauthn.ParseAuthData(ad)
		h := sha256.Sum256(cd)
		data := append(bytes.Clone(ad), h[:]...)
		var ok bool
		switch pub := k.Public().(type) {
		case *ecdsa.PublicKey:
			d := sha256.Sum256(data)
			ok = ecdsa.VerifyASN1(pub, d[:], sig)
		case ed25519.PublicKey:
			ok = ed25519.Verify(pub, data, sig)
		}
		if webauthn.ClientData(cd, "webauthn.get", "https://"+box, challenge) != nil || perr != nil || a.RPIDHash != sha256.Sum256([]byte(box)) ||
			a.Flags&(webauthn.FlagUP|webauthn.FlagUV|webauthn.FlagAT) != webauthn.FlagUP|webauthn.FlagUV || a.SignCount != n || !ok {
			t.Fatalf("passed %q %x %x: counter %d, the standard library's verify %v", cd, ad, sig, n, ok)
		}
	})
}
