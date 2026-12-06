// Package webauthn is rootd's WebAuthn checks (ARCHITECTURE.md §5.4, #353, #25): the client-data check that both
// ceremonies use, with the exact origin, the parsing and checks of a registration's attestation object and
// authenticator data, and an approval assertion's checks. go-webauthn only parses CBOR and COSE keys and verifies an
// assertion's signature here; rootd verifies no attestation.
package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Refused is a response that fails one check: the check's fixed word, for the PASSKEY record and the journal. It never
// holds a byte of the response.
type Refused string

func (r Refused) Error() string { return "webauthn: " + string(r) }

// The checks, by their words.
const (
	BadClientData  Refused = "client_data"  // not one JSON object of unique keys and valid UTF-8, or a field not a string
	BadType        Refused = "type"         // another ceremony's type
	BadOrigin      Refused = "origin"       // not byte for byte https://<box>
	BadCrossOrigin Refused = "cross_origin" // crossOrigin present and not the JSON boolean false
	BadTopOrigin   Refused = "top_origin"   // topOrigin present
	BadChallenge   Refused = "challenge"    // not the challenge rootd issued, as unpadded base64url
	BadAttestation Refused = "attestation"  // not a CBOR map of exactly fmt, attStmt and authData
	BadAuthData    Refused = "auth_data"    // authenticator data that doesn't parse
	BadRPID        Refused = "rp_id"        // rpIdHash not SHA-256 of the box name
	BadFlags       Refused = "flags"        // UP, UV or AT clear; for an assertion, UP or UV clear, or AT set
	BadCredential  Refused = "credential"   // a credential id not 1 to 1023 bytes
	BadAlg         Refused = "alg"          // a key that is neither ES256 (EC2 P-256) nor EdDSA (OKP Ed25519), or not the stored alg's
	BadSignature   Refused = "signature"    // an assertion's signature that the credential's key doesn't verify
)

// ClientData checks clientDataJSON for one ceremony, typ webauthn.create or webauthn.get (WebAuthn §7.1 steps 5-12,
// §5.4 step 4): one JSON object with no key twice and only valid UTF-8, with nothing after it; type typ; challenge
// exactly the unpadded base64url of challenge; origin byte for byte origin, so another scheme, port, path or case
// fails; crossOrigin absent or the JSON boolean false; and no topOrigin. Other keys may be there, as browsers add them.
func ClientData(raw []byte, typ, origin string, challenge []byte) error {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return BadClientData
	}
	got := map[string]string{}
	cross := false
	for d.PeekKind() != '}' {
		name, err := d.ReadToken()
		if err != nil {
			return BadClientData
		}
		k := name.String() // before the next read, which voids the token
		v, err := d.ReadValue()
		if err != nil {
			return BadClientData
		}
		switch k {
		case "type", "challenge", "origin":
			var s string
			if v.Kind() != '"' || jsonv2.Unmarshal(v, &s) != nil {
				return BadClientData
			}
			got[k] = s
		case "crossOrigin":
			cross = v.Kind() != 'f'
		case "topOrigin":
			return BadTopOrigin
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return BadClientData
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return BadClientData
	}
	switch {
	case got["type"] != typ:
		return BadType
	case got["challenge"] != base64.RawURLEncoding.EncodeToString(challenge):
		return BadChallenge
	case got["origin"] != origin:
		return BadOrigin
	case cross:
		return BadCrossOrigin
	}
	return nil
}

// The flags of authenticator data (WebAuthn §6.1).
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagAT = 0x40 // attested credential data follows
	FlagED = 0x80 // extensions follow
)

// AuthData is authenticator data (WebAuthn §6.1): the RP ID hash, the flags and the signature counter, and with AT the
// attested credential data: its AAGUID, credential id and COSE key, as the raw bytes they came in.
type AuthData struct {
	RPIDHash  [32]byte
	Flags     byte
	SignCount uint32
	AAGUID    [16]byte
	CredID    []byte
	COSEKey   []byte
}

// ParseAuthData parses authenticator data strictly: 37 bytes, then with AT the AAGUID, a credential id of 1 to 1023
// bytes and a COSE key that is one CBOR item, then with ED one CBOR map of extensions, and nothing after.
func ParseAuthData(b []byte) (AuthData, error) {
	var a AuthData
	if len(b) < 37 {
		return a, BadAuthData
	}
	copy(a.RPIDHash[:], b)
	a.Flags, a.SignCount, b = b[32], binary.BigEndian.Uint32(b[33:37]), b[37:]
	if a.Flags&FlagAT != 0 {
		if len(b) < 18 {
			return a, BadAuthData
		}
		copy(a.AAGUID[:], b)
		n := int(binary.BigEndian.Uint16(b[16:18]))
		if n < 1 || n > 1023 {
			return a, BadCredential
		}
		if len(b) < 18+n {
			return a, BadAuthData
		}
		a.CredID, b = bytes.Clone(b[18:18+n]), b[18+n:]
		var key webauthncbor.RawMessage
		k, err := webauthncbor.UnmarshalFirst(b, &key)
		if err != nil {
			return a, BadAuthData
		}
		a.COSEKey, b = bytes.Clone(b[:k]), b[k:]
	}
	if a.Flags&FlagED != 0 {
		var ext map[string]webauthncbor.RawMessage
		if webauthncbor.Unmarshal(b, &ext) != nil {
			return a, BadAuthData
		}
		b = nil
	}
	if len(b) != 0 {
		return a, BadAuthData
	}
	return a, nil
}

// The COSE algorithms a credential may use, with their key types and curves (RFC 9053).
const (
	AlgES256 = -7 // EC2, P-256
	AlgEdDSA = -8 // OKP, Ed25519
)

// Credential is the new credential of a registration that passed: its id, its COSE key as the bytes authData held,
// the key's algorithm, the authenticator's AAGUID as a lowercase UUID, and the signature counter.
type Credential struct {
	ID, COSEKey []byte
	Alg         int64
	AAGUID      string
	SignCount   uint32
}

// Register checks a registration for the box (§5.4 Passkey registration step 3, #353), whose name is the RP ID: the
// client data of a webauthn.create at https://<box> with challenge, then an attestation object of exactly fmt, attStmt
// and authData, whose attestation is stored and never verified, then authData with rpIdHash SHA-256(box), UP, UV and
// AT set, a credential id of 1 to 1023 bytes, and a COSE key for ES256 or EdDSA that go-webauthn's COSE code parses.
func Register(clientDataJSON, attestationObject []byte, box string, challenge []byte) (Credential, error) {
	if err := ClientData(clientDataJSON, "webauthn.create", "https://"+box, challenge); err != nil {
		return Credential{}, err
	}
	var att map[string]webauthncbor.RawMessage
	var fmtName string
	var stmt map[string]webauthncbor.RawMessage
	var raw []byte
	if webauthncbor.Unmarshal(attestationObject, &att) != nil || len(att) != 3 || webauthncbor.Unmarshal(att["fmt"], &fmtName) != nil ||
		webauthncbor.Unmarshal(att["attStmt"], &stmt) != nil || webauthncbor.Unmarshal(att["authData"], &raw) != nil {
		return Credential{}, BadAttestation
	}
	a, err := ParseAuthData(raw)
	switch {
	case err != nil:
		return Credential{}, err
	case a.RPIDHash != sha256.Sum256([]byte(box)):
		return Credential{}, BadRPID
	case a.Flags&(FlagUP|FlagUV|FlagAT) != FlagUP|FlagUV|FlagAT:
		return Credential{}, BadFlags
	}
	_, alg, err := parseKey(a.COSEKey)
	if err != nil {
		return Credential{}, err
	}
	return Credential{ID: a.CredID, COSEKey: a.COSEKey, Alg: alg, AAGUID: uuid(a.AAGUID), SignCount: a.SignCount}, nil
}

// parseKey is a COSE key as go-webauthn's COSE code parses it, and its algorithm: ES256 only for an EC2 P-256 key,
// EdDSA only for an OKP Ed25519 one.
func parseKey(cose []byte) (any, int64, error) {
	k, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return nil, 0, BadAlg
	}
	switch k := k.(type) {
	case webauthncose.EC2PublicKeyData:
		if k.Algorithm == AlgES256 && k.Curve == int64(webauthncose.P256) {
			return k, AlgES256, nil
		}
	case webauthncose.OKPPublicKeyData:
		if k.Algorithm == AlgEdDSA && k.Curve == int64(webauthncose.Ed25519) {
			return k, AlgEdDSA, nil
		}
	}
	return nil, 0, BadAlg
}

// Assert checks an approval's assertion (§5.4 Phone flow step 4, #25) by the credential whose COSE key and algorithm
// rootd stored, for the box and challenge, H's 32 bytes: the client data of a webauthn.get at https://<box>; then
// authenticator data with rpIdHash SHA-256(box), UP and UV set and AT clear; then sig over authenticatorData ||
// SHA-256(clientDataJSON) with the key, which must be EC2 P-256 for ES256 or OKP Ed25519 for EdDSA, as alg says.
// go-webauthn's COSE code verifies it, and only its (true, nil) passes: a bad signature is (false, nil). Assert
// returns the signature counter, which rootd checks in the approval's transaction.
func Assert(clientDataJSON, authData, sig, coseKey []byte, alg int64, box string, challenge []byte) (uint32, error) {
	if err := ClientData(clientDataJSON, "webauthn.get", "https://"+box, challenge); err != nil {
		return 0, err
	}
	a, err := ParseAuthData(authData)
	switch {
	case err != nil:
		return 0, err
	case a.RPIDHash != sha256.Sum256([]byte(box)):
		return 0, BadRPID
	case a.Flags&(FlagUP|FlagUV|FlagAT) != FlagUP|FlagUV:
		return 0, BadFlags
	}
	k, got, err := parseKey(coseKey)
	if err != nil || got != alg {
		return 0, BadAlg
	}
	h := sha256.Sum256(clientDataJSON)
	if ok, err := webauthncose.VerifySignature(k, append(bytes.Clone(authData), h[:]...), sig); !ok || err != nil {
		return 0, BadSignature
	}
	return a.SignCount, nil
}

// uuid is an AAGUID as a lowercase UUID, 8-4-4-4-12.
func uuid(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
