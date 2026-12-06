// Package webauthntest is a software authenticator for rootd's tests and the phone gate (#353): it makes a
// registration the way a browser and a passkey provider make one, as fields a test may change before Encode.
package webauthntest

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"agentbox/internal/webauthn"
)

// Key is one software credential: its algorithm, ES256 or EdDSA, its private key and its 16-byte credential id.
type Key struct {
	Alg    int64
	CredID []byte
	ec     *ecdh.PrivateKey
	ed     ed25519.PrivateKey
}

// NewKey makes a credential for alg (webauthn.AlgES256 or webauthn.AlgEdDSA) with a random id.
func NewKey(alg int64) *Key {
	k := &Key{Alg: alg, CredID: make([]byte, 16)}
	rand.Read(k.CredID)
	switch alg {
	case webauthn.AlgES256:
		k.ec, _ = ecdh.P256().GenerateKey(rand.Reader)
	case webauthn.AlgEdDSA:
		_, k.ed, _ = ed25519.GenerateKey(rand.Reader)
	default:
		panic("webauthntest: no such algorithm")
	}
	return k
}

// COSE is the key's public half as a COSE key (RFC 9053), as authData carries it.
func (k *Key) COSE() []byte {
	var v any
	if k.ec != nil {
		p := k.ec.PublicKey().Bytes() // 0x04 || x || y
		v = webauthncose.EC2PublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: k.Alg},
			Curve: int64(webauthncose.P256), XCoord: p[1:33], YCoord: p[33:]}
	} else {
		v = webauthncose.OKPPublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.OctetKey), Algorithm: k.Alg},
			Curve: int64(webauthncose.Ed25519), XCoord: k.ed.Public().(ed25519.PublicKey)}
	}
	b, err := webauthncbor.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Field is one client-data key and its value, in the order a browser writes them.
type Field struct {
	Key   string
	Value any
}

// Registration is one registration response before Encode: the client data's fields, and the attestation object's
// format, statement and authenticator data, each of which a test may change.
type Registration struct {
	ClientData []Field
	Fmt        string
	AttStmt    map[string]any
	RPID       string // authData's rpIdHash is its SHA-256
	Flags      byte
	SignCount  uint32
	AAGUID     [16]byte
	CredID     []byte
	COSEKey    []byte
	Extensions []byte // raw CBOR after the credential, with ED
}

// AAGUID is the authenticator model every registration names unless a test sets another.
var AAGUID = [16]byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}

// Register is a registration of k for box that passes every check: client data as a browser writes it, with
// crossOrigin false, attestation format none, and UP, UV and AT set.
func (k *Key) Register(box string, challenge []byte) *Registration {
	return &Registration{
		ClientData: []Field{{"type", "webauthn.create"}, {"challenge", base64.RawURLEncoding.EncodeToString(challenge)},
			{"origin", "https://" + box}, {"crossOrigin", false}},
		Fmt: "none", AttStmt: map[string]any{}, RPID: box, Flags: webauthn.FlagUP | webauthn.FlagUV | webauthn.FlagAT,
		AAGUID: AAGUID, CredID: k.CredID, COSEKey: k.COSE()}
}

// Set gives the client-data key k the value v, in its place or last; Drop removes it.
func (r *Registration) Set(k string, v any) {
	for i := range r.ClientData {
		if r.ClientData[i].Key == k {
			r.ClientData[i].Value = v
			return
		}
	}
	r.ClientData = append(r.ClientData, Field{k, v})
}

func (r *Registration) Drop(k string) {
	for i := range r.ClientData {
		if r.ClientData[i].Key == k {
			r.ClientData = append(r.ClientData[:i], r.ClientData[i+1:]...)
			return
		}
	}
}

// AuthData is r's authenticator data.
func (r *Registration) AuthData() []byte {
	h := sha256.Sum256([]byte(r.RPID))
	b := append(h[:], r.Flags)
	b = binary.BigEndian.AppendUint32(b, r.SignCount)
	if r.Flags&webauthn.FlagAT != 0 {
		b = append(b, r.AAGUID[:]...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.CredID)))
		b = append(append(b, r.CredID...), r.COSEKey...)
	}
	return append(b, r.Extensions...)
}

// Encode is r as passkey.finish's response carries it: clientDataJSON and the attestation object.
func (r *Registration) Encode() (clientDataJSON, attestationObject []byte) {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range r.ClientData {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(f.Key)
		v, _ := json.Marshal(f.Value)
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	att, err := webauthncbor.Marshal(map[string]any{"fmt": r.Fmt, "attStmt": r.AttStmt, "authData": r.AuthData()})
	if err != nil {
		panic(err)
	}
	return []byte(b.String()), att
}
