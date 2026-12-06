// Package webauthntest is a software authenticator for rootd's tests and the phone gate (#353, #25): it makes a
// registration and an approval's assertion the way a browser and a passkey provider make them, as fields a test may
// change before Encode.
package webauthntest

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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

// NewKey makes a credential for alg (webauthn.AlgES256 or webauthn.AlgEdDSA) from a random seed.
func NewKey(alg int64) *Key {
	seed := make([]byte, 32)
	rand.Read(seed)
	return KeyFromSeed(alg, seed)
}

// KeyFromSeed is the credential for alg that seed, 32 bytes, makes, its id from the seed too: the phone gate keeps a
// credential across runs of its authenticator this way.
func KeyFromSeed(alg int64, seed []byte) *Key {
	id := sha256.Sum256(append([]byte("agentbox-webauthntest-id\x00"), seed...))
	k := &Key{Alg: alg, CredID: id[:16]}
	switch alg {
	case webauthn.AlgES256:
		// a seed at or past the group order is no scalar: hash it until one is, which almost never takes a second try
		for s := seed; k.ec == nil; {
			k.ec, _ = ecdh.P256().NewPrivateKey(s)
			h := sha256.Sum256(s)
			s = h[:]
		}
	case webauthn.AlgEdDSA:
		k.ed = ed25519.NewKeyFromSeed(seed)
	default:
		panic("webauthntest: no such algorithm")
	}
	return k
}

// Sign is the key's signature over data as an authenticator makes it: ES256 an ASN.1 DER ECDSA signature over
// SHA-256(data), EdDSA Ed25519 over data itself.
func (k *Key) Sign(data []byte) []byte {
	if k.ed != nil {
		return ed25519.Sign(k.ed, data)
	}
	h := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, k.ecdsa(), h[:])
	if err != nil {
		panic(err)
	}
	return sig
}

// Public is the key's public half as the standard library holds it: an *ecdsa.PublicKey or an ed25519.PublicKey.
func (k *Key) Public() crypto.PublicKey {
	if k.ed != nil {
		return k.ed.Public()
	}
	return &k.ecdsa().PublicKey
}

func (k *Key) ecdsa() *ecdsa.PrivateKey {
	p, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), k.ec.Bytes())
	if err != nil {
		panic(err)
	}
	return p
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
func (r *Registration) Set(k string, v any) { set(&r.ClientData, k, v) }

func (r *Registration) Drop(k string) { drop(&r.ClientData, k) }

func set(fs *[]Field, k string, v any) {
	for i := range *fs {
		if (*fs)[i].Key == k {
			(*fs)[i].Value = v
			return
		}
	}
	*fs = append(*fs, Field{k, v})
}

func drop(fs *[]Field, k string) {
	for i := range *fs {
		if (*fs)[i].Key == k {
			*fs = append((*fs)[:i], (*fs)[i+1:]...)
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
	att, err := webauthncbor.Marshal(map[string]any{"fmt": r.Fmt, "attStmt": r.AttStmt, "authData": r.AuthData()})
	if err != nil {
		panic(err)
	}
	return clientData(r.ClientData), att
}

// clientData is fs as a browser writes client data: one JSON object, its keys in order.
func clientData(fs []Field) []byte {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range fs {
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
	return []byte(b.String())
}

// Assertion is one approval's assertion before Encode (#25): the client data's fields and the authenticator data's,
// each of which a test may change, and the key that signs it at Encode.
type Assertion struct {
	ClientData []Field
	RPID       string // authData's rpIdHash is its SHA-256
	Flags      byte
	SignCount  uint32
	Extensions []byte // raw CBOR after the counter, with ED
	key        *Key
}

// Assert is an assertion by k over challenge for box that passes every check: client data as a browser writes it for
// navigator.credentials.get, with crossOrigin false, and UP and UV set.
func (k *Key) Assert(box string, challenge []byte) *Assertion {
	return &Assertion{ClientData: []Field{{"type", "webauthn.get"}, {"challenge", base64.RawURLEncoding.EncodeToString(challenge)},
		{"origin", "https://" + box}, {"crossOrigin", false}}, RPID: box, Flags: webauthn.FlagUP | webauthn.FlagUV, key: k}
}

// Set gives the client-data key k the value v, in its place or last; Drop removes it.
func (a *Assertion) Set(k string, v any) { set(&a.ClientData, k, v) }

func (a *Assertion) Drop(k string) { drop(&a.ClientData, k) }

// AuthData is a's authenticator data.
func (a *Assertion) AuthData() []byte {
	h := sha256.Sum256([]byte(a.RPID))
	b := append(h[:], a.Flags)
	b = binary.BigEndian.AppendUint32(b, a.SignCount)
	return append(b, a.Extensions...)
}

// Encode is a as pending.approve_webauthn's assertion carries it: its client data, its authenticator data, and the
// key's signature over authenticatorData || SHA-256(clientDataJSON).
func (a *Assertion) Encode() (clientDataJSON, authData, sig []byte) {
	cd, ad := clientData(a.ClientData), a.AuthData()
	h := sha256.Sum256(cd)
	return cd, ad, a.key.Sign(append(append([]byte{}, ad...), h[:]...))
}
