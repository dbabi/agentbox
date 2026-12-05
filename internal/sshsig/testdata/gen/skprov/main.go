// Command skprov is a software security key for ssh-keygen (OpenSSH's SecurityKeyProvider API, sk-api.h version
// 0x000a0000), like OpenSSH's own regress/misc/sk-dummy: it makes sk-ssh-ed25519@openssh.com keys whose key handle is
// the private key, and signs with the flags ssh-keygen asks for and counter 0x12345678. mktestdata.sh builds it with
// go build -buildmode=c-shared to make this package's vectors. Test data only: the key handle holds the private key.
package main

/*
#include <stdint.h>
#include <stdlib.h>

struct sk_enroll_response {
	uint8_t flags;
	uint8_t *public_key;
	size_t public_key_len;
	uint8_t *key_handle;
	size_t key_handle_len;
	uint8_t *signature;
	size_t signature_len;
	uint8_t *attestation_cert;
	size_t attestation_cert_len;
	uint8_t *authdata;
	size_t authdata_len;
};

struct sk_sign_response {
	uint8_t flags;
	uint32_t counter;
	uint8_t *sig_r;
	size_t sig_r_len;
	uint8_t *sig_s;
	size_t sig_s_len;
};

struct sk_option {
	char *name;
	char *value;
	uint8_t required;
};

struct sk_resident_key;
*/
import "C"

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"unsafe"
)

const (
	algEd25519  = 1
	errGeneral  = -1
	unsupported = -2
	counter     = 0x12345678
)

//export sk_api_version
func sk_api_version() C.uint32_t { return 0x000a0000 }

//export sk_enroll
func sk_enroll(alg C.uint32_t, challenge *C.uint8_t, challengeLen C.size_t, application *C.char, flags C.uint8_t, pin *C.char,
	options **C.struct_sk_option, out **C.struct_sk_enroll_response) C.int {
	if out == nil || alg != algEd25519 {
		return unsupported
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errGeneral
	}
	r := (*C.struct_sk_enroll_response)(C.calloc(1, C.sizeof_struct_sk_enroll_response))
	r.flags = flags
	r.public_key, r.public_key_len = (*C.uint8_t)(C.CBytes(pub)), C.size_t(len(pub))
	r.key_handle, r.key_handle_len = (*C.uint8_t)(C.CBytes(priv)), C.size_t(len(priv))
	r.signature = (*C.uint8_t)(C.calloc(1, 1)) // ssh-keygen wants a signature, which may be empty
	*out = r
	return 0
}

//export sk_sign
func sk_sign(alg C.uint32_t, data *C.uint8_t, dataLen C.size_t, application *C.char, handle *C.uint8_t, handleLen C.size_t,
	flags C.uint8_t, pin *C.char, options **C.struct_sk_option, out **C.struct_sk_sign_response) C.int {
	if out == nil || alg != algEd25519 || handleLen != ed25519.PrivateKeySize {
		return errGeneral
	}
	// the signed bytes of a FIDO assertion: SHA-256(application), flags, counter, SHA-256(data)
	app := sha256.Sum256([]byte(C.GoString(application)))
	msg := sha256.Sum256(C.GoBytes(unsafe.Pointer(data), C.int(dataLen)))
	buf := append(app[:], byte(flags))
	buf = binary.BigEndian.AppendUint32(buf, counter)
	sig := ed25519.Sign(ed25519.PrivateKey(C.GoBytes(unsafe.Pointer(handle), C.int(handleLen))), append(buf, msg[:]...))
	r := (*C.struct_sk_sign_response)(C.calloc(1, C.sizeof_struct_sk_sign_response))
	r.flags, r.counter = flags, counter
	r.sig_r, r.sig_r_len = (*C.uint8_t)(C.CBytes(sig)), C.size_t(len(sig))
	*out = r
	return 0
}

//export sk_load_resident_keys
func sk_load_resident_keys(pin *C.char, options **C.struct_sk_option, rks ***C.struct_sk_resident_key, nrks *C.size_t) C.int {
	return unsupported
}

func main() {}
