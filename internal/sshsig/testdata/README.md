# SSHSIG vectors

- `message` is an H, the 64 hex digits an approval signs.
- `<name>.pub` is a public key, and `<name>.sig` an `ssh-keygen -Y sign` signature over `message`, from OpenSSH 10.5p1.
  `gen/mktestdata.sh` remakes them with new throwaway keys; no private key is kept.
- The `sk-` keys are a software security key's (`gen/skprov`). `sk-notouch` signs with user verification but no
  presence, and `sk-flags0` with no flags.
- `cert-cert.pub` is a certificate for `cert.pub`, and `cert.sig` is signed with the certificate.
- `openssh/` holds OpenSSH's own `regress/unittests/sshsig/testdata` public keys and signatures, from
  openssh-portable commit ad8bbb13034a59bc04c2f68c4717ca782dbc7cc0, with its `namespace` and `signed-data`. OpenSSH is
  under a BSD-style licence: https://github.com/openssh/openssh-portable/blob/master/LICENCE
