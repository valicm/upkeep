package report

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// MaxHostKeys caps the host keys of one system. A server has one per key type.
const MaxHostKeys = 16

// hostKeyTypes are the OpenSSH public key types a host key may have, without certificates:
// the ones an SSH client that pins host keys, such as MorphGate, takes.
var hostKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"ssh-rsa":                            true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// maxHostKeyLen bounds one key's base64: an RSA key of 16384 bits is about 2.8 KB.
const maxHostKeyLen = 4096

// HostKey reads a line of an OpenSSH public key file ("ssh-ed25519 AAAAC3Nza... root@host")
// and returns it as "<type> <base64>", without the comment. ok is false for anything else: a
// type it does not know, base64 that is not padded standard base64, or a key whose own
// encoded type is not the one the line names.
func HostKey(line string) (key string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 2 || !hostKeyTypes[f[0]] || len(f[1]) > maxHostKeyLen {
		return "", false
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil || len(blob) < 4 {
		return "", false
	}
	// The key starts with its type as an SSH string: a 4-byte length, then the name.
	n := binary.BigEndian.Uint32(blob)
	if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != f[0] {
		return "", false
	}
	return f[0] + " " + f[1], true
}
