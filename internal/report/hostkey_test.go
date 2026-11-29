package report

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
)

// sshKey is the base64 of a public key blob whose encoded type is kind.
func sshKey(kind string, rest ...byte) string {
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(kind)))
	blob = append(append(blob, kind...), rest...)
	return base64.StdEncoding.EncodeToString(blob)
}

func TestHostKey(t *testing.T) {
	ed := sshKey("ssh-ed25519", make([]byte, 36)...)
	tests := []struct {
		line string
		want string // "" when it is refused
	}{
		{"ssh-ed25519 " + ed + " root@server", "ssh-ed25519 " + ed},
		{"ssh-ed25519 " + ed, "ssh-ed25519 " + ed},
		{"  ssh-ed25519\t" + ed + "  \n", "ssh-ed25519 " + ed},
		{"ecdsa-sha2-nistp256 " + sshKey("ecdsa-sha2-nistp256", 1, 2, 3), "ecdsa-sha2-nistp256 " + sshKey("ecdsa-sha2-nistp256", 1, 2, 3)},
		{"sk-ssh-ed25519@openssh.com " + sshKey("sk-ssh-ed25519@openssh.com", 1), "sk-ssh-ed25519@openssh.com " + sshKey("sk-ssh-ed25519@openssh.com", 1)},
		// Refused: DSA, a certificate, a key whose blob says another type, no key, not base64,
		// unpadded base64, a blob too short to say its type, a length past its end.
		{"ssh-dss " + sshKey("ssh-dss", 1), ""},
		{"ssh-ed25519-cert-v01@openssh.com " + sshKey("ssh-ed25519-cert-v01@openssh.com", 1), ""},
		{"ssh-rsa " + ed, ""},
		{"ssh-ed25519", ""},
		{"ssh-ed25519 $(id)", ""},
		{"ssh-ed25519 " + ed[:len(ed)-1], ""},
		{"ssh-ed25519 AAA=", ""},
		{"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte{0xff, 0xff, 0xff, 0xff, 's'}), ""},
		{"", ""},
	}
	for _, tt := range tests {
		got, ok := HostKey(tt.line)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("HostKey(%q) = %q, %v; want %q", tt.line, got, ok, tt.want)
		}
	}
}
