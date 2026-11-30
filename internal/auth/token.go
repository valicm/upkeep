package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// NewToken returns a random 32-byte token, URL-safe, for a session, a form or a one-time link.
func NewToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is what is stored of a token: whoever reads the database cannot sign in with it.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// RecoveryCodes is how many recovery codes a user gets.
const RecoveryCodes = 10

// recoveryAlphabet leaves out the letters and digits people mix up: 0/O, 1/I/L.
const recoveryAlphabet = "23456789abcdefghjkmnpqrstuvwxyz"

// NewRecoveryCodes returns fresh recovery codes, as "xxxxx-xxxxx": 50 bits each.
func NewRecoveryCodes() []string {
	codes := make([]string, RecoveryCodes)
	for i := range codes {
		codes[i] = randomString(5) + "-" + randomString(5)
	}
	return codes
}

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		// 256 is not a multiple of 31, so a few letters are a little likelier; for a code of
		// 50 bits that costs well under one bit.
		b[i] = recoveryAlphabet[int(b[i])%len(recoveryAlphabet)]
	}
	return string(b)
}

// NormalizeRecoveryCode is how a recovery code is compared: lower case, without spaces, with
// the dash where it belongs.
func NormalizeRecoveryCode(code string) string {
	c := strings.ToLower(NormalizeCode(code))
	if len(c) == 10 {
		c = c[:5] + "-" + c[5:]
	}
	return c
}

// LooksLikeRecoveryCode tells a recovery code from a TOTP code.
func LooksLikeRecoveryCode(code string) bool {
	return len(NormalizeRecoveryCode(code)) == 11
}
