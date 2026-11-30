package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP as RFC 6238 and every authenticator app have it: SHA-1, six digits, 30 seconds.
const (
	totpPeriod = 30
	totpDigits = 6
	// totpSkew is how many periods either side are accepted, for a phone whose clock is off.
	totpSkew = 1
	// totpSecretBytes is 160 bits, the length RFC 4226 recommends.
	totpSecretBytes = 20
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a new secret, base32 without padding, as authenticator apps take it.
func NewTOTPSecret() string {
	b := make([]byte, totpSecretBytes)
	rand.Read(b)
	return base32NoPad.EncodeToString(b)
}

// TOTPURI is the otpauth:// address an authenticator app reads from a QR code.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{
		"secret":    {secret},
		"issuer":    {issuer},
		"algorithm": {"SHA1"},
		"digits":    {fmt.Sprint(totpDigits)},
		"period":    {fmt.Sprint(totpPeriod)},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPStep is the period a moment falls in.
func TOTPStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// totpCode is the code of one step.
func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, n%1000000)
}

// TOTPCode is the code for a secret at a moment; tests and the enrolment check use it.
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := base32NoPad.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", fmt.Errorf("the TOTP secret is not base32: %w", err)
	}
	return totpCode(key, TOTPStep(t)), nil
}

// VerifyTOTP checks code against secret at now. It returns the step the code belongs to, which
// the caller stores: a code is good once, so a step at or before lastStep is refused. That is
// what stops somebody who saw a code over a shoulder from using it in the same half minute.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	code = NormalizeCode(code)
	if len(code) != totpDigits {
		return 0, false
	}
	key, err := base32NoPad.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return 0, false
	}
	current := TOTPStep(now)
	found := int64(0)
	matched := 0
	// Every candidate is computed and compared, so the time taken does not say which matched.
	for s := current - totpSkew; s <= current+totpSkew; s++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(key, s)), []byte(code)) == 1 {
			found, matched = s, 1
		}
	}
	if matched == 0 || found <= lastStep {
		return 0, false
	}
	return found, true
}

// NormalizeCode takes out the spaces and dashes people type into codes.
func NormalizeCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
}
