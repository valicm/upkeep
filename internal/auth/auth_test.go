package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Errorf("hash = %q", h)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Error("the right password does not verify")
	}
	if VerifyPassword(h, "correct horse batterY") {
		t.Error("a wrong password verifies")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Error("two hashes of one password are the same: no salt")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5", "$argon2id$v=19$m=99999999,t=3,p=2$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5", h + "$"} {
		if VerifyPassword(bad, "correct horse battery") {
			t.Errorf("hash %q verifies", bad)
		}
	}
	if _, err := HashPassword("short"); err == nil {
		t.Error("a short password was taken")
	}
}

// The test vector of RFC 6238, appendix B, for SHA-1, cut to six digits.
func TestTOTPRFCVector(t *testing.T) {
	secret := base32NoPad.EncodeToString([]byte("12345678901234567890"))
	for _, c := range []struct {
		unix int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	} {
		got, err := TOTPCode(secret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got != c.code {
			t.Errorf("at %d: %s, want %s", c.unix, got, c.code)
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	code, _ := TOTPCode(secret, now)

	step, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || step != TOTPStep(now) {
		t.Fatalf("the current code: step %d, ok %v", step, ok)
	}
	if _, ok := VerifyTOTP(secret, code, now, step); ok {
		t.Error("the same code was accepted twice")
	}
	if _, ok := VerifyTOTP(secret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Error("a code with a space in it was refused")
	}
	if _, ok := VerifyTOTP(secret, code, now.Add(30*time.Second), 0); !ok {
		t.Error("the code of the step before was refused")
	}
	if _, ok := VerifyTOTP(secret, code, now.Add(90*time.Second), 0); ok {
		t.Error("a code three steps old was accepted")
	}
	if _, ok := VerifyTOTP(secret, "000000", now, 0); ok && code != "000000" {
		t.Error("a wrong code was accepted")
	}
	if _, ok := VerifyTOTP("not base32!", code, now, 0); ok {
		t.Error("a broken secret verified")
	}
}

func TestTOTPURI(t *testing.T) {
	u := TOTPURI("upkeep", "alice", "ABC")
	if !strings.HasPrefix(u, "otpauth://totp/upkeep:alice?") || !strings.Contains(u, "secret=ABC") || !strings.Contains(u, "issuer=upkeep") {
		t.Errorf("uri = %q", u)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes()
	if len(codes) != RecoveryCodes {
		t.Fatalf("%d codes", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Errorf("code %q", c)
		}
		seen[c] = true
		if NormalizeRecoveryCode(strings.ToUpper(strings.ReplaceAll(c, "-", " "))) != c {
			t.Errorf("%q does not come back from upper case with a space", c)
		}
		if !LooksLikeRecoveryCode(c) || LooksLikeRecoveryCode("123456") {
			t.Error("recovery codes and TOTP codes are mixed up")
		}
	}
}

func TestTokens(t *testing.T) {
	a, b := NewToken(), NewToken()
	if a == b || len(a) < 40 {
		t.Errorf("tokens %q %q", a, b)
	}
	if HashToken(a) == HashToken(b) || HashToken(a) != HashToken(a) || len(HashToken(a)) != 64 {
		t.Error("token hashes")
	}
}
