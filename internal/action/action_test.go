package action

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	priv, pub := NewKey()
	key, err := ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	a := Action{ID: "abc", System: "web1", Kind: RestartUnit, Target: "caddy.service", RequestedBy: "alice",
		Issued: time.Unix(1_800_000_000, 0).UTC(), Expires: time.Unix(1_800_000_300, 0).UTC()}
	s, err := Sign(key, a)
	if err != nil {
		t.Fatal(err)
	}
	if s.Key != pub {
		t.Errorf("key %q, want %q", s.Key, pub)
	}
	got, err := Verify([]ed25519.PublicKey{trusted}, s)
	if err != nil {
		t.Fatal(err)
	}
	if got != a {
		t.Errorf("got %+v, want %+v", got, a)
	}

	// Another key does not verify.
	_, otherPub := NewKey()
	other, _ := ParsePublicKey(otherPub)
	if _, err := Verify([]ed25519.PublicKey{other}, s); err == nil {
		t.Error("verified against a key that did not sign")
	}

	// A changed payload does not verify, even when it still reads as an action.
	changed := s
	changed.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(mustDecode(s.Payload)), "caddy", "sshd", 1)))
	if _, err := Verify([]ed25519.PublicKey{trusted}, changed); err == nil {
		t.Error("a changed payload verified")
	}
}

func mustDecode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestKeys(t *testing.T) {
	for _, bad := range []string{"", "ed25519:", "ed25519:AAAA", "rsa:" + strings.Repeat("A", 44)} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("public key %q was taken", bad)
		}
	}
	if _, err := ParsePrivateKey("ed25519:" + strings.Repeat("A", 44)); err == nil {
		t.Error("a public key was taken as private")
	}
}

func TestCheckTarget(t *testing.T) {
	for _, c := range []struct {
		kind   Kind
		target string
		ok     bool
	}{
		{RestartUnit, "caddy.service", true},
		{RestartUnit, "upkeep-os@all.service", true},
		{RestartUnit, "caddy", false},
		{RestartUnit, "caddy.timer", false},
		{RestartUnit, "-x.service", false},
		{RestartUnit, "a b.service", false},
		{RestartContainer, "wg-easy", true},
		{RestartContainer, "../x", false},
		{RecreateContainer, "", false},
		{OSUpgrade, "", true},
		{OSUpgrade, "x", false},
		{Kind("run"), "", false},
	} {
		if err := CheckTarget(c.kind, c.target); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.kind, c.target, err)
		}
	}
}

func TestTail(t *testing.T) {
	long := strings.Repeat("line of output\n", 1000)
	got := Tail([]byte(long))
	if len(got) > MaxOutput || !strings.HasPrefix(got, "line") {
		t.Errorf("tail: %d bytes, starts %q", len(got), got[:10])
	}
	if Tail([]byte("short")) != "short" {
		t.Error("short output changed")
	}
}
