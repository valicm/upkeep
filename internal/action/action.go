// Package action is what the hub asks an agent to do, and how that request travels: signed by
// the hub's Ed25519 key, checked by the agent against the keys it was configured with. Both
// sides use this package, so the format is defined once.
//
// The signature covers the exact bytes of the action's JSON. The agent checks it before it
// decodes anything, so no two encoders ever have to agree on a canonical form.
package action

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Kind is one thing an agent can be asked to do. There is no kind that runs a command given by
// the hub, and none is to be added.
type Kind string

const (
	RestartUnit       Kind = "restart-unit"       // systemctl restart <unit>
	RestartContainer  Kind = "restart-container"  // through its unit when it has one, else the runtime
	RecreateContainer Kind = "recreate-container" // pull its image again and recreate it
	OSSecurity        Kind = "os-security"        // install the security updates
	OSUpgrade         Kind = "os-upgrade"         // install every pending package
	Reboot            Kind = "reboot"             // reboot, through the machine's own unit when it has one
)

// Kinds lists every kind, in the order the dashboard shows them.
var Kinds = []Kind{RestartUnit, RestartContainer, RecreateContainer, OSSecurity, OSUpgrade, Reboot}

// Valid reports whether k is a kind this version knows.
func (k Kind) Valid() bool {
	for _, known := range Kinds {
		if k == known {
			return true
		}
	}
	return false
}

// HasTarget reports whether the kind acts on a named unit or container.
func (k Kind) HasTarget() bool {
	return k == RestartUnit || k == RestartContainer || k == RecreateContainer
}

// Weighty reports whether the kind asks for a fresh TOTP code: what changes the machine itself
// rather than one service on it.
func (k Kind) Weighty() bool { return k == OSSecurity || k == OSUpgrade || k == Reboot }

// Title is the kind as the dashboard names it.
func (k Kind) Title() string {
	switch k {
	case RestartUnit:
		return "Restart unit"
	case RestartContainer:
		return "Restart container"
	case RecreateContainer:
		return "Pull and recreate container"
	case OSSecurity:
		return "Install security updates"
	case OSUpgrade:
		return "Install all updates"
	case Reboot:
		return "Reboot"
	}
	return string(k)
}

var (
	unitName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,200}\.service$`)
	containerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$`)
)

// CheckTarget says what is wrong with the target of an action of kind k, or nil.
func CheckTarget(k Kind, target string) error {
	switch {
	case !k.Valid():
		return fmt.Errorf("unknown action %q", k)
	case !k.HasTarget():
		if target != "" {
			return fmt.Errorf("%s takes no target", k)
		}
	case k == RestartUnit:
		if !unitName.MatchString(target) {
			return fmt.Errorf("%q is not the name of a .service unit", target)
		}
	default:
		if !containerName.MatchString(target) {
			return fmt.Errorf("%q is not the name of a container", target)
		}
	}
	return nil
}

// Action is one request from the hub to one system.
type Action struct {
	ID          string    `json:"id"`
	System      string    `json:"system"`
	Kind        Kind      `json:"kind"`
	Target      string    `json:"target,omitempty"`
	RequestedBy string    `json:"requested_by"`
	Issued      time.Time `json:"issued"`
	Expires     time.Time `json:"expires"`
}

// Lifetime is how long an action may wait for its agent to pick it up.
const Lifetime = 5 * time.Minute

// Signed is how an action travels.
type Signed struct {
	Payload   string `json:"payload"`   // base64 of the action's JSON, exactly as signed
	Signature string `json:"signature"` // base64 of the Ed25519 signature over those bytes
	Key       string `json:"key"`       // the public key that signs, as in KeyString
}

// Result is what the agent says about an action it was given.
type Result struct {
	Status   string    `json:"status"` // one of the Status values
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
	Exit     int       `json:"exit,omitempty"`
	Message  string    `json:"message,omitempty"` // one line: what happened, or why not
	Output   string    `json:"output,omitempty"`  // the end of what it printed, at most MaxOutput
}

// What a result can say.
const (
	StatusDone    = "done"    // it ran and succeeded
	StatusFailed  = "failed"  // it ran and failed
	StatusRefused = "refused" // the agent would not run it: signature, expiry, not allowed
	StatusStarted = "started" // a reboot: started, and the next report's boot time confirms it
)

// MaxOutput caps the output in a result.
const MaxOutput = 4096

// Tail keeps the last MaxOutput bytes of output, starting at a line where it can.
func Tail(out []byte) string {
	if len(out) > MaxOutput {
		out = out[len(out)-MaxOutput:]
		if i := bytes.IndexByte(out, '\n'); i >= 0 && i < 200 {
			out = out[i+1:]
		}
	}
	return strings.ToValidUTF8(string(out), "?")
}

const (
	publicPrefix  = "ed25519:"
	privatePrefix = "ed25519-private:"
)

// KeyString writes a public key as agents are configured with it: "ed25519:<base64>".
func KeyString(pub ed25519.PublicKey) string {
	return publicPrefix + base64.StdEncoding.EncodeToString(pub)
}

// ParsePublicKey reads a key written by KeyString.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	b64, ok := strings.CutPrefix(s, publicPrefix)
	if !ok {
		return nil, fmt.Errorf("a key must start with %q", publicPrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("the key is not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// NewKey makes a key pair. The private key is written as one line for a file, the public one
// as KeyString.
func NewKey() (private, public string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("action: no randomness: " + err.Error())
	}
	return privatePrefix + base64.StdEncoding.EncodeToString(priv.Seed()), KeyString(pub)
}

// ParsePrivateKey reads a private key written by NewKey.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b64, ok := strings.CutPrefix(strings.TrimSpace(s), privatePrefix)
	if !ok {
		return nil, fmt.Errorf("the key file must hold one line that starts with %q (made by \"upkeep server keygen\")", privatePrefix)
	}
	seed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the key file does not hold a base64 Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Sign makes a Signed of a.
func Sign(key ed25519.PrivateKey, a Action) (Signed, error) {
	payload, err := json.Marshal(a)
	if err != nil {
		return Signed{}, err
	}
	return Signed{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)),
		Key:       KeyString(key.Public().(ed25519.PublicKey)),
	}, nil
}

// Verify checks s against the trusted keys and returns the action it carries. It decodes
// nothing before the signature is known to be good.
func Verify(trusted []ed25519.PublicKey, s Signed) (Action, error) {
	payload, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return Action{}, errors.New("the payload is not base64")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Action{}, errors.New("the signature is not a base64 Ed25519 signature")
	}
	good := false
	for _, k := range trusted {
		if ed25519.Verify(k, payload, sig) {
			good = true
			break
		}
	}
	if !good {
		return Action{}, errors.New("not signed by a key this agent trusts")
	}
	var a Action
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Action{}, fmt.Errorf("the signed action cannot be read: %w", err)
	}
	return a, nil
}
