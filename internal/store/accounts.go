package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/valicm/upkeep/internal/action"
)

// ErrExists is returned for a user that is already there.
var ErrExists = errors.New("already exists")

// ErrState is returned when a row is not in the state an operation needs: an action that was
// already picked up, an enrolment link that was already used.
var ErrState = errors.New("not in the state this needs")

// User is one person who may sign in to the dashboard.
type User struct {
	Name         string
	PasswordHash string // empty until the enrolment link was used
	TOTPSecret   string
	TOTPStep     int64 // the last TOTP step accepted: a code is good once
	Created      time.Time
}

// Enrolled reports whether the user has a password and a TOTP secret, and can sign in.
func (u User) Enrolled() bool { return u.PasswordHash != "" && u.TOTPSecret != "" }

// Enrolment is a one-time link that sets a user's password and TOTP secret.
type Enrolment struct {
	TokenHash  string
	User       string
	TOTPSecret string // chosen when the link is made, so the QR code is the same on every visit
	Expires    time.Time
}

// Session is one signed-in browser.
type Session struct {
	IDHash   string
	User     string
	CSRF     string // the token every form of this session carries
	Created  time.Time
	LastSeen time.Time
	CodeAt   time.Time // when a TOTP code was last entered in this session, for weighty actions
	Address  string
}

// AuditEntry is one line of the activity log.
type AuditEntry struct {
	At      time.Time
	User    string
	Address string
	Event   string // EventSignIn, "sign-in failed", "action requested", ...
	Detail  string
}

// The events that SignedInFrom looks for: a sign-in that worked, and a link that was used.
const (
	EventSignIn   = "sign-in"
	EventEnrolled = "enrolled"
)

// ActionRecord is one action and what became of it.
type ActionRecord struct {
	action.Action
	State       string // ActionPending, ActionDelivered, or a final one
	DeliveredAt time.Time
	FinishedAt  time.Time
	Result      action.Result
}

// The states of an action. Pending and delivered are open; the others are final, except that a
// reboot goes on from started to done or failed.
const (
	ActionPending   = "pending"   // waiting for its agent
	ActionDelivered = "delivered" // the agent has it
	ActionDone      = "done"
	ActionFailed    = "failed"
	ActionRefused   = "refused"   // the agent would not run it
	ActionStarted   = "started"   // a reboot that was started
	ActionExpired   = "expired"   // not picked up in time
	ActionCancelled = "cancelled" // taken back before it was picked up
	ActionNoAnswer  = "no answer" // picked up, and no result came back
)

// ActionAnswerTimeout is how long a delivered action may take before it counts as unanswered. It
// has to be longer than the 85 minutes for which an agent watches an OS update.
const ActionAnswerTimeout = 90 * time.Minute

// RebootTimeout is how long after its start a reboot may take. upkeep-reboot.service gives up
// after half an hour, but a machine's own unit (reboot_unit) may wait longer for its work.
const RebootTimeout = 3 * time.Hour

// Accounts is what the login needs from storage.
type Accounts interface {
	AddUser(ctx context.Context, name string, now time.Time) error
	// ResetUser takes away a user's password, TOTP secret, recovery codes and sessions.
	ResetUser(ctx context.Context, name string) error
	RemoveUser(ctx context.Context, name string) error
	User(ctx context.Context, name string) (User, error)
	Users(ctx context.Context) ([]User, error)

	// SaveEnrolment replaces any earlier link of the same user.
	SaveEnrolment(ctx context.Context, e Enrolment) error
	Enrolment(ctx context.Context, tokenHash string) (Enrolment, error)
	// CompleteEnrolment sets the password, secret and recovery codes, and uses up the link.
	CompleteEnrolment(ctx context.Context, tokenHash, passwordHash string, totpStep int64, recoveryHashes []string) error

	// AcceptTOTPStep stores step as the user's last accepted step, if it is newer than the one
	// stored, and reports whether it was: two requests with the same code cannot both pass.
	AcceptTOTPStep(ctx context.Context, user string, step int64) (bool, error)
	// UseRecoveryCode uses up one of the user's recovery codes, and reports whether it was one.
	UseRecoveryCode(ctx context.Context, user, codeHash string, now time.Time) (bool, error)
	RecoveryCodesLeft(ctx context.Context, user string) (int, error)

	CreateSession(ctx context.Context, s Session) error
	Session(ctx context.Context, idHash string) (Session, error)
	TouchSession(ctx context.Context, idHash string, at time.Time) error
	SetSessionCode(ctx context.Context, idHash string, at time.Time) error
	DeleteSession(ctx context.Context, idHash string) error
	// DeleteSessions ends every session that was idle since idleBefore or began before
	// createdBefore.
	DeleteSessions(ctx context.Context, idleBefore, createdBefore time.Time) error

	// Try counts one try at a password or a code under every key. It is asked before the try is
	// checked, so that tries sent at the same moment cannot all pass on the same count. pause
	// says how long a key waits after its nth try. While one of them has to, nothing is counted
	// and until is when that ends. Otherwise until is zero, and n is the count of the key with
	// the most tries, this one included. A day without a try forgets a key's count.
	Try(ctx context.Context, now time.Time, pause func(n int) time.Duration, keys ...string) (n int, until time.Time, err error)
	// ClearTries forgets the counts of the keys, after a right password or code.
	ClearTries(ctx context.Context, keys ...string) error
	// PruneTries forgets the counts of all keys without a try for a day.
	PruneTries(ctx context.Context, now time.Time) error

	// SignedInFrom returns the addresses that each user signed in or enrolled from, at since or
	// later. It goes through the whole activity log since then.
	SignedInFrom(ctx context.Context, since time.Time) (map[string][]string, error)

	Audit(ctx context.Context, e AuditEntry) error
	AuditLog(ctx context.Context, limit int) ([]AuditEntry, error)
	PruneAudit(ctx context.Context, before time.Time) error
}

// Actions is the queue of actions.
type Actions interface {
	AddAction(ctx context.Context, a action.Action) error
	// TakeAction hands the oldest pending action of system to its agent and marks it
	// delivered. One that is delivered already gets no answer any more: an agent that has
	// something to do does not ask.
	TakeAction(ctx context.Context, system string, now time.Time) (ActionRecord, bool, error)
	// FinishAction stores the result of a delivered action of system.
	FinishAction(ctx context.Context, id, system string, r action.Result, now time.Time) error
	CancelAction(ctx context.Context, id string, now time.Time) error
	Action(ctx context.Context, id string) (ActionRecord, error)
	// RecentActions lists the newest actions, of one system or of all when system is "".
	RecentActions(ctx context.Context, system string, limit int) ([]ActionRecord, error)
	CountActionsSince(ctx context.Context, system string, since time.Time) (int, error)
	// SettleActions marks what waited too long: expired, or delivered and never answered.
	SettleActions(ctx context.Context, now time.Time) error
	// SettleReboots decides the started reboots of system, now that it is known when the
	// machine booted: done when that was later, failed when RebootTimeout went by without it.
	// It returns the ones it changed, also next to an error.
	SettleReboots(ctx context.Context, system string, booted, now time.Time) ([]ActionRecord, error)
}

// Interface checks.
var (
	_ Accounts = (*SQLite)(nil)
	_ Actions  = (*SQLite)(nil)
)

func (s *SQLite) AddUser(ctx context.Context, name string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (name, password_hash, totp_secret, totp_step, created_at) VALUES (?, '', '', 0, ?)
		 ON CONFLICT (name) DO NOTHING`, name, fixedTime(now))
	if err != nil {
		return fmt.Errorf("adding the user %s: %w", name, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

func (s *SQLite) ResetUser(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = '', totp_secret = '', totp_step = 0 WHERE name = ?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		for _, q := range []string{
			`DELETE FROM recovery_codes WHERE user = ?`,
			`DELETE FROM sessions WHERE user = ?`,
			`DELETE FROM enrolments WHERE user = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, name); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLite) RemoveUser(ctx context.Context, name string) error {
	if err := s.ResetUser(ctx, name); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE name = ?`, name)
	return err
}

func (s *SQLite) User(ctx context.Context, name string) (User, error) {
	var u User
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT name, password_hash, totp_secret, totp_step, created_at FROM users WHERE name = ?`, name).
		Scan(&u.Name, &u.PasswordHash, &u.TOTPSecret, &u.TOTPStep, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("reading the user %s: %w", name, err)
	}
	u.Created, err = parseTime(created)
	return u, err
}

func (s *SQLite) Users(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, password_hash, totp_secret, totp_step, created_at FROM users ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("reading the users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var created string
		if err := rows.Scan(&u.Name, &u.PasswordHash, &u.TOTPSecret, &u.TOTPStep, &created); err != nil {
			return nil, err
		}
		if u.Created, err = parseTime(created); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQLite) SaveEnrolment(ctx context.Context, e Enrolment) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM enrolments WHERE user = ?`, e.User); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO enrolments (token_hash, user, totp_secret, expires_at) VALUES (?, ?, ?, ?)`,
			e.TokenHash, e.User, e.TOTPSecret, fixedTime(e.Expires))
		return err
	})
}

func (s *SQLite) Enrolment(ctx context.Context, tokenHash string) (Enrolment, error) {
	var e Enrolment
	var expires string
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, user, totp_secret, expires_at FROM enrolments WHERE token_hash = ?`, tokenHash).
		Scan(&e.TokenHash, &e.User, &e.TOTPSecret, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Enrolment{}, ErrNotFound
	}
	if err != nil {
		return Enrolment{}, fmt.Errorf("reading an enrolment: %w", err)
	}
	e.Expires, err = parseTime(expires)
	return e, err
}

func (s *SQLite) CompleteEnrolment(ctx context.Context, tokenHash, passwordHash string, totpStep int64, recoveryHashes []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		// Not read first and then deleted: a transaction that began with reading cannot write any
		// more once another connection has written.
		var user, secret string
		err := tx.QueryRowContext(ctx, `DELETE FROM enrolments WHERE token_hash = ? RETURNING user, totp_secret`, tokenHash).Scan(&user, &secret)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrState // used in the meantime, or replaced by a newer link
		}
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, totp_secret = ?, totp_step = ? WHERE name = ?`,
			passwordHash, secret, totpStep, user)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user = ?`, user); err != nil {
			return err
		}
		for _, h := range recoveryHashes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user, code_hash, used_at) VALUES (?, ?, '')`, user, h); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLite) AcceptTOTPStep(ctx context.Context, user string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_step = ? WHERE name = ? AND totp_step < ?`, step, user, step)
	if err != nil {
		return false, fmt.Errorf("storing the TOTP step of %s: %w", user, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *SQLite) UseRecoveryCode(ctx context.Context, user, codeHash string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE user = ? AND code_hash = ? AND used_at = ''`,
		fixedTime(now), user, codeHash)
	if err != nil {
		return false, fmt.Errorf("using a recovery code of %s: %w", user, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *SQLite) RecoveryCodesLeft(ctx context.Context, user string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM recovery_codes WHERE user = ? AND used_at = ''`, user).Scan(&n)
	return n, err
}

func (s *SQLite) CreateSession(ctx context.Context, x Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user, csrf, created_at, last_seen, code_at, address) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		x.IDHash, x.User, x.CSRF, fixedTime(x.Created), fixedTime(x.LastSeen), fixedTime(x.CodeAt), x.Address)
	if err != nil {
		return fmt.Errorf("storing a session: %w", err)
	}
	return nil
}

func (s *SQLite) Session(ctx context.Context, idHash string) (Session, error) {
	var x Session
	var created, seen, code string
	err := s.db.QueryRowContext(ctx,
		`SELECT id_hash, user, csrf, created_at, last_seen, code_at, address FROM sessions WHERE id_hash = ?`, idHash).
		Scan(&x.IDHash, &x.User, &x.CSRF, &created, &seen, &code, &x.Address)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("reading a session: %w", err)
	}
	if x.Created, err = parseTime(created); err == nil {
		if x.LastSeen, err = parseTime(seen); err == nil {
			x.CodeAt, err = parseTime(code)
		}
	}
	return x, err
}

func (s *SQLite) TouchSession(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE id_hash = ?`, fixedTime(at), idHash)
	return err
}

func (s *SQLite) SetSessionCode(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET code_at = ? WHERE id_hash = ?`, fixedTime(at), idHash)
	return err
}

func (s *SQLite) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

func (s *SQLite) DeleteSessions(ctx context.Context, idleBefore, createdBefore time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ? OR created_at < ?`,
		fixedTime(idleBefore), fixedTime(createdBefore))
	return err
}

// triesKept is how long after the last of them a key's tries are forgotten.
const triesKept = 24 * time.Hour

func (s *SQLite) Try(ctx context.Context, now time.Time, pause func(n int) time.Duration, keys ...string) (int, time.Time, error) {
	var most int
	var until time.Time
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// The write comes first, whether there is something to forget or not: it takes the
		// lock that keeps other tries out until this one is counted. It leaves other keys alone:
		// somebody who guesses can make that a million.
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx, `DELETE FROM login_failures WHERE key = ? AND last_at < ?`,
				key, fixedTime(now.Add(-triesKept))); err != nil {
				return err
			}
		}
		for _, key := range keys {
			var n int
			var last string
			err := tx.QueryRowContext(ctx, `SELECT count, last_at FROM login_failures WHERE key = ?`, key).Scan(&n, &last)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			at, err := parseTime(last)
			if err != nil {
				return err
			}
			most = max(most, n)
			// A request that another one overtook is older than the last try. That alone is no
			// reason to wait: without a pause every try counts.
			wait := pause(n)
			if end := at.Add(wait); wait > 0 && end.After(now) && end.After(until) {
				until = end
			}
		}
		if !until.IsZero() {
			return nil
		}
		most++
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO login_failures (key, count, first_at, last_at) VALUES (?, 1, ?, ?)
				 ON CONFLICT (key) DO UPDATE SET count = count + 1, last_at = excluded.last_at`,
				key, fixedTime(now), fixedTime(now)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("counting a try: %w", err)
	}
	return most, until, nil
}

func (s *SQLite) ClearTries(ctx context.Context, keys ...string) error {
	for _, key := range keys {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM login_failures WHERE key = ?`, key); err != nil {
			return fmt.Errorf("forgetting the tries of %s: %w", key, err)
		}
	}
	return nil
}

func (s *SQLite) PruneTries(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_failures WHERE last_at < ?`, fixedTime(now.Add(-triesKept)))
	return err
}

func (s *SQLite) SignedInFrom(ctx context.Context, since time.Time) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT user, address FROM audit WHERE at >= ? AND event IN (?, ?)`,
		fixedTime(since), EventSignIn, EventEnrolled)
	if err != nil {
		return nil, fmt.Errorf("reading who signed in from where: %w", err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var user, address string
		if err := rows.Scan(&user, &address); err != nil {
			return nil, err
		}
		out[user] = append(out[user], address)
	}
	return out, rows.Err()
}

func (s *SQLite) Audit(ctx context.Context, e AuditEntry) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at, user, address, event, detail) VALUES (?, ?, ?, ?, ?)`,
		fixedTime(e.At), e.User, e.Address, e.Event, e.Detail)
	if err != nil {
		return fmt.Errorf("writing the activity log: %w", err)
	}
	return nil
}

func (s *SQLite) AuditLog(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, user, address, event, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("reading the activity log: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at string
		if err := rows.Scan(&at, &e.User, &e.Address, &e.Event, &e.Detail); err != nil {
			return nil, err
		}
		if e.At, err = parseTime(at); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLite) PruneAudit(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM audit WHERE at < ?`, fixedTime(before))
	return err
}

func (s *SQLite) AddAction(ctx context.Context, a action.Action) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO actions (id, system, kind, target, requested_by, issued_at, expires_at, state, delivered_at, finished_at, result)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', '')`,
		a.ID, a.System, string(a.Kind), a.Target, a.RequestedBy, fixedTime(a.Issued), fixedTime(a.Expires), ActionPending)
	if err != nil {
		return fmt.Errorf("queueing an action for %s: %w", a.System, err)
	}
	return nil
}

const actionColumns = `id, system, kind, target, requested_by, issued_at, expires_at, state, delivered_at, finished_at, result`

func scanAction(row interface{ Scan(...any) error }) (ActionRecord, error) {
	var r ActionRecord
	var kind, issued, expires, delivered, finished, result string
	if err := row.Scan(&r.ID, &r.System, &kind, &r.Target, &r.RequestedBy, &issued, &expires, &r.State, &delivered, &finished, &result); err != nil {
		return ActionRecord{}, err
	}
	r.Kind = action.Kind(kind)
	var err error
	for _, t := range []struct {
		dst *time.Time
		src string
	}{{&r.Issued, issued}, {&r.Expires, expires}, {&r.DeliveredAt, delivered}, {&r.FinishedAt, finished}} {
		if *t.dst, err = parseTime(t.src); err != nil {
			return ActionRecord{}, err
		}
	}
	if result != "" {
		if err := json.Unmarshal([]byte(result), &r.Result); err != nil {
			return ActionRecord{}, fmt.Errorf("reading the result of action %s: %w", r.ID, err)
		}
	}
	return r, nil
}

func (s *SQLite) TakeAction(ctx context.Context, system string, now time.Time) (ActionRecord, bool, error) {
	var out ActionRecord
	found := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := settle(ctx, tx, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET state = ? WHERE system = ? AND state = ?`,
			ActionNoAnswer, system, ActionDelivered); err != nil {
			return err
		}
		r, err := scanAction(tx.QueryRowContext(ctx,
			`SELECT `+actionColumns+` FROM actions WHERE system = ? AND state = ? ORDER BY issued_at, id LIMIT 1`, system, ActionPending))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET state = ?, delivered_at = ? WHERE id = ?`,
			ActionDelivered, fixedTime(now), r.ID); err != nil {
			return err
		}
		r.State, r.DeliveredAt = ActionDelivered, now
		out, found = r, true
		return nil
	})
	return out, found, err
}

// finalStates maps a result's status to the action's final state.
var finalStates = map[string]string{
	action.StatusDone:    ActionDone,
	action.StatusFailed:  ActionFailed,
	action.StatusRefused: ActionRefused,
	action.StatusStarted: ActionStarted,
}

func (s *SQLite) FinishAction(ctx context.Context, id, system string, r action.Result, now time.Time) error {
	state, ok := finalStates[r.Status]
	if !ok {
		return fmt.Errorf("unknown result status %q", r.Status)
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE actions SET state = ?, finished_at = ?, result = ? WHERE id = ? AND system = ? AND state IN (?, ?)`,
		state, fixedTime(now), string(body), id, system, ActionDelivered, ActionNoAnswer)
	if err != nil {
		return fmt.Errorf("storing the result of action %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrState
	}
	return nil
}

func (s *SQLite) CancelAction(ctx context.Context, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE actions SET state = ?, finished_at = ? WHERE id = ? AND state = ?`,
		ActionCancelled, fixedTime(now), id, ActionPending)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrState
	}
	return nil
}

func (s *SQLite) Action(ctx context.Context, id string) (ActionRecord, error) {
	r, err := scanAction(s.db.QueryRowContext(ctx, `SELECT `+actionColumns+` FROM actions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ActionRecord{}, ErrNotFound
	}
	return r, err
}

func (s *SQLite) RecentActions(ctx context.Context, system string, limit int) ([]ActionRecord, error) {
	q := `SELECT ` + actionColumns + ` FROM actions`
	args := []any{}
	if system != "" {
		q += ` WHERE system = ?`
		args = append(args, system)
	}
	q += ` ORDER BY issued_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	return s.queryActions(ctx, q, args...)
}

func (s *SQLite) queryActions(ctx context.Context, q string, args ...any) ([]ActionRecord, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("reading the actions: %w", err)
	}
	defer rows.Close()
	var out []ActionRecord
	for rows.Next() {
		r, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) CountActionsSince(ctx context.Context, system string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM actions WHERE system = ? AND issued_at >= ?`, system, fixedTime(since)).Scan(&n)
	return n, err
}

func (s *SQLite) SettleActions(ctx context.Context, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return settle(ctx, tx, now) })
}

func settle(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE actions SET state = ?, finished_at = ? WHERE state = ? AND expires_at < ?`,
		ActionExpired, fixedTime(now), ActionPending, fixedTime(now)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE actions SET state = ? WHERE state = ? AND delivered_at < ?`,
		ActionNoAnswer, ActionDelivered, fixedTime(now.Add(-ActionAnswerTimeout)))
	return err
}

func (s *SQLite) SettleReboots(ctx context.Context, system string, booted, now time.Time) ([]ActionRecord, error) {
	started, err := s.queryActions(ctx,
		`SELECT `+actionColumns+` FROM actions WHERE system = ? AND kind = ? AND state = ? ORDER BY issued_at, id`,
		system, string(action.Reboot), ActionStarted)
	if err != nil {
		return nil, err
	}
	up := "up since " + booted.In(now.Location()).Format("2006-01-02 15:04 MST")
	var out []ActionRecord
	for _, r := range started {
		// By the machine's own clock, like the boot time, unless that clock was fast: the reboot
		// may have set it right.
		since := r.Result.Finished
		if since.IsZero() || since.After(r.DeliveredAt) {
			since = r.DeliveredAt
		}
		switch {
		case booted.After(since.Add(-2 * time.Second)): // up to that much is cut off from a boot time
			r.State, r.Result.Status, r.Result.Message = ActionDone, action.StatusDone, up
		case now.Sub(since) >= RebootTimeout:
			r.State, r.Result.Status = ActionFailed, action.StatusFailed
			r.Result.Message = fmt.Sprintf("not rebooted %d hours after it started: %s", RebootTimeout/time.Hour, up)
		default:
			continue
		}
		r.FinishedAt = now
		body, err := json.Marshal(r.Result)
		if err != nil {
			return out, err
		}
		// No transaction: one that began with reading cannot write any more once another
		// connection has written. The state in the condition settles it once when two reports
		// come in together.
		res, err := s.db.ExecContext(ctx, `UPDATE actions SET state = ?, finished_at = ?, result = ? WHERE id = ? AND state = ?`,
			r.State, fixedTime(now), string(body), r.ID, ActionStarted)
		if err != nil {
			return out, fmt.Errorf("settling the reboot %s: %w", r.ID, err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out = append(out, r)
		}
	}
	return out, nil
}

// tx runs f in a transaction, and commits it when f returns nil.
func (s *SQLite) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// fixedTime writes a time at a fixed width, so that the database compares times as text the
// way they compare as times. formatTime trims trailing zeros from the fraction, which would
// sort "…05.5Z" before "…05Z". The zero time is stored empty, as there.
func fixedTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}
