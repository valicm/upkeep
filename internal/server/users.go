package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/valicm/upkeep/internal/action"
	"github.com/valicm/upkeep/internal/auth"
	"github.com/valicm/upkeep/internal/store"
)

// enrolmentLifetime is how long a link from "user add" or "user reset" works.
const enrolmentLifetime = 24 * time.Hour

// userCommand is "upkeep server user add|reset|remove|list". Users are made here, on the
// machine the server runs on, and never from the web: nobody can give themselves an account.
func userCommand(ctx context.Context, args []string, stdout, stderr io.Writer, now func() time.Time) error {
	usage := func() error {
		fmt.Fprintln(stderr, `usage:
  upkeep server user add <name>      a new user; prints a one-time link to set a password and TOTP
  upkeep server user reset <name>    a new link; the old password, TOTP and sessions stop working
  upkeep server user remove <name>
  upkeep server user list
flags, before the name:
  -config <file>   the server's configuration (default `+DefaultConfigPath+`)
  -url <address>   the dashboard's address, for the link (default: [mail] url)`)
		return errors.New("see the usage above")
	}
	if len(args) == 0 {
		return usage()
	}
	verb := args[0]
	flags := flag.NewFlagSet("upkeep server user "+verb, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", DefaultConfigPath, "the configuration `file`")
	base := flags.String("url", "", "the dashboard's `address`, for the link")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	name := strings.TrimSpace(flags.Arg(0))
	switch {
	case verb == "list" && flags.NArg() == 0:
	case verb != "list" && flags.NArg() == 1 && name != "":
		if len(name) > 64 || strings.ContainsAny(name, " \t:/\\") || hasControl(name) {
			return fmt.Errorf("%q is not a user name: up to 64 characters, no spaces, colons or slashes", name)
		}
	default:
		return usage()
	}

	cfg, err := Load(*configPath)
	if err != nil {
		return err
	}
	if cfg.Dashboard.Login != loginUsers {
		fmt.Fprintf(stderr, "note: [dashboard] login is %q; users can only sign in with login = \"users\"\n", cfg.Dashboard.Login)
	}
	if *base == "" {
		*base = cfg.Mail.URL
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("creating the data directory: %w", err)
	}
	st, err := store.OpenSQLite(ctx, filepath.Join(cfg.DataDir, "upkeep.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	link := func() error {
		token := auth.NewToken()
		e := store.Enrolment{TokenHash: auth.HashToken(token), User: name, TOTPSecret: auth.NewTOTPSecret(), Expires: now().Add(enrolmentLifetime)}
		if err := st.SaveEnrolment(ctx, e); err != nil {
			return err
		}
		address := "/enrol/" + token
		if *base != "" {
			address = strings.TrimRight(*base, "/") + address
		}
		fmt.Fprintf(stdout, "%s\n", address)
		fmt.Fprintf(stderr, "Give this link to %s. It works once, until %s.", name, e.Expires.Format("2006-01-02 15:04 MST"))
		if *base == "" {
			fmt.Fprint(stderr, " Put the dashboard's address in front of it (or pass -url).")
		}
		fmt.Fprintln(stderr)
		return nil
	}
	audit := func(event string) {
		st.Audit(ctx, store.AuditEntry{At: now(), User: name, Address: "command line", Event: event})
	}

	switch verb {
	case "add":
		if err := st.AddUser(ctx, name, now()); err != nil {
			if errors.Is(err, store.ErrExists) {
				return fmt.Errorf("%s exists already; \"user reset %s\" gives a new link", name, name)
			}
			return err
		}
		audit("user added")
		return link()
	case "reset":
		if err := st.ResetUser(ctx, name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("there is no user %s", name)
			}
			return err
		}
		audit("user reset")
		return link()
	case "remove":
		if err := st.RemoveUser(ctx, name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("there is no user %s", name)
			}
			return err
		}
		audit("user removed")
		fmt.Fprintf(stderr, "%s removed, and signed out everywhere.\n", name)
		return nil
	case "list":
		users, err := st.Users(ctx)
		if err != nil {
			return err
		}
		if len(users) == 0 {
			fmt.Fprintln(stderr, "no users yet: upkeep server user add <name>")
			return nil
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USER\tSTATE\tRECOVERY CODES LEFT\tADDED")
		for _, u := range users {
			state := "waits for its link"
			left := "-"
			if u.Enrolled() {
				state = "can sign in"
				n, _ := st.RecoveryCodesLeft(ctx, u.Name)
				left = fmt.Sprint(n)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Name, state, left, u.Created.Local().Format("2006-01-02"))
		}
		return tw.Flush()
	}
	return usage()
}

// keygenCommand is "upkeep server keygen <file>": the key that signs actions. The private half
// goes into the file, which must not exist yet; the public half is printed, for the agents.
func keygenCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, `usage: upkeep server keygen <file>
  writes a new private key for [actions] key_file, and prints the public key that goes into
  the agents' [actions] keys`)
		return errors.New("see the usage above")
	}
	private, public := action.NewKey()
	f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists already; a new key would make every agent refuse the hub until it is given the new one", args[0])
		}
		return err
	}
	if _, err := fmt.Fprintln(f, private); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, public)
	fmt.Fprintf(stderr, "Wrote the private key to %s. Put the public key above into keys of [actions] in each agent.toml.\n", args[0])
	return nil
}
