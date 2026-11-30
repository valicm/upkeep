#!/usr/bin/env bash
# Starts "upkeep server" on Vallic Cloud (see vallic.yaml).
#
# The server reads secrets from files and its settings from server.toml. On Vallic both come
# from the environment's variables instead, so this writes them into the private directory,
# which outlives a release, and starts the server on PORT. Every start writes them again, so
# a changed variable takes effect with the next deploy or restart.
#
# Variables (set in the console; see docs/plans/actions-and-login.md):
#   UPKEEP_TOKEN                 required: the shared token
#   UPKEEP_SYSTEM_TOKENS         "name=token name=token": systems with a token of their own
#   UPKEEP_DASHBOARD_USER        with UPKEEP_DASHBOARD_PASSWORD: basic auth for the pages instead
#   UPKEEP_DASHBOARD_PASSWORD    of users; without them the login is users with a TOTP code
#   UPKEEP_ACTION_KEY            the hub's private key (upkeep server keygen): actions are on
#   UPKEEP_TRUSTED_PROXIES       proxies whose X-Forwarded-For names the visitor; default: the
#                                platform's, on private addresses
#   UPKEEP_URL                   the dashboard's address, for the link in the mail
#   UPKEEP_SMTP                  host:port of the mail relay; no mail without it
#   UPKEEP_SMTP_USER, UPKEEP_SMTP_PASSWORD, UPKEEP_MAIL_FROM, UPKEEP_MAIL_TO
#   UPKEEP_MAIL_SCHEDULE         "daily 07:00" unless set
set -euo pipefail

die() { echo "upkeep start: $*" >&2; exit 1; }

[[ -n ${VALLIC_PRIVATE_DIR:-} ]] || die "VALLIC_PRIVATE_DIR is not set; this script is for Vallic Cloud"
[[ -n ${UPKEEP_TOKEN:-} ]] || die "UPKEEP_TOKEN is not set"
port=${PORT:-8080}

base="$VALLIC_PRIVATE_DIR/upkeep"
secrets="$base/secrets"
mkdir -p "$base/data"
# Written again on every start, so a token removed from the variables is removed here too.
rm -rf "$secrets"
(umask 077 && mkdir -p "$secrets/tokens")

# printf, not echo: a value is written as it is, with no escapes read into it.
secret() { (umask 077 && printf '%s\n' "$2" > "$secrets/$1"); }

# A TOML string, for values that come from the environment.
toml() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  printf '"%s"' "$s"
}

secret token "$UPKEEP_TOKEN"

config="$base/server.toml"
{
  echo "# Written by deploy/vallic/start.sh on every start. Edit the variables, not this file."
  echo "listen = $(toml "0.0.0.0:$port")"
  echo "data_dir = $(toml "$base/data")"
  echo "token_file = $(toml "$secrets/token")"

  if [[ -n ${UPKEEP_SYSTEM_TOKENS:-} ]]; then
    echo
    echo "[tokens]"
    for pair in $UPKEEP_SYSTEM_TOKENS; do
      name=${pair%%=*}
      value=${pair#*=}
      [[ $pair == *=* && -n $name && -n $value ]] || die "UPKEEP_SYSTEM_TOKENS: \"$name\" needs name=token"
      [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "UPKEEP_SYSTEM_TOKENS: \"$name\" is not a system name"
      secret "tokens/$name" "$value"
      echo "$(toml "$name") = $(toml "$secrets/tokens/$name")"
    done
  fi

  echo
  echo "[dashboard]"
  if [[ -n ${UPKEEP_DASHBOARD_USER:-}${UPKEEP_DASHBOARD_PASSWORD:-} ]]; then
    [[ -n ${UPKEEP_DASHBOARD_USER:-} && -n ${UPKEEP_DASHBOARD_PASSWORD:-} ]] \
      || die "UPKEEP_DASHBOARD_USER and UPKEEP_DASHBOARD_PASSWORD go together"
    [[ -z ${UPKEEP_ACTION_KEY:-} ]] || die "UPKEEP_ACTION_KEY needs the login with users: unset the dashboard user and password"
    secret dashboard-password "$UPKEEP_DASHBOARD_PASSWORD"
    echo 'login = "basic"'
    echo "user = $(toml "$UPKEEP_DASHBOARD_USER")"
    echo "password_file = $(toml "$secrets/dashboard-password")"
  else
    # The platform's proxy ends TLS in front, so the cookie is always sent over https, and the
    # proxy connects from a private address and says who the visitor is.
    echo 'login = "users"'
    proxies=""
    for p in ${UPKEEP_TRUSTED_PROXIES:-127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 ::1/128 fc00::/7}; do
      proxies+="${proxies:+, }$(toml "$p")"
    done
    echo "trusted_proxies = [$proxies]"
  fi

  if [[ -n ${UPKEEP_ACTION_KEY:-} ]]; then
    secret action-key "$UPKEEP_ACTION_KEY"
    echo
    echo "[actions]"
    echo "key_file = $(toml "$secrets/action-key")"
  fi

  if [[ -n ${UPKEEP_SMTP:-} ]]; then
    [[ -n ${UPKEEP_MAIL_FROM:-} && -n ${UPKEEP_MAIL_TO:-} ]] \
      || die "UPKEEP_SMTP needs UPKEEP_MAIL_FROM and UPKEEP_MAIL_TO"
    echo
    echo "[mail]"
    echo "smtp = $(toml "$UPKEEP_SMTP")"
    echo "from = $(toml "$UPKEEP_MAIL_FROM")"
    to=""
    for address in ${UPKEEP_MAIL_TO//,/ }; do
      to+="${to:+, }$(toml "$address")"
    done
    echo "to = [$to]"
    [[ -z ${UPKEEP_URL:-} ]] || echo "url = $(toml "$UPKEEP_URL")"
    echo "schedule = $(toml "${UPKEEP_MAIL_SCHEDULE:-daily 07:00}")"
    if [[ -n ${UPKEEP_SMTP_USER:-} ]]; then
      [[ -n ${UPKEEP_SMTP_PASSWORD:-} ]] || die "UPKEEP_SMTP_USER needs UPKEEP_SMTP_PASSWORD"
      secret smtp-password "$UPKEEP_SMTP_PASSWORD"
      echo "starttls = true"
      echo "user = $(toml "$UPKEEP_SMTP_USER")"
      echo "password_file = $(toml "$secrets/smtp-password")"
    fi
  fi
} > "$config"

# Without SMTP, [mail] url is not written, and "user add" needs -url for its link.

here=$(cd "$(dirname "$0")/../.." && pwd)
exec "$here/bin/upkeep" server -config "$config"
