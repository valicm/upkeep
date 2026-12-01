#!/usr/bin/env bash
# Starts "upkeep server" on Vallic Cloud (see vallic.yaml).
#
# The server reads secrets from files and its settings from server.toml. On Vallic they come
# from two places, and this puts them together in the private directory, which outlives a
# release, then starts the server on PORT.
#
# Secrets kept as files in $VALLIC_PRIVATE_DIR/upkeep (see docs/vallic-cloud.md), each one line:
#   token                        the shared token
#   tokens/<system>              a system's own token, named after the system
#   action-key                   the hub's private key (upkeep server keygen): actions are on
# A file wins over the variable for the same secret, and having both is an error, so it is
# always clear which one counts.
#
# Variables (set in the console):
#   UPKEEP_TOKEN                 the shared token, unless the file token is there
#   UPKEEP_SYSTEM_TOKENS         "name=token name=token": more systems with a token of their own
#   UPKEEP_ACTION_KEY            the hub's private key, unless the file action-key is there
#   UPKEEP_DASHBOARD_USER        with UPKEEP_DASHBOARD_PASSWORD: basic auth for the pages instead
#   UPKEEP_DASHBOARD_PASSWORD    of users; without them the login is users with a TOTP code
#   UPKEEP_TRUSTED_PROXIES       proxies whose X-Forwarded-For names the visitor; default: the
#                                platform's, on private addresses
#   UPKEEP_URL                   the dashboard's address, for the link in the mail
#   UPKEEP_SMTP                  host:port of the mail relay; no mail without it
#   UPKEEP_SMTP_USER, UPKEEP_SMTP_PASSWORD, UPKEEP_MAIL_FROM, UPKEEP_MAIL_TO
#   UPKEEP_MAIL_SCHEDULE         "daily 07:00" unless set
#
# Everything is read again at every start: a changed file or variable takes effect with the
# next deploy or restart.
set -euo pipefail

die() { echo "upkeep start: $*" >&2; exit 1; }

[[ -n ${VALLIC_PRIVATE_DIR:-} ]] || die "VALLIC_PRIVATE_DIR is not set; this script is for Vallic Cloud"
port=${PORT:-8080}

base="$VALLIC_PRIVATE_DIR/upkeep"
secrets="$base/secrets"
mkdir -p "$base/data"
# What comes from the variables is written here again on every start, so a token removed from
# the variables is removed here too. The files kept by hand are in $base itself.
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

system_name='^[A-Za-z0-9][A-Za-z0-9._-]*$'

# The shared token: the file, or the variable. Optional: systems with tokens of their own
# report without it, and only the API (/api/v1/state, forgetting a system) needs it.
token_file=""
if [[ -f $base/token ]]; then
  [[ -z ${UPKEEP_TOKEN:-} ]] || die "the shared token is both in $base/token and in UPKEEP_TOKEN: keep one"
  token_file="$base/token"
elif [[ -n ${UPKEEP_TOKEN:-} ]]; then
  secret token "$UPKEEP_TOKEN"
  token_file="$secrets/token"
fi

# The systems' own tokens: one file each in tokens/, and the pairs of the variable.
declare -A seen=()
tokens=()
if [[ -d $base/tokens ]]; then
  for f in "$base"/tokens/*; do
    [[ -f $f ]] || continue
    name=${f##*/}
    [[ $name =~ $system_name ]] || die "$f: a token file is named after its system, and \"$name\" is not a system name"
    seen[$name]=1
    tokens+=("$(toml "$name") = $(toml "$f")")
  done
fi
for pair in ${UPKEEP_SYSTEM_TOKENS:-}; do
  name=${pair%%=*}
  value=${pair#*=}
  [[ $pair == *=* && -n $name && -n $value ]] || die "UPKEEP_SYSTEM_TOKENS: \"$name\" needs name=token"
  [[ $name =~ $system_name ]] || die "UPKEEP_SYSTEM_TOKENS: \"$name\" is not a system name"
  [[ -z ${seen[$name]:-} ]] || die "$name has a token both in $base/tokens and in UPKEEP_SYSTEM_TOKENS: keep one"
  seen[$name]=1
  secret "tokens/$name" "$value"
  tokens+=("$(toml "$name") = $(toml "$secrets/tokens/$name")")
done

# The action key: the file, or the variable.
key_file=""
if [[ -f $base/action-key ]]; then
  [[ -z ${UPKEEP_ACTION_KEY:-} ]] || die "the action key is both in $base/action-key and in UPKEEP_ACTION_KEY: keep one"
  key_file="$base/action-key"
elif [[ -n ${UPKEEP_ACTION_KEY:-} ]]; then
  secret action-key "$UPKEEP_ACTION_KEY"
  key_file="$secrets/action-key"
fi

[[ -n $token_file || ${#tokens[@]} -gt 0 ]] \
  || die "no token: put the shared token in $base/token or UPKEEP_TOKEN, or systems' own in $base/tokens"

config="$base/server.toml"
{
  echo "# Written by deploy/vallic/start.sh on every start. Edit the files and variables it reads, not this one."
  echo "listen = $(toml "0.0.0.0:$port")"
  echo "data_dir = $(toml "$base/data")"
  [[ -z $token_file ]] || echo "token_file = $(toml "$token_file")"

  if (( ${#tokens[@]} )); then
    echo
    echo "[tokens]"
    printf '%s\n' "${tokens[@]}"
  fi

  echo
  echo "[dashboard]"
  if [[ -n ${UPKEEP_DASHBOARD_USER:-}${UPKEEP_DASHBOARD_PASSWORD:-} ]]; then
    [[ -n ${UPKEEP_DASHBOARD_USER:-} && -n ${UPKEEP_DASHBOARD_PASSWORD:-} ]] \
      || die "UPKEEP_DASHBOARD_USER and UPKEEP_DASHBOARD_PASSWORD go together"
    [[ -z $key_file ]] || die "the action key needs the login with users: unset the dashboard user and password"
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

  if [[ -n $key_file ]]; then
    echo
    echo "[actions]"
    echo "key_file = $(toml "$key_file")"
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
