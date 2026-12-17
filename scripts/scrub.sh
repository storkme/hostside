#!/usr/bin/env bash
# The scrub check: no real host, address, email, secret or privately listed
# word is committed here. Five checks:
#
#   hosts   a host-shaped name (a known tld) that is neither reserved nor
#           allowed in scrub/hosts.txt. Files where host-shaped tokens are
#           code, not hosts, are exempt through scrub/host-files.txt (one
#           path a line; a path ending in "/" exempts everything below it).
#   addrs   an IPv4 address that is neither loopback, all-zero nor
#           documentation (RFC 5737), unless its file is exempt through
#           scrub/address-files.txt — the files where address literals are
#           the subject (the proxy's address rules and their tests, the
#           runner's placeholder defaults, the docs' examples).
#   emails  an address not at a reserved domain and not in scrub/emails.txt.
#   names   optional: a word from a private list, as a whole word,
#           case-insensitive. A maintainer may keep words they do not want
#           committed (hostnames, people, project names) in a file outside the
#           repository, named by HOSTSIDE_SCRUB_NAMES (default
#           ~/.config/hostside/scrub-names.txt, or the old ~/.config/sandbox-broker/scrub-names.txt until the next release). Without the file the
#           check does not run and the run says so; with a path that does not
#           read, the run fails.
#   keys    a value with a key's or token's shape (`sbk_…`, `ghp_…`, `AKIA…`,
#           a private key's header, …), unless the SHA-256 fingerprint of the
#           value (first 16 hex) is allowed for that file in scrub/values.txt.
#           The value itself is never recorded anywhere.
#
#   scripts/scrub.sh           the whole tree (what CI runs)
#   scripts/scrub.sh --staged  what is staged (what hooks/pre-commit runs)
#
# Exit 1 on any finding. A finding is a work item: scrub it, allowlist it
# with a why, or exempt its file — never ignore it. CI has no names file, so
# its run does not include the names check; a local run with the file does.

set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 2

SCRUB=scrub
STAGED=0
case "${1:-}" in
  "") ;;
  --staged) STAGED=1 ;;
  *) echo "usage: scripts/scrub.sh [--staged]" >&2; exit 2 ;;
esac

HOSTRE='[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+'
IPRE='([0-9]{1,3}\.){3}[0-9]{1,3}'
EMAILRE='[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+'
KEYRE='sbk_[A-Za-z0-9_-]{16,}|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-(ant-)?[A-Za-z0-9_-]{20,}'
TLDS='com|org|net|io|gd|dev|ai|so|me|app|xyz|info|co|uk|de|fr|jp|ca|au|es|it|nl|se|no|ch|at|be|pl|pt|ru|cn|kr|in|br|mx|us|tv|cc|ws|gg|gl|fm|to|ly|st|pub|site|tech|cloud|online|page'

if [ "$STAGED" = 1 ]; then
  mapfile -t files < <(git diff --cached --name-only --diff-filter=ACMR)
else
  mapfile -t files < <(git ls-files)
fi
[ ${#files[@]} -eq 0 ] && { echo "scrub: nothing to check"; exit 0; }

# content FILE — the bytes the run judges: the index's, or the disk's.
if [ "$STAGED" = 1 ]; then
  content() { git show ":$1" 2>/dev/null; }
else
  content() { cat -- "$1" 2>/dev/null; }
fi
# list FILE — an allowlist; staged runs judge it as staged, too.
list() { if [ "$STAGED" = 1 ]; then content "$1"; else cat -- "$1" 2>/dev/null; fi; }

# exempt FILE LISTFILE — a path a line, # comments, a "/" ending exempts below.
exempt() {
  list "$2" 2>/dev/null | awk -v f="$1" '
    NF && $1 !~ /^#/ {
      if ($1 ~ /\/$/) { if (index(f, $1) == 1) found = 1 }
      else if (f == $1) found = 1
    }
    END { exit found ? 0 : 1 }'
}

# hosts.txt allows a name (exact) or ".name" (it and every name below it);
# a "#" comment may follow, so parse the first field of each line.
mapfile -t ALLOWED_HOSTS < <(list "$SCRUB/hosts.txt" | sed 's/#.*//' | awk 'NF { print $1 }')
host_allowed() {
  local tok=$1 parent=$tok e
  for e in "${ALLOWED_HOSTS[@]}"; do [[ "$e" == "$tok" || "$e" == ".$tok" ]] && return 0; done
  while [[ "$parent" == *.* ]]; do
    parent="${parent#*.}"
    for e in "${ALLOWED_HOSTS[@]}"; do [[ "$e" == ".$parent" ]] && return 0; done
  done
  return 1
}

# allowed first fields of an email or fingerprint list
EMAILS=$(list "$SCRUB/emails.txt" | sed 's/#.*//' | awk 'NF { print tolower($1) }')
VALUES=$(list "$SCRUB/values.txt" | sed 's/#.*//' | awk 'NF { print $1 " " $2 }')

fail=0
hits=()
tmp=$(mktemp)
tmp2=$(mktemp)
trap 'rm -f "$tmp" "$tmp2"' EXIT

# compat(HS-36): SB_SCRUB_NAMES and ~/.config/sandbox-broker/ are the old names of both, read second.
if [ -z "${HOSTSIDE_SCRUB_NAMES:-}" ] && [ -n "${SB_SCRUB_NAMES:-}" ]; then
  echo "scrub: warning: SB_SCRUB_NAMES is now HOSTSIDE_SCRUB_NAMES (the old name is read through 0.2.x and removed in 0.3.0)" >&2
  HOSTSIDE_SCRUB_NAMES=$SB_SCRUB_NAMES
fi
names_file=${HOSTSIDE_SCRUB_NAMES:-$HOME/.config/hostside/scrub-names.txt}
if [ -z "${HOSTSIDE_SCRUB_NAMES:-}" ] && [ ! -r "$names_file" ] && [ -r "$HOME/.config/sandbox-broker/scrub-names.txt" ]; then
  names_file=$HOME/.config/sandbox-broker/scrub-names.txt
fi
names_ok=skip                       # skip: no file, the check does not run
if [ -n "${HOSTSIDE_SCRUB_NAMES:-}" ] && [ ! -r "$names_file" ]; then
  echo "scrub: HOSTSIDE_SCRUB_NAMES names a file that does not read: $names_file" >&2
  exit 2
elif [ -r "$names_file" ]; then
  # Strip # comments and blank lines so scrub-names.txt follows the same
  # convention as scrub/*.txt (an empty line in grep -F -f matches nothing
  # useful, and an inline `# comment` would become part of the literal).
  sed 's/#.*//' "$names_file" | awk 'NF { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); print }' > "$tmp2"
  if [ -s "$tmp2" ]; then
    names_ok=run
  fi
fi

for f in "${files[@]}"; do
  if ! content "$f" > "$tmp"; then continue; fi
  grep -Iq . "$tmp" || continue   # binary: no check can read it

  # --- hosts ---
  if ! exempt "$f" "$SCRUB/host-files.txt"; then
    while IFS=: read -r ln tok; do
      [ -n "$tok" ] || continue
      tok=${tok,,}
      case "$tok" in
        *[!0-9.]*) ;; *) continue ;;                     # versions: all digits and dots
      esac
      case "$tok" in
        localhost|example.com|example.org|example.net|*.example.com|*.example.org|*.example.net|*.test|*.invalid|*.example|*.localhost) continue ;;
      esac
      tld=${tok##*.}
      case "|$TLDS|" in
        # a name is a host only if it ends in a known tld; dotted field paths
        # (source.from, limits.mem) and file names (runner.toml) die here
        *"|$tld|"*) ;;
        *) continue ;;
      esac
      host_allowed "$tok" && continue
      hits+=("$f:$ln: host: $tok"); fail=1
    done < <(grep -nioE "\b$HOSTRE\b" "$tmp")
  fi

  # --- addresses ---
  if ! exempt "$f" "$SCRUB/address-files.txt"; then
    while IFS=: read -r ln ip; do
      [ -n "$ip" ] || continue
      case "$ip" in
        127.*|0.0.0.0|0.0.*) continue ;;                 # loopback, all-zero
        192.0.2.*|198.51.100.*|203.0.113.*) continue ;;  # RFC 5737 documentation
      esac
      hits+=("$f:$ln: address: $ip"); fail=1
    done < <(grep -noE "\b$IPRE\b" "$tmp")
  fi

  # --- the optional word list ---
  if [ "$names_ok" = run ]; then
    # -F: a name is literal text, never a pattern; -w: a whole word
    while IFS=: read -r ln name; do
      [ -n "$name" ] || continue
      hits+=("$f:$ln: name: $name"); fail=1
    done < <(grep -n -a -o -i -w -F -f "$tmp2" "$tmp")
  fi

  # --- emails ---
  while IFS=: read -r ln mail; do
    [ -n "$mail" ] || continue
    domain=${mail##*@}
    case "$domain" in
      example.com|example.org|example.net|*.example.com|*.example.org|*.example.net) continue ;;
    esac
    grep -qxiF "$mail" <<< "$EMAILS" && continue
    hits+=("$f:$ln: email: $mail"); fail=1
  done < <(grep -nioE "$EMAILRE" "$tmp")

  # --- key shapes ---
  while IFS=: read -r ln val; do
    [ -n "$val" ] || continue
    fp=$(printf '%s' "$val" | sha256sum | cut -c1-16)
    matched=0
    while read -r vp vfp; do
      [ -n "$vfp" ] || continue
      [[ "$vp" == "$f" && "$vfp" == "$fp" ]] && { matched=1; break; }
    done <<< "$VALUES"
    [ "$matched" = 1 ] && continue
    hits+=("$f:$ln: key: ${val:0:12}… fingerprint $fp"); fail=1
  done < <(grep -noE "$KEYRE" "$tmp")
done

[ "$names_ok" != skip ] || \
  echo "scrub: note: no local word list ($names_file): the names check did not run"

if [ "$fail" = 0 ]; then
  echo "scrub: clean (${#files[@]} files)"
  exit 0
fi
echo "scrub: findings — scrub it, allowlist it with a why, or exempt the file:"
printf '  %s\n' "${hits[@]}"
exit 1
