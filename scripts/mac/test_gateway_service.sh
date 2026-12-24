#!/bin/bash
# test_gateway_service.sh BIN: the gateway's part of install.sh as a launchd service, on a Mac that is thrown away after (macos.yml). BIN is a
# directory with hostsided and hostside-gateway. Run it with sudo. A hosted Mac is itself a guest and may run none (kern.hv_support, printed first), and the whole install needs one: this takes
# install.sh's own functions for the accounts, the directories, the configs, the plist and the start, and install.sh itself for the removal.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only on a hosted runner: it makes accounts and services, and removes /etc/hostside, /etc/hostside-gateway and /private/var/db/hostside" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] && [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] || { echo "on a Mac, with sudo" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd); bin=$(cd "$1" && pwd)
for p in /opt/hostside /opt/hostside.stage /etc/hostside /etc/hostside-gateway /private/var/db/hostside /private/var/log/hostside /Library/LaunchDaemons/dev.hostside.*; do
    [ ! -e "$p" ] || { echo "$p is there: this Mac has a hostside" >&2; exit 2; }
done
for p in Users Groups; do for a in _hostside _hostside-gateway; do ! dscl . -read /$p/$a > /dev/null 2>&1 || { echo "/$p/$a is there" >&2; exit 2; }; done; done
for p in runner broker gateway test-memory; do ! launchctl print system/dev.hostside.$p > /dev/null 2>&1 || { echo "dev.hostside.$p runs" >&2; exit 2; }; done
sw_vers; sysctl kern.hv_support kern.num_taskthreads kern.osversion || true

lib=$(mktemp -d /private/var/tmp/hostside-test.XXXXXX); sed '/^config_bases$/,$d' "$here/install.sh" > "$lib/install-lib.sh"
grep -q '^install_or_update() {' "$lib/install-lib.sh"
set -- --starter; . "$lib/install-lib.sh"
SERVER=""; MEMORY=0
trouble() {
    local rc=$?
    trap - EXIT; set +e
    if [ $rc != 0 ]; then
        echo "== FAILED ($rc)"; launchctl print system/$GATEWAY; tail -n 40 $LOGS/gateway.log "$lib/memory.log"
        echo "== what Seatbelt refused"; log show --last 15m --style compact --predicate 'eventMessage CONTAINS "hostside-gateway" AND eventMessage CONTAINS "deny"' | tail -n 60
    fi
    [ -z "$SERVER" ] || kill "$SERVER"
    [ $MEMORY = 0 ] || launchctl bootout system/dev.hostside.test-memory; rm -f /Library/LaunchDaemons/dev.hostside.test-memory.plist
    [ $rc = 0 ] || stop_both
    exit $rc
}
trap trouble EXIT
ok() { echo "ok: $*"; }
pid_of() { { launchctl print "system/$1" 2> /dev/null || true; } | awk '$1 == "pid" { print $3; exit }'; }
wait_for() { local what=$1 n=0; shift; until "$@"; do n=$((n + 1)); [ $n -lt 150 ] || { echo "not in 30 s: $what" >&2; exit 1; }; sleep 0.2; done; ok "$what"; }

PERSON=$SUDO_USER; HAS_GW=1
# What stage and swap_in would have put there, signed as package.sh signs it.
mkdir -m 755 $STAGE $STAGE/new $STAGE/new/bin $STAGE/new/share
cp "$here/../starter.sh" $STAGE/new/share/; cp "$bin/hostsided" "$bin/hostside-gateway" $STAGE/new/bin/; echo "0 test" > $STAGE/new/VERSION
codesign --sign - --force --options runtime --identifier dev.hostside.hostside-gateway $STAGE/new/bin/hostside-gateway
make_accounts; make_accounts   # a second run changes nothing
[ "$(whose Users) $(as_gateway whose Users) $(as_gateway whose Groups)" = "ours ours ours" ]; ok "two accounts, marked as ours"
draft_configs; make_dirs; place_configs; chown -R root:wheel $STAGE/new; mv $STAGE/new $OPT; write_plists
[ "$(stat -f '%Su %Lp' $GW_ETC/keys) $(stat -f '%Su:%Sg %Lp' $GW_ETC/config.toml) $(stat -f '%Su %Lp' $DB/gateway)" = "$GW_ACCOUNT 700 root:$GW_ACCOUNT 640 $GW_ACCOUNT 700" ]; ok "directories and modes"

start_gateway; ok "it starts as install.sh writes it, and answers"
pid=$(pid_of $GATEWAY)
[ "$(ps -o uid= -p "$pid" | tr -d ' ')" = "$(id -u $GW_ACCOUNT)" ]; ps -o command= -p "$pid" | grep -q "^$OPT/bin/hostside-gateway --config"; ok "taskpolicy became the gateway, as its account"
[ "$(stat -f %Lp $DB/run/gateway/front.sock) $(stat -f %Lp $DB/run/gateway/register.sock) $(stat -f %Lp $DB/gateway/audit.db)" = "666 600 600" ]; ok "sockets and database"

# A menu of this Mac's own, for the person who ran sudo (the gateway takes no root for a caller): the internet, over the lookup, TLS and the
# network that the profile leaves; and a server here that answers with the credential it was given.
key() { rm -f /etc/hostside-gateway/keys/test; (umask 377; printf '%s\n' "$1" > $GW_ETC/keys/test); chown $GW_ACCOUNT $GW_ETC/keys/test; }
key first
cat > "$lib/echo.py" << 'T'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = ("got " + self.headers.get("Authorization", "nothing")).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(s.server_port))
s.serve_forever()
T
python3 "$lib/echo.py" "$lib/port" 2> /dev/null & SERVER=$!
wait_for "a server to ask" test -s "$lib/port"
cat > $GW_ETC/conf.d/test.toml << T
[upstreams.open]
kind = "http"
base = "https://api.github.com"
[upstreams.keyed]
kind = "http"
base = "http://127.0.0.1:$(cat "$lib/port")"
allow_private = true
auth = { kind = "bearer_file", file = "$GW_ETC/keys/test" }
[capabilities."open.zen"]
kind = "http_route"
upstream = "open"
methods = ["GET"]
path_template = "/zen"
[capabilities."keyed.zen"]
kind = "http_route"
upstream = "keyed"
methods = ["GET"]
path_template = "/zen"
ceiling = { per_day = 1000, per_minute = 1000 }
T
cat >> $GW_ETC/config.toml << T
[host_callers.test]
listen = { path = "$DB/run/gateway/test/api.sock", uid = "$PERSON" }
[host_callers.test.grants."open.zen"]
[host_callers.test.grants."keyed.zen"]
T
# A socket gets its directory's group, and is that group's to use.
install -d -o $GW_ACCOUNT -g "$(id -gn "$PERSON")" -m 750 $DB/run/gateway/test
make_dirs; chmod 644 $GW_ETC/conf.d/test.toml
stop_one $GATEWAY; start_gateway; ok "it stops, and starts again with a menu"
call() { sudo -u "$PERSON" /usr/bin/curl -s -w ' %{http_code}' --max-time 40 --unix-socket $DB/run/gateway/test/api.sock "http://hostside/call/$1/zen" || true; }
answer=$(call open.zen); echo "open.zen: $answer"
# GitHub answers 200, or 403 or 429 to a hosted runner that asked too often: each is its answer. The gateway's own refusals are JSON with an "error".
case $answer in *'"error"'*) exit 1 ;; *' 200' | *' 403' | *' 429') ;; *) exit 1 ;; esac; ok "a call reaches the internet through the profile"
given() { [ "$(call keyed.zen)" = "got Bearer $1 200" ]; }
given first; ok "a call carries the key"
key second; given first; launchctl kill HUP system/$GATEWAY; wait_for "SIGHUP: the new key is read behind the profile" given second
key third; chmod 444 $GW_ETC/keys/test; launchctl kill HUP system/$GATEWAY
wait_for "SIGHUP: a key that others can read is refused" grep -q 'reload: .*failed=1' $LOGS/gateway.log
given second; ok "and the one held is kept"; key third

pid=$(pid_of $GATEWAY); kill -9 "$pid"
again() { local now; now=$(pid_of $GATEWAY); [ -n "$now" ] && [ "$now" != "$pid" ] && gateway_listens; }
wait_for "killed, launchd starts it again" again

# It cuts its own log, on a look once a minute: its thread has to live through the wait between two, behind the profile.
{ yes "a line of the test's" || true; } | head -c 68000000 >> $LOGS/gateway.log
cut_down() { [ "$(stat -f %z $LOGS/gateway.log)" -lt 20000000 ]; }
for _ in $(seq 75); do if cut_down; then break; fi; sleep 1; done
cut_down; ok "a log past 64 MiB is cut to its last 16"
if grep -a panicked $LOGS/gateway.log; then exit 1; fi

# The memory limit as the plist has it, on a program that takes 100 MB and then 400: without the limit it holds both, with it the first alone.
cat > "$lib/eat" << 'T'
#!/usr/bin/perl
$| = 1; my @a;
sub take { push @a, "x" x (4 << 20) for 1 .. $_[0]; print STDERR "holds $_[1] MB\n"; }
take(25, 100); sleep 1; take(75, 400); sleep($ARGV[0] || 0);
T
chmod 755 "$lib" "$lib/eat"; mem="$lib/memory.log"; install -o $GW_ACCOUNT -g wheel -m 600 /dev/null $mem
[ "$(cd / && sudo -u $GW_ACCOUNT /usr/bin/perl "$lib/eat" 2>&1 | tr '\n' ,)" = "holds 100 MB,holds 400 MB," ]; ok "without the limit it holds 400 MB"
rc=0; (cd / && sudo -u $GW_ACCOUNT /usr/sbin/taskpolicy -m 256 /usr/bin/perl "$lib/eat") || rc=$?
[ $rc = 137 ] || { echo "with the limit it ended with $rc, not of a SIGKILL" >&2; exit 1; }; ok "with it the kernel kills it"
grep -q '<string>/usr/sbin/taskpolicy</string><string>-m</string><string>256</string>' $DAEMONS/$GATEWAY.plist
plist dev.hostside.test-memory $GW_ACCOUNT $mem 7 16384 "" "" /usr/sbin/taskpolicy -m 256 /usr/bin/perl "$lib/eat" 60 > "$lib/m.plist"
install -o root -g wheel -m 644 "$lib/m.plist" $DAEMONS/dev.hostside.test-memory.plist
MEMORY=1; launchctl bootstrap system $DAEMONS/dev.hostside.test-memory.plist
twice() { [ "$(grep -c 'holds 100' $mem)" -ge 2 ]; }
wait_for "and as a service too, which starts again" twice
if grep -q 'holds 400' $mem; then echo "it held 400 MB" >&2; exit 1; fi
launchctl print system/dev.hostside.test-memory | grep -i 'last\|runs' || true
launchctl bootout system/dev.hostside.test-memory || true; MEMORY=0; rm -f /Library/LaunchDaemons/dev.hostside.test-memory.plist

# Removed by install.sh as a person runs it.
"$here/install.sh" --uninstall
{ [ -f $GW_ETC/keys/test ] && ! loaded $GATEWAY && [ ! -e $DAEMONS/$GATEWAY.plist ]; } || exit 1; ok "--uninstall takes the service, and keeps the keys"
"$here/install.sh" --uninstall --purge --yes
for p in $OPT $ETC $GW_ETC $DB $DAEMONS/$GATEWAY.plist $DAEMONS/$RUNNER.plist $DAEMONS/$BROKER.plist; do [ ! -e $p ] || { echo "left: $p" >&2; exit 1; }; done
[ "$(whose Users) $(whose Groups) $(as_gateway whose Users) $(as_gateway whose Groups)" = "none none none none" ]; ok "--purge leaves nothing: no file, no account"
