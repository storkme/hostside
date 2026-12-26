#!/bin/bash
# hostside on a Mac: install, start, update, remove. Not released. Run from an unpacked download (package.sh), with sudo.
#
#   sudo ./scripts/install.sh --starter        install, write a small config for you, start it (and with the Mac from then on)
#   sudo ./scripts/install.sh [--yes]          update an install: programs, and the guest image when its recipe changed
#   sudo ./scripts/install.sh --uninstall      stop it and remove the programs; config and workspaces stay
#   sudo ./scripts/install.sh --uninstall --purge [--yes]    and those too, after a typed yes
#   --without rust     a guest image without the Rust toolchain, about 570 MB smaller
#   --verbose          all the output, not a line a step
# An installed copy is /opt/hostside/install.sh, for --uninstall without the download.
#
# macOS's own /bin/bash (3.2) and tools alone. Every path it removes is written out in full where it is removed.
set -euo pipefail; umask 022
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset BASH_ENV ENV CDPATH CURL_HOME

OPT=/opt/hostside; STAGE=/opt/hostside.stage; ETC=/etc/hostside; DB=/private/var/db/hostside; LOGS=/private/var/log/hostside
IMAGES=$DB/runner/images; STEP_LOG=""   # a new one each run, as on Linux; they stay, --purge included
CLI=/usr/local/bin/hostside; DAEMONS=/Library/LaunchDaemons; ACCOUNT=_hostside; ROLE='hostside broker'
RUNNER=dev.hostside.runner; BROKER=dev.hostside.broker
# The capability gateway: an account of its own, as on Linux. An install has one if this config is there (--starter writes it).
GATEWAY=dev.hostside.gateway; GW_ACCOUNT=_hostside-gateway; GW_ETC=/etc/hostside-gateway; HAS_GW=0
# The first uid of the guests, of their proxies and of their capability fronts, as on Linux. The three variables are for a Mac that runs other runners (tests).
VM_BASE=${HOSTSIDE_TEST_VM_UID_BASE:-900000}; PROXY_BASE=${HOSTSIDE_TEST_PROXY_UID_BASE:-910000}; CAP_BASE=${HOSTSIDE_TEST_CAP_UID_BASE:-920000}
SPAN=100; SLOTS=0   # of each range: the uids that are ours, the last one the image builder's; and the first ones, the runner's own (config_bases)
TRIED=27.3   # as TRIED_ON in crates/runner/src/macos.rs
KERNEL=vmlinux-6.18.62
KERNEL_URL=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261125-454a9e84e707-0/aarch64/$KERNEL
KERNEL_SHA=26e902eac6afa7ccb53ae42d1f27417751578618a5ccf6ee0ade3bb660ad0398

MODE=update; PURGE=0; YES=0; VERBOSE=0; WITHOUT=""; SET_WITHOUT=0
say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '4,11p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
while [ $# -gt 0 ]; do case $1 in
    --starter) MODE=starter ;; --uninstall) MODE=uninstall ;; --purge) PURGE=1 ;; --yes) YES=1 ;; --verbose) VERBOSE=1 ;;
    --without) [ "${2:-}" = rust ] || usage; WITHOUT=rust; SET_WITHOUT=1; shift ;; --with) [ "${2:-}" = rust ] || usage; SET_WITHOUT=1; shift ;;
    *) usage ;; esac; shift; done
[ $PURGE = 0 ] || [ $MODE = uninstall ] || usage
[ "$(uname -s)" = Darwin ] || die "this one is for a Mac"
[ "$(id -u)" = 0 ] || die "run it with sudo"

STAGED=0; DOWN=0; CONFIGS=0; LOGGING=0; TICK=""; RUNS=0
exec 3>&1 4>&2
at_end() {
    local rc=$?
    trap '' HUP INT TERM; set +e   # what follows is done to its end, whatever fails in it
    exec 1>&3 2>&4   # a step that fails ends here with its output still in the log
    tick_stop
    [ $DOWN = 0 ] || roll_back
    # A config that this run wrote goes with a run that failed, or --starter would refuse the next one.
    [ $CONFIGS = 0 ] || rm -f /etc/hostside/config.toml /etc/hostside/runner.toml /etc/hostside-gateway/config.toml
    [ $STAGED = 0 ] || rm -rf /opt/hostside.stage
    if [ $rc != 0 ] && [ $LOGGING = 1 ]; then
        [ $MODE != starter ] || [ $RUNS = 1 ] || printf '\nNothing of hostside runs. The accounts %s and %s, and %s, stay for another try; --uninstall --purge removes them.\n' $ACCOUNT $GW_ACCOUNT $DB >&2
        printf '\nThe run stopped. The last lines of its output:\n' >&2; tail -n 30 $STEP_LOG >&2
        printf 'The whole of it: %s\n' $STEP_LOG >&2
    fi
    exit $rc
}
trap at_end EXIT; trap 'exit 130' HUP INT TERM
# step TEXT CMD...: a line on the terminal, with dots as a sign of life; the command's output goes to the log.
tick_stop() {
    [ -n "$TICK" ] || return 0
    kill "$TICK" 2> /dev/null; wait "$TICK" 2> /dev/null
    TICK=""; printf '\n'
}
step() {
    local text=$1; shift
    if [ $VERBOSE = 1 ]; then say "== $text"; "$@"; return; fi
    printf '%s ' "$text"; printf '\n== %s\n' "$text" >> $STEP_LOG
    (trap - EXIT HUP INT TERM; while kill -0 $$ 2> /dev/null; do sleep 3 > /dev/null 2>&1 3>&- 4>&-; printf .; done) &
    TICK=$!
    "$@" >> $STEP_LOG 2>&1
    tick_stop || true
}

# --- what is there ---
sha() { /usr/bin/shasum -a 256 "$1" | cut -d' ' -f1; }
# Every directory above a path of ours must be root's, and nobody else may write in it: /opt and /usr/local are where others put things.
only_roots() {
    local p=$1
    while :; do
        if [ -L "$p" ] && [ "$(stat -f %u "$p")" != 0 ]; then die "$p is a link that is not root's"; fi
        if [ -e "$p" ]; then
            [ "$(stat -L -f %u "$p")" = 0 ] || die "$p belongs to $(stat -L -f %Su "$p"), not root: what runs as root cannot live under it"
            [ $((0$(stat -L -f %Lp "$p") & 022)) = 0 ] || die "$p can be written by others (mode $(stat -L -f %Lp "$p")): what runs as root cannot live under it"
        fi
        [ "$p" != / ] || break
        p=$(dirname "$p")
    done
}
# The guests' and proxies' Seatbelt profiles list the system calls that one version makes, so another major version is refused until it was tried.
macos_was_tried() {
    local v major=${TRIED%%.*}; v=$(sw_vers -productVersion)
    [ "${v%%.*}" = "$major" ] || die "this is macOS $v, and this release runs on macOS $major alone: what confines a sandbox was made for that version, and has not been tried on yours. Nothing was changed"
    case $v in $TRIED | $TRIED.*) ;; *) say "note: this is macOS $v, and this release was tried on $TRIED alone: a sandbox may not start here, or may end" ;; esac
}
# What is replaced and deleted there is an install of ours: it comes and goes whole, so these two files are in every one.
opt_is_ours() {
    [ ! -e $OPT ] || { [ -f $OPT/VERSION ] && [ -f $OPT/bin/hostsided ]; } || die "$OPT is there and is no whole install of hostside: move it away first; nothing was changed"
}
loaded() { launchctl print "system/$1" > /dev/null 2>&1; }
# The processes under the uids that sandboxes run as.
guests() { ps -axo uid=,stat= | awk -v a="$VM_BASE" -v b="$PROXY_BASE" -v c="$CAP_BASE" -v s=$SPAN '$2 !~ /^Z/ && (($1 >= a && $1 < a + s) || ($1 >= b && $1 < b + s) || ($1 >= c && $1 < c + s)) { n++ } END { print n + 0 }'; }
# Every runner of this Mac locks its uids in one file, a byte a uid (crates/runner/src/uids_lock.rs). uids_held FIRST COUNT: which of
# these are held, first-last, or nothing. It asks and takes nothing. Without an answer it says nothing: the runner refuses for itself.
UIDS_LOCK=/private/var/run/host-uids.lock
uids_held() {
    /usr/bin/perl -e 'use Fcntl; open(my $f, "<", $ARGV[0]) or exit; my $l = pack("q q i s s", $ARGV[1], $ARGV[2], 0, F_WRLCK, 0);
        fcntl($f, F_GETLK, $l) or exit; my ($at, $n, $pid, $type) = unpack("q q i s s", $l);
        printf("%d-%d\n", $at, $at + $n - 1) if $type != F_UNLCK' $UIDS_LOCK "$1" "$2" 2> /dev/null || true
}
all_held() { { uids_held $((VM_BASE + $1)) $((SPAN - $1)); uids_held $((PROXY_BASE + $1)) $((SPAN - $1)); [ $HAS_GW = 0 ] || uids_held $((CAP_BASE + $1)) $((SPAN - $1)); } | paste -sd, -; }   # SKIP: how many of the first ones
# Is it our own runner that has the file open? By its pid from launchd.
ours_holds() {
    local pid
    pid=$({ launchctl print system/$RUNNER 2> /dev/null || true; } | awk '$1 == "pid" { print $3; exit }')
    [ -n "$pid" ] && { /usr/sbin/lsof -t $UIDS_LOCK 2> /dev/null || true; } | grep -qx "$pid"
}
# with_builders_uids CMD...: runs it with the lock on the two uids of the image's builder, as a runner would hold them. CMD does not get the lock.
with_builders_uids() {
    /usr/bin/perl -e 'use Fcntl; my ($path, $a, $b) = splice(@ARGV, 0, 3);
        sysopen(my $f, $path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600) or die "$path: $!\n";
        for ($a, $b) { fcntl($f, F_SETLK, pack("q q i s s", $_, 1, 0, F_WRLCK, 0)) or die "another runner holds uid $_ ($path)\n" }
        my $rc = system { $ARGV[0] } @ARGV; exit($rc == 0 ? 0 : ($rc >> 8) || 1)' $UIDS_LOCK $((VM_BASE + SPAN - 1)) $((PROXY_BASE + SPAN - 1)) "$@"
}
HELD="another runner on this Mac holds uids that this one's sandboxes would have ($UIDS_LOCK)"
config_bases() { # an install keeps the ranges its config names
    [ -f $ETC/runner.toml ] || return 0
    local v
    v=$(sed -n 's/^vm_uid_base = \([0-9]*\).*/\1/p' $ETC/runner.toml); VM_BASE=${v:-$VM_BASE}
    v=$(sed -n 's/^proxy_uid_base = \([0-9]*\).*/\1/p' $ETC/runner.toml); PROXY_BASE=${v:-$PROXY_BASE}
    v=$(sed -n 's/^cap_uid_base = \([0-9]*\).*/\1/p' $ETC/runner.toml); CAP_BASE=${v:-$CAP_BASE}
    v=$(sed -n 's/^slots = \([0-9]*\).*/\1/p' $ETC/runner.toml); SLOTS=${v:-0}
    if [ "$SLOTS" -ge $SPAN ]; then SPAN=$((SLOTS + 1)); fi
}
# How many clients a config names. Any other way to write one than a table [clients.NAME] (or below it) counts as one more.
clients_named() {
    awk '/^[ \t]*\[?[ \t]*["\047]?clients["\047]?[ \t]*[].={]/ {
        if (match($0, /^\[clients\.[A-Za-z0-9_-]+[].]/)) k = substr($0, 10, RLENGTH - 10); else k = "line " NR
        if (!(k in seen)) { seen[k] = 1; n++ } } END { print n + 0 }' "$1"
}
has() { dscl . -read "/$1/$ACCOUNT" > /dev/null 2>&1; }   # Users or Groups
# One value of the account's record, or nothing: dscl says "No such key" and calls that a success.
value_of() { { dscl . -read "/$1/$ACCOUNT" "$2" 2> /dev/null || true; } | { grep -v '^No such key' || true; } | tr '\n' ' ' | sed 's/^[^ ]*: *//; s/ *$//'; }
# Whose is it? none; ours, by the mark that is made with the record itself; before, what this script made before it had
# the mark: every value of ours, the broker's state is that uid's and gid's, and its config is that group's; or foreign, which nothing here uses, changes or deletes.
MARK="Made by the hostside installer"
whose() { # Users or Groups
    local id
    has "$1" || { echo none; return; }
    [ "$(value_of "$1" Comment)" != "$MARK" ] || { echo ours; return; }
    id=$(value_of "$1" PrimaryGroupID)
    if [ -d $DB/broker ] && [ -f $ETC/config.toml ] && [ "$(stat -f '%u %g' $DB/broker) $(stat -f '%u %g' $ETC/config.toml)" = "$id $id 0 $id" ] && [ "$(value_of "$1" RealName)" = 'hostside broker' ] && [ "$(value_of "$1" Password)" = '*' ] \
        && { [ "$1" = Groups ] || [ "$(value_of Users UniqueID) $(value_of Users UserShell) $(value_of Users NFSHomeDirectory) $(value_of Users IsHidden)" = "$id /usr/bin/false /var/empty 1" ]; }
    then echo before; else echo foreign; fi
}
no_foreign_account() {
    local k
    for k in Users Groups; do
        [ "$(whose $k)" != foreign ] || die "this Mac has an account or group $ACCOUNT that this installer did not make (dscl . -read /$k/$ACCOUNT). A service of hostside would run as it, so nothing was changed. If it is left from an earlier try of hostside, remove it by hand and run this again: sudo dscl . -delete /$k/$ACCOUNT"
    done
}
workspaces() { [ ! -d $DB/runner/vms ] || find $DB/runner/vms -name work.ext4; }
answers() { sudo -u "$2" /usr/bin/curl -s -o /dev/null --max-time 5 --unix-socket "$1" http://hostside/v1/status; }   # SOCKET USER

# Does the gateway answer at all? It closes the connection of a uid it has no sandbox for, unread, and that is an answer.
gateway_listens() {
    local rc=0
    /usr/bin/curl -s -o /dev/null --max-time 5 --unix-socket $DB/run/gateway/front.sock http://hostside/ || rc=$?
    [ $rc != 7 ] && [ $rc != 28 ]
}

# --- stop and start ---
stop_one() {
    loaded "$1" || return 0
    launchctl bootout "system/$1" 2> /dev/null || true
    local n=0
    while loaded "$1"; do n=$((n + 1)); [ $n -lt 600 ] || die "$1 did not stop in a minute"; sleep 0.1; done
}
stop_both() {
    stop_one $BROKER; stop_one $RUNNER; stop_one $GATEWAY
    local n=0
    while [ "$(guests)" != 0 ]; do n=$((n + 1)); [ $n -lt 300 ] || die "processes of sandboxes still run under uids $VM_BASE, $PROXY_BASE and $CAP_BASE onward"; sleep 0.1; done
}
# An update's: the old runner lets go of its uids as it ends. If they stay held, the holder is another one, which is left alone.
stop_and_free() {
    local n=0 held
    stop_both
    while held=$(all_held 0); [ -n "$held" ]; do n=$((n + 1)); [ $n -lt 30 ] || die "$HELD: $held"; sleep 0.1; done
}
start_gateway() {
    local n=0
    (cd / && sudo -u $GW_ACCOUNT $OPT/bin/hostside-gateway --check-config $GW_ETC/config.toml) || return 1
    launchctl enable system/$GATEWAY || return 1
    loaded $GATEWAY || launchctl bootstrap system $DAEMONS/$GATEWAY.plist || return 1
    until gateway_listens; do n=$((n + 1)); [ $n -lt 100 ] || { tail -n 5 $LOGS/gateway.log >&2; die "the capability gateway did not answer in 20 s"; }; sleep 0.2; done
}
start_both() { # USER
    local s n=0
    # It also runs as a condition (roll_back), where set -e does nothing: each command says itself that it failed.
    $OPT/bin/hostside-runner --check-config $ETC/runner.toml || return 1
    # As the account it runs as: what that one cannot read stops here.
    (cd / && sudo -u $ACCOUNT $OPT/bin/hostsided --check-config $ETC/config.toml) || return 1
    # The gateway first, as on Linux. launchd itself knows no order: at the Mac's start a runner that is first tries again until the gateway is there.
    [ ! -f $DAEMONS/$GATEWAY.plist ] || start_gateway || return 1
    for s in $RUNNER $BROKER; do
        launchctl enable "system/$s" || return 1
        loaded "$s" || launchctl bootstrap system "$DAEMONS/$s.plist" || return 1
    done
    # The runner answers once it has read the whole image. Both sockets are asked, not looked at.
    until answers $DB/run/runner/api.sock $ACCOUNT && answers "$DB/run/clients/$1/api.sock" "$1"; do
        n=$((n + 1)); [ $n -lt 300 ] || { tail -n 5 $LOGS/runner.log $LOGS/broker.log >&2; die "hostside did not answer in a minute"; }; sleep 0.2
    done
}

# --- the parts ---
make_account() {
    local id n=0 k
    no_foreign_account
    for k in Users Groups; do [ "$(whose $k)" != before ] || dscl . -create /$k/$ACCOUNT Comment "$MARK"; done
    # IsHidden is written last: with it the account is whole. One that a cut run left is completed, under its number.
    [ "$(value_of Users IsHidden)" != 1 ] || ! has Groups || return 0
    id=$(value_of Users UniqueID); [ -n "$id" ] || id=$(value_of Groups PrimaryGroupID)
    if [ -z "$id" ]; then
        # Free both as a user and as a group. Apple gives itself ever more of the numbers from 300 up (macOS 15 took 301 to 304).
        id=450
        while [ $id -lt 500 ] && [ -n "$(taken $id 1)" ]; do id=$((id + 1)); done
    fi
    [ "$id" -ge 450 ] && [ "$id" -lt 500 ] || die "no free number for the account $ACCOUNT between 450 and 499 (or it has another: $id)"
    dscl . -create /Groups/$ACCOUNT Comment "$MARK"; dscl . -create /Groups/$ACCOUNT PrimaryGroupID "$id"; dscl . -create /Groups/$ACCOUNT Password '*'
    dscl . -create /Groups/$ACCOUNT RealName "$ROLE"
    dscl . -create /Users/$ACCOUNT Comment "$MARK"; dscl . -create /Users/$ACCOUNT UniqueID "$id"; dscl . -create /Users/$ACCOUNT PrimaryGroupID "$id"
    dscl . -create /Users/$ACCOUNT UserShell /usr/bin/false; dscl . -create /Users/$ACCOUNT NFSHomeDirectory /var/empty
    dscl . -create /Users/$ACCOUNT RealName "$ROLE"; dscl . -create /Users/$ACCOUNT Password '*'; dscl . -create /Users/$ACCOUNT IsHidden 1
    dscacheutil -flushcache
    until id $ACCOUNT > /dev/null 2>&1; do n=$((n + 1)); [ $n -lt 50 ] || die "the account $ACCOUNT was made and is not seen"; sleep 0.1; done
}
# as_gateway CMD...: a function that asks about, or makes, $ACCOUNT, for the gateway's.
as_gateway() { local ACCOUNT=$GW_ACCOUNT ROLE='hostside gateway'; "$@"; }
make_accounts() { make_account; [ $HAS_GW = 0 ] || as_gateway make_account; }
# The accounts and groups, of this Mac and of a directory it is bound to, that have one of COUNT numbers from FIRST on.
taken() { # FIRST COUNT
    { dscl /Search -list /Users UniqueID; dscl /Search -list /Groups PrimaryGroupID; } | awk -v a="$1" -v n="$2" '$NF >= a && $NF < a + n { print $1 " (" $NF ")" }' | paste -sd, -
}
make_dirs() {
    local f
    install -d -o root -g wheel -m 755 $DB $DB/run $LOGS
    install -d -o root -g $ACCOUNT -m 750 $ETC   # for root and the broker, as on Linux
    [ ! -f $ETC/runner.toml ] || chmod 600 $ETC/runner.toml
    install -d -o root -g wheel -m 700 $DB/runner $IMAGES
    install -d -o $ACCOUNT -g $ACCOUNT -m 700 $DB/broker
    # A backup would copy the whole disk of every sandbox, each time.
    tmutil addexclusion $DB
    for f in runner broker; do [ -f $LOGS/$f.log ] || install -o root -g wheel -m 600 /dev/null $LOGS/$f.log; done
    chown $ACCOUNT $LOGS/broker.log
    if [ $HAS_GW = 1 ]; then
        # As on Linux. The keys are that account's alone: whoever puts one there gives it to it, and nothing here reads one.
        install -d -o root -g $GW_ACCOUNT -m 750 $GW_ETC $GW_ETC/conf.d
        [ ! -f $GW_ETC/config.toml ] || { chown root:$GW_ACCOUNT $GW_ETC/config.toml; chmod 640 $GW_ETC/config.toml; }
        install -d -o $GW_ACCOUNT -g $GW_ACCOUNT -m 700 $GW_ETC/keys $DB/gateway
        install -d -o $GW_ACCOUNT -g $GW_ACCOUNT -m 755 $DB/run/gateway
        [ -f $LOGS/gateway.log ] || install -o $GW_ACCOUNT -g wheel -m 600 /dev/null $LOGS/gateway.log
    fi
    # Where launchd makes that person's socket (write_plists): apart from runner and gateway, which are names a person may have.
    install -d -o root -g wheel -m 755 $DB/run/clients "$DB/run/clients/$PERSON"
}
# ~/.hostside/api.sock, made as that person: root follows no name in somebody's home.
make_link() {
    local to=$DB/run/clients/$PERSON/api.sock rc=0
    sudo -u "$PERSON" -H /bin/sh -c '
        d=$HOME/.hostside; [ -d "$d" ] || mkdir -m 700 "$d" || exit 1
        if [ "$(readlink "$d/api.sock")" = "$1" ]; then exit 0; fi
        if [ -e "$d/api.sock" ] || [ -L "$d/api.sock" ]; then exit 3; fi
        ln -s "$1" "$d/api.sock"' sh "$to" || rc=$?
    case $rc in
        0) ;;
        3) say "note: ~/.hostside/api.sock is there already and leads elsewhere: left alone. Use: export HOSTSIDE_SOCK=$to" ;;
        *) say "note: ~/.hostside/api.sock could not be made. Use: export HOSTSIDE_SOCK=$to" ;;
    esac
}
plist() { # LABEL USER LOG UMASK FILES MORE_ENVIRONMENT MORE_KEYS PROGRAM...
    local label=$1 user=$2 log=$3 umask=$4 files=$5 env=$6 keys=$7 words=""
    shift 7; while [ $# -gt 0 ]; do words="$words<string>$1</string>"; shift; done
    cat <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>UserName</key><string>$user</string>
  <key>ProgramArguments</key><array>$words</array>
  <key>EnvironmentVariables</key><dict><key>RUST_LOG</key><string>info</string>$env</dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>ExitTimeOut</key><integer>45</integer>
  <key>Umask</key><integer>$umask</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>$files</integer></dict>
  <key>HardResourceLimits</key><dict><key>NumberOfFiles</key><integer>$files</integer></dict>
  <key>StandardErrorPath</key><string>$log</string>$keys
</dict></plist>
P
}
write_plists() {
    # ProcessType: without it launchd slows a daemon's CPU and disk, and a guest is the runner's child.
    plist $RUNNER root $LOGS/runner.log 63 65536 "" "" $OPT/bin/hostside-runner --config $ETC/runner.toml > $STAGE/runner.plist
    # The person's socket is launchd's: theirs alone (0600), root's as their client sees it, and there while the broker restarts.
    plist $BROKER $ACCOUNT $LOGS/broker.log 63 65536 "" "
  <key>Sockets</key><dict><key>$PERSON</key><dict>
    <key>SockPathName</key><string>$DB/run/clients/$PERSON/api.sock</string>
    <key>SockPathOwner</key><integer>$(id -u "$PERSON")</integer><key>SockPathMode</key><integer>384</integer></dict></dict>" $OPT/bin/hostsided --config $ETC/config.toml > $STAGE/broker.plist
    plutil -lint -s $STAGE/runner.plist $STAGE/broker.plist
    install -o root -g wheel -m 644 $STAGE/runner.plist $DAEMONS/$RUNNER.plist
    install -o root -g wheel -m 644 $STAGE/broker.plist $DAEMONS/$BROKER.plist
    if [ $HAS_GW = 1 ]; then
        # deploy/hostside-gateway.service's UMask, LimitNOFILE and MemoryMax: past its limit the kernel kills it (taskpolicy becomes the
        # program), and launchd starts it again. The rest of that file is the profile it shuts itself in (docs/cap.md, "On a Mac").
        plist $GATEWAY $GW_ACCOUNT $LOGS/gateway.log 7 16384 "" "" /usr/sbin/taskpolicy -m 256 $OPT/bin/hostside-gateway --config $GW_ETC/config.toml > $STAGE/gateway.plist
        plutil -lint -s $STAGE/gateway.plist
        install -o root -g wheel -m 644 $STAGE/gateway.plist $DAEMONS/$GATEWAY.plist
    fi
}
# Sized and checked aside, before anything slow; put in place at the end (place_configs).
draft_configs() {
    local free
    free=$(($(df -k /private/var/db | awk 'NR == 2 { print $4 }') * 1024))
    . $STAGE/new/share/starter.sh
    STARTER_VM_UID_BASE=$VM_BASE; STARTER_PROXY_UID_BASE=$PROXY_BASE; STARTER_CAP_UID_BASE=$CAP_BASE
    SIZED=$(starter_sizing $(($(sysctl -n hw.memsize) / 1048576)) "$(sysctl -n hw.ncpu)" "$free") \
        && starter_runner_config $KERNEL sandbox-base.ext4 $(($(sysctl -n hw.memsize) / 1048576)) "$(sysctl -n hw.ncpu)" "$free" gateway > $STAGE/runner.raw \
        || die "too little free disk or memory (about 8 GiB of disk and 2 GiB of memory are the least)"
    sed -e "s|/run/hostside-runner/|$DB/run/runner/|; s|uid = \"hostside\"|uid = \"$ACCOUNT\"|; s|/var/lib/hostside-runner|$DB/runner|; s|/opt/hostside-runner/|$OPT/bin/|; /^firecracker = /d; s|^jailer = .*|vm_helper = \"$OPT/bin/hostside-vm\"|
        s|^cap_service_uid = .*|cap_service_uid = \"$GW_ACCOUNT\"\\
cap_uid_base = $CAP_BASE\\
cap_front_sock = \"$DB/run/gateway/front.sock\"\\
cap_register_sock = \"$DB/run/gateway/register.sock\"|" $STAGE/runner.raw > $STAGE/runner.toml
    starter_gateway_config | sed -e "s|/run/hostside-gateway/|$DB/run/gateway/|; s|/var/lib/hostside-gateway/|$DB/gateway/|" > $STAGE/gateway.toml
    starter_broker_config "$PERSON" | sed -e "s|/run/hostside-runner/|$DB/run/runner/|; s|/var/lib/hostside/|$DB/broker/|; s|listen = { uid|listen = { path = \"$DB/run/clients/$PERSON/api.sock\", uid|" > $STAGE/config.toml
    $STAGE/new/bin/hostsided --check-config $STAGE/config.toml
}
place_configs() {
    CONFIGS=1
    install -o root -g wheel -m 600 $STAGE/runner.toml $ETC/runner.toml   # the runner is root, and the broker has no use for it
    install -o root -g $ACCOUNT -m 640 $STAGE/config.toml $ETC/config.toml
    install -o root -g $GW_ACCOUNT -m 640 $STAGE/gateway.toml $GW_ETC/config.toml
}
get_kernel() {
    if [ -f $IMAGES/$KERNEL ] && [ "$(sha $IMAGES/$KERNEL)" = $KERNEL_SHA ]; then return 0; fi
    curl --proto '=https' -fsSL --retry 3 --connect-timeout 20 --speed-limit 1000 --speed-time 60 -o $STAGE/kernel $KERNEL_URL
    [ "$(sha $STAGE/kernel)" = $KERNEL_SHA ] || die "the kernel from $KERNEL_URL is not the one expected (SHA-256)"
    install -o root -g wheel -m 444 $STAGE/kernel $IMAGES/$KERNEL
}
# What the image is made of: its recipe, the guest's programs, and the choice of Rust. The same key, the same image.
image_key() { { (cd $STAGE/new/image && find . -type f | sort | xargs shasum -a 256); echo "without=$WITHOUT"; } | shasum -a 256 | cut -d' ' -f1; }
build_image() {
    install -d -o root -g wheel -m 755 $STAGE/cache
    cp $IMAGES/$KERNEL $STAGE/cache/vmlinux   # where the builder guest's uid can read it
    export BIN=$STAGE/new/bin KERNEL=$STAGE/cache/vmlinux CACHE=$STAGE/cache WITHOUT \
        WORK=$STAGE/vm UID_VM=$((VM_BASE + SPAN - 1)) UID_PROXY=$((PROXY_BASE + SPAN - 1))
    with_builders_uids $STAGE/new/image/build-image.sh $STAGE/image.ext4
}
stage() { # OWNER: who besides root may own the download
    local from bad
    from=$(cd "$(dirname "$0")" && pwd -P); [ -f "$from/VERSION" ] || from=$(dirname "$from")   # this file is there twice
    [ -f "$from/VERSION" ] && [ -f "$from/SHA256SUMS" ] || die "run it from an unpacked download"
    # Whoever can write the download decides what root runs: you or root, nobody else.
    bad=$(find "$from" \( ! -user root ! -user "$1" -o -perm +022 \) ! -type l -print | head -n 1)
    [ -z "$bad" ] || die "$bad belongs to someone else, or others can write it: unpack the download in a directory of your own"
    # What a browser fetched is marked, and macOS kills a marked program that no paid Apple account signed. Taking the mark off is that person's to do.
    [ -z "$(xattr -r "$from" 2> /dev/null | grep com.apple.quarantine | head -n 1)" ] \
        || die "a browser fetched this, and macOS will not run its programs. Fetch it with curl, or, if you trust it: xattr -dr com.apple.quarantine '$from'"
    mkdir -m 755 $STAGE 2> /dev/null || die "$STAGE is there: another run is at work, or one was cut off. If none is: sudo rm -r $STAGE"
    STAGED=1
    cp -R "$from" $STAGE/new; chown -R root:wheel $STAGE/new; chmod -R go-w $STAGE/new
    # From here on only the copy is used. Whole, and as packed: a cut download stops here. It is no proof of who made it.
    [ -z "$(find $STAGE/new ! -type f ! -type d -print | head -n 1)" ] || die "the download holds something that is not a file"
    (cd $STAGE/new && shasum -a 256 --quiet -c SHA256SUMS) || die "the download is not whole: fetch it again"
    [ "$(cd $STAGE/new && find . -type f ! -name SHA256SUMS | wc -l)" -eq "$(wc -l < $STAGE/new/SHA256SUMS)" ] || die "the download holds files that its list does not name"
}
# Before the services stop: what a failure from there on needs (roll_back).
keep_old() {
    local f
    for f in gateway runner broker; do [ ! -f $DAEMONS/dev.hostside.$f.plist ] || cp -p $DAEMONS/dev.hostside.$f.plist $STAGE/old.$f.plist; done
}
swap_in() {
    [ ! -d $OPT ] || mv $OPT $STAGE/old
    mv $STAGE/new $OPT
    if [ -f $STAGE/image.ext4 ]; then
        # The key goes first and comes last: an image without one is built again.
        [ -f $IMAGES/sandbox-base.ext4 ] || rm -f /private/var/db/hostside/runner/images/key
        [ ! -f $IMAGES/key ] || mv $IMAGES/key $STAGE/old.key
        [ ! -f $IMAGES/sandbox-base.ext4 ] || mv $IMAGES/sandbox-base.ext4 $STAGE/old.ext4
        mv $STAGE/image.ext4 $IMAGES/sandbox-base.ext4; printf '%s %s\n' "$KEY" "$WITHOUT" > $IMAGES/key
    fi
}
# Each part is put back for itself, however far the run got; set -e is off here. A new image where none was stays, with its key:
# it is whole, and the next try need not build it.
roll_back() {
    local f had=0
    printf '\nPutting back what was there before.\n' >&2
    if [ -d $STAGE/new ] && [ -d $OPT ]; then   # nothing was swapped yet: what was stopped starts again, whoever else runs what
        if (start_both "$PERSON") > /dev/null; then printf 'The version before runs again.\n' >&2; else printf 'The version before did NOT start: see %s\n' $LOGS >&2; fi
        return
    fi
    if ! (stop_both); then
        STAGED=0 CONFIGS=0 RUNS=1   # they run on, and their configs with them
        printf 'What runs could not be stopped, so nothing was put back: what was there before is in %s (old, old.*).\n' $STAGE >&2
        return
    fi
    if [ -d $STAGE/old ]; then rm -rf /opt/hostside; mv $STAGE/old $OPT; had=1; fi
    if [ -f $STAGE/old.ext4 ]; then rm -f /private/var/db/hostside/runner/images/key; mv -f $STAGE/old.ext4 $IMAGES/sandbox-base.ext4; fi
    [ ! -f $STAGE/old.key ] || mv -f $STAGE/old.key $IMAGES/key
    if [ $had = 1 ]; then
        rm -f /Library/LaunchDaemons/dev.hostside.runner.plist /Library/LaunchDaemons/dev.hostside.broker.plist /Library/LaunchDaemons/dev.hostside.gateway.plist
        for f in gateway runner broker; do [ ! -f $STAGE/old.$f.plist ] || install -o root -g wheel -m 644 $STAGE/old.$f.plist $DAEMONS/dev.hostside.$f.plist; done
        if (start_both "$PERSON") > /dev/null; then printf 'The version before runs again.\n' >&2; else printf 'The version before is back and did NOT start: see %s\n' $LOGS >&2; fi
    else
        rm -rf /opt/hostside
        rm -f /Library/LaunchDaemons/dev.hostside.runner.plist /Library/LaunchDaemons/dev.hostside.broker.plist /Library/LaunchDaemons/dev.hostside.gateway.plist
        printf 'No version was installed before: the programs and services are gone again.\n' >&2
    fi
}
link_cli() {
    [ -d /usr/local/bin ] || install -d -o root -g wheel -m 755 /usr/local/bin
    if [ "$(readlink $CLI)" = $OPT/bin/hostside ]; then return 0; fi
    if [ -e $CLI ] || [ -L $CLI ]; then say "note: $CLI is another program's: left alone. This one is $OPT/bin/hostside"; return 0; fi
    ln -s $OPT/bin/hostside $CLI
}

# --- what it does ---
install_or_update() {
    local d held own=0 heading="Installed over a kept configuration, and started"
    [ "$(uname -m)" = arm64 ] || die "a Mac with Apple silicon is needed"
    [ "$(sysctl -n kern.hv_support)" = 1 ] || die "this Mac does not run virtual machines (kern.hv_support)"
    macos_was_tried
    [ $MODE != starter ] && [ ! -f $GW_ETC/config.toml ] || HAS_GW=1
    for d in $OPT $ETC $GW_ETC $DB $LOGS $DAEMONS; do only_roots $d; done
    # Before anything is touched. The first ones are our own runner's, if it has them: it lets go as it ends (stop_and_free).
    if ours_holds; then own=$SLOTS; fi
    held=$(all_held $own); [ -z "$held" ] || die "$HELD: $held. Stop that one first; nothing was changed"
    no_foreign_account; [ $HAS_GW = 0 ] || as_gateway no_foreign_account; opt_is_ours
    if [ $MODE = starter ]; then
        for d in $ETC/config.toml $ETC/runner.toml $GW_ETC/config.toml; do [ ! -e $d ] || die "--starter: $d is there, and --starter never edits a config: run install.sh without --starter"; done
        for d in $VM_BASE $PROXY_BASE $CAP_BASE; do d=$(taken $d $SPAN); [ -z "$d" ] || die "--starter: an id that a sandbox would run as is a user's or a group's of this Mac: $d"; done
        [ "$(guests)" = 0 ] || die "processes already run under uids from $VM_BASE, $PROXY_BASE or $CAP_BASE on, which sandboxes would have"
        stage "$PERSON"
    else
        [ -f $ETC/config.toml ] && [ -f $ETC/runner.toml ] || die "no config in $ETC: install with --starter, which writes one"
        has Users && has Groups || die "the account or the group $ACCOUNT is gone"
        [ $HAS_GW = 1 ] || [ ! -f $DAEMONS/$GATEWAY.plist ] || die "the gateway's service is there and its config, $GW_ETC/config.toml, is gone: put it back; nothing was changed. To go on without a gateway, take the cap_ lines out of $ETC/runner.toml, then: sudo launchctl bootout system/$GATEWAY; sudo rm $DAEMONS/$GATEWAY.plist"
        # launchd is given one client's socket (write_plists): of a config with more, the others would lose theirs.
        [ "$(clients_named $ETC/config.toml)" = 1 ] || die "$ETC/config.toml is not of one client in a [clients.NAME] table, and this installer updates no other; nothing was changed"
        [ "$(guests)" = 0 ] || [ $YES = 1 ] || die "sandboxes are running, and an update ends them (kept workspaces stay): stop them first, or add --yes"
        stage "${SUDO_USER:-root}"
        PERSON=$(sed -n 's/^\[clients\.\([A-Za-z0-9_-]*\)\]$/\1/p' $ETC/config.toml | head -n 1)
        [ -n "$PERSON" ] || die "no client in $ETC/config.toml"
    fi
    if [ $VERBOSE = 0 ]; then STEP_LOG=$(mktemp /private/var/log/hostside-install.XXXXXXXXXX); LOGGING=1; say "Full output: $STEP_LOG (root only; --verbose shows it here)."; fi
    if [ $SET_WITHOUT = 0 ] && [ -f $IMAGES/key ]; then WITHOUT=$(cut -d' ' -f2 $IMAGES/key); fi
    KEY=$(image_key)
    step "Making the accounts that the broker and the gateway run as." make_accounts
    [ $MODE != starter ] || step "Writing the config, and checking it." draft_configs
    make_dirs
    step "Fetching the guest's kernel." get_kernel
    # Before anything is stopped: an update that cannot build its image changes nothing.
    if [ ! -f $IMAGES/sandbox-base.ext4 ] || [ "$(cut -d' ' -f1 $IMAGES/key 2> /dev/null)" != "$KEY" ]; then
        step "Building the guest image, in a guest of its own (a minute or two; about 500 MB to fetch)." build_image
    fi
    keep_old; DOWN=1
    step "Stopping what runs." stop_and_free
    [ $MODE != starter ] || place_configs
    [ ! -d $OPT ] || heading="Upgraded an existing install, and started"
    swap_in; write_plists; sync
    step "Starting the services; the runner first reads the whole guest image, as at every start." start_both "$PERSON"
    DOWN=0 CONFIGS=0 LOGGING=0   # one command, so that no signal falls between
    link_cli; make_link
    say ""
    if [ $MODE != starter ]; then say "$heading hostside $(cut -d' ' -f1 $OPT/VERSION) for user $PERSON. Your config was not changed."; return 0; fi
    cat << EOF
Installed hostside $(cut -d' ' -f1 $OPT/VERSION) and started it for user $PERSON. It starts with the Mac.
  sandboxes at once: $(starter_value slots "$SIZED") of 512 MiB     guest disks: $(starter_value disks_gib "$SIZED") GiB in all
  network in a sandbox: none, unless you name a host: hostside new --allow api.example.com
  keys: list a service in ~/.config/hostside/capabilities.toml, and its key stays out of
  the sandbox (docs/capabilities-file.md)
  $PERSON may open any host and change a running sandbox: do not hand this
  socket to an agent that takes instructions from strangers.
Written (yours; never replaced):
  $ETC/config.toml  $ETC/runner.toml  $GW_ETC/config.toml
Try:    box=\$(hostside new) && hostside run "\$box" -- uname -a
Remove: sudo ./scripts/install.sh --uninstall --purge   (deletes these files and every workspace)
EOF
}
# What --purge deletes and --uninstall keeps, a line each.
kept_things() {
    local p
    [ ! -e $GW_ETC ] || echo "$GW_ETC   (its config, and $(find $GW_ETC/keys -type f 2> /dev/null | wc -l | tr -d ' ') files in keys/)"
    for p in $ETC $LOGS; do [ ! -e $p ] || echo "$p"; done
    [ ! -d $DB ] || echo "$DB   ($(workspaces | wc -l | tr -d ' ') workspaces, $(du -sh $DB | cut -f1 | tr -d ' '))"
    printf '%s\n' "$RECORDS" | awk '$3 == "ours" { print ($1 == "Users" ? "user: " : "group: ") $2 }'
}
# Each account and group that an install has: Users or Groups, its name, whose it is.
records() { local k; for k in Users Groups; do echo "$k $ACCOUNT $(whose $k)"; echo "$k $GW_ACCOUNT $(as_gateway whose $k)"; done; }
uninstall() {
    local u p k a word="" RECORDS   # whose the account is: asked first, for what is deleted below is part of the answer
    opt_is_ours
    RECORDS=$(records)
    [ -d $OPT ] || [ -n "$(kept_things)" ] || loaded $RUNNER || loaded $BROKER || loaded $GATEWAY || { say "hostside is not installed."; return 0; }
    if [ $PURGE = 1 ] && [ $YES = 0 ]; then
        say "The following will be permanently deleted:"; { [ ! -d $OPT ] || echo $OPT; kept_things; } | sed 's/^/  /'
        printf "Type 'yes' to permanently delete everything listed above: "; read -r word || true
        [ "$word" = yes ] || { say "Aborted; nothing was deleted."; exit 1; }
    fi
    stop_both
    rm -f /Library/LaunchDaemons/dev.hostside.runner.plist /Library/LaunchDaemons/dev.hostside.broker.plist /Library/LaunchDaemons/dev.hostside.gateway.plist
    if [ "$(readlink $CLI)" = $OPT/bin/hostside ]; then rm -f /usr/local/bin/hostside; fi
    for p in $DB/run/clients/*/; do
        u=$(basename "$p"); id "$u" > /dev/null 2>&1 || continue
        sudo -u "$u" -H /bin/sh -c 'cd "$HOME/.hostside" 2> /dev/null || exit 0; [ "$(readlink api.sock)" != "$1" ] || rm -f ./api.sock; cd / && rmdir "$HOME/.hostside" 2> /dev/null || true' sh "$DB/run/clients/$u/api.sock" || true
    done
    rm -rf /opt/hostside /private/var/db/hostside/run /private/var/db/hostside/runner/images
    if [ $PURGE = 0 ]; then
        say "Removed the programs, the services and the guest image."
        say "Kept (re-run with --uninstall --purge to remove):"; kept_things | sed 's/^/  /'
        return 0
    fi
    rm -rf /private/var/db/hostside /etc/hostside /etc/hostside-gateway /private/var/log/hostside
    # Only what bears the mark. One without it, an earlier version's among them, is the administrator's to delete.
    while read -r k a p; do case $p in
        ours) dscl . -delete "/$k/$a" ;;
        before) say "Kept: /$k/$a. It looks like an earlier version's, but has no mark that says so. If it is: sudo dscl . -delete /$k/$a" ;;
        foreign) say "Kept: /$k/$a, which this installer did not make." ;;
    esac; done <<< "$RECORDS"
    say "Removed hostside, its config and every workspace."
}
config_bases
PERSON=${SUDO_USER:-}
if [ $MODE = uninstall ]; then uninstall; exit 0; fi
if [ $MODE = starter ]; then
    [ -n "$PERSON" ] && [ "$PERSON" != root ] || die "--starter: run it with sudo from your own user (SUDO_USER is unset or root): there is no user to give the socket to"
    case $PERSON in *[!A-Za-z0-9_-]*) die "--starter: the user name $PERSON cannot be a client name (letters, digits, _ and - only)" ;; esac
fi
install_or_update
