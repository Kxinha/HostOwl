#!/bin/sh
# HostOwl installer, https://github.com/Kxinha/HostOwl
#
#   curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh | sh
#
# Options go on the sh side of the pipe, for example
#   curl -fsSL .../install.sh | HOSTOWL_LANG=pt sh
#
#   HOSTOWL_DIR=/mnt/disk/logs   where the logs go (default /var/log/hostowl)
#   HOSTOWL_LANG=pt              language of the logs, en or pt (default from the system)
#   HOSTOWL_GROUP=adm            group that may read the logs without a password
#   HOSTOWL_MIRROR=gitlab        download from GitLab instead of GitHub
#   HOSTOWL_VERSION=1.0.0        that release instead of the newest
#   sh -s -- --uninstall         remove the program, keep the logs
#   sh -s -- --uninstall --purge remove the logs too
#
# It downloads one release file, checks its SHA256, asks for root once,
# installs python3, nftables and iproute2 only if they are missing, and starts
# the service. Running it again updates HostOwl and keeps settings and logs.
set -eu

GITHUB=https://github.com/Kxinha/HostOwl
GITLAB=https://gitlab.com/kxinha/HostOwl
LIB=/usr/local/lib/hostowl
BIN=/usr/local/bin/hostowl
CONF=/etc/hostowl.conf
UNIT=/etc/systemd/system/hostowl.service
SYSCTL=/etc/sysctl.d/90-hostowl.conf
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
export PATH

msg()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

fetch() {
    if have curl; then curl -fsSL --retry 2 -o "$2" "$1"
    elif have wget; then wget -qO "$2" "$1"
    else die "curl or wget is needed"; fi
}

# root for one command: already root, sudo or doas with a terminal, else a desktop dialog
as_root() {
    if [ "$(id -u)" -eq 0 ]; then "$@"
    elif have sudo && { sudo -n true 2>/dev/null || (: </dev/tty) 2>/dev/null; }; then sudo "$@"
    elif have doas && (: </dev/tty) 2>/dev/null; then doas "$@"
    elif have pkexec; then pkexec "$@"
    else die "this needs root: run it as root, or install sudo, doas or pkexec"; fi
}

download() {
    tmp=$1
    for mirror in ${HOSTOWL_MIRROR:-github gitlab}; do
        v=${HOSTOWL_VERSION:-}; v=${v#v}
        case $mirror in
            github) if [ -n "$v" ]; then url=$GITHUB/releases/download/v$v; else url=$GITHUB/releases/latest/download; fi ;;
            gitlab) if [ -n "$v" ]; then url=$GITLAB/-/releases/v$v/downloads; else url=$GITLAB/-/releases/permalink/latest/downloads; fi ;;
            *) die "HOSTOWL_MIRROR must be github or gitlab" ;;
        esac
        if fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS" && fetch "$url/hostowl.tar.gz" "$tmp/hostowl.tar.gz"; then
            (cd "$tmp" && grep ' hostowl.tar.gz$' SHA256SUMS | sha256sum -c - >/dev/null) ||
                die "the checksum of the download does not match, nothing was installed"
            (cd "$tmp" && gzip -dc hostowl.tar.gz | tar -xf -)
            return 0
        fi
        warn "could not download from $mirror"
    done
    die "download failed"
}

need_packages() {
    missing=
    have python3 || missing="python3"
    have nft || missing="$missing nftables"
    # busybox has a small ip without monitor, the real one is needed
    if ! have ip || ip -V 2>&1 | grep -qi busybox || ! ip -V >/dev/null 2>&1; then missing="$missing iproute2"; fi
    [ -n "$missing" ] || return 0
    msg "installing what is missing:$(printf ' %s' $missing)"
    if have pacman; then
        # shellcheck disable=SC2046
        pacman -S --needed --noconfirm $(echo "$missing" | sed 's/python3/python/') ||
            die "pacman could not install them. Update the system first (pacman -Syu) and try again"
    elif have apt-get; then
        apt-get update -qq || true
        # shellcheck disable=SC2086
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $missing >/dev/null
    elif have rpm-ostree && [ -e /run/ostree-booted ]; then
        die "on an immutable system install them first: rpm-ostree install$(echo " $missing" | sed 's/iproute2/iproute/') and reboot"
    elif have dnf || have yum; then
        # shellcheck disable=SC2046
        "$(have dnf && echo dnf || echo yum)" install -y -q $(echo "$missing" | sed 's/iproute2/iproute/') >/dev/null
    elif have zypper; then
        # shellcheck disable=SC2086
        zypper --non-interactive --quiet install --no-recommends $missing >/dev/null
    elif have apk; then
        # shellcheck disable=SC2086
        apk add --quiet $missing
    elif have xbps-install; then
        # shellcheck disable=SC2086
        xbps-install -Sy $missing
    else
        die "no known package manager here. Install these first and run it again: $missing"
    fi
    for c in python3 nft ip; do have $c || die "$c is still missing"; done
}

# the group that may read the logs: a private group of the person installing, else only root
reader_group() {
    if [ -n "${HOSTOWL_GROUP:-}" ]; then
        grep -q "^$HOSTOWL_GROUP:" /etc/group || die "the group $HOSTOWL_GROUP does not exist"
        echo "$HOSTOWL_GROUP"; return
    fi
    who=${SUDO_USER:-${DOAS_USER:-}}
    if [ -z "$who" ] && [ -n "${PKEXEC_UID:-}" ]; then who=$(id -nu "$PKEXEC_UID" 2>/dev/null || true); fi
    if [ -n "$who" ] && [ "$who" != root ] && [ "$(id -gn "$who" 2>/dev/null)" = "$who" ]; then echo "$who"; else echo root; fi
}

# the mount point of a folder, only when it is on an extra disk
mount_of() {
    python3 -I -c 'import os, sys
p = os.path.realpath(sys.argv[1])
while not os.path.ismount(p): p = os.path.dirname(p)
print(p if p.startswith(("/mnt/", "/media/", "/run/media/")) else "")' "$1"
}

get() { sed -n "s/^$1 *= *//p" "$CONF" 2>/dev/null | head -n 1; }

write_conf() {
    [ ! -e "$CONF" ] || return 0
    cat > "$CONF" <<EOF
# HostOwl settings. Restart the service after a change.

# Where the logs go. To move them run the installer again with HOSTOWL_DIR
dir = $DIR
# en or pt
language = $LANGUAGE
# Text logs are deleted after this many days, or above this size
keep_days = 365
max_text_gb = 5
# yes keeps copies of the closed systemd journals next to the logs
copy_journal = no
max_journal_gb = 20
# The service refuses to start if this mount point is not mounted
require_mount = $(mount_of "$DIR")
# More folders to watch for changes, separated by spaces
watch =
# Number of the kernel log group. Change it only if another program uses it
nflog_group = 5705
EOF
    chmod 644 "$CONF"
}

set_conf() {
    if grep -q "^$1 *=" "$CONF"; then
        sed -i "s|^$1 *=.*|$1 = $2|" "$CONF"
    else echo "$1 = $2" >> "$CONF"; fi
}

init_system() {
    if [ -d /run/systemd/system ]; then echo systemd
    elif have rc-service && have rc-update; then echo openrc
    elif [ -d /etc/runit ] && have sv; then echo runit
    elif have systemctl && [ -d /etc/systemd/system ]; then echo systemd-offline
    elif have update-rc.d && [ -d /etc/init.d ]; then echo sysv
    else echo none; fi
}

stop_service() {
    case $INIT in
        systemd) systemctl stop hostowl.service 2>/dev/null || true ;;
        openrc) [ ! -e /etc/init.d/hostowl ] || rc-service -q hostowl stop 2>/dev/null || true ;;
        runit) sv -w 20 stop hostowl >/dev/null 2>&1 || true ;;
        sysv) [ ! -x /etc/init.d/hostowl ] || /etc/init.d/hostowl stop >/dev/null 2>&1 || true ;;
    esac
}

systemd_unit() {
    version=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
    mnt=$(get require_mount)
    {
        cat <<EOF
[Unit]
Description=HostOwl security logbook (network, DNS, logins and system changes)
Documentation=$GITHUB
RequiresMountsFor=$DIR
EOF
        [ -z "$mnt" ] || echo "ConditionPathIsMountPoint=$mnt"
        cat <<EOF
After=firewalld.service ufw.service nftables.service systemd-resolved.service

[Service]
ExecStart=$PYTHON -I $LIB/hostowl.py service
ExecStopPost=-/bin/sh -c 'nft delete table inet hostowl 2>/dev/null || true'
Restart=always
RestartSec=10
TimeoutStopSec=15

# never competes with a game or a build
Nice=10
CPUWeight=20
CPUQuota=25%
IOSchedulingClass=idle
MemoryMax=200M

# reads the system, writes only to the log folder, sends nothing to the network
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$DIR
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_NETLINK AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
SystemCallArchitectures=native
EOF
        [ "${version:-0}" -lt 239 ] || echo "SystemCallFilter=@system-service"
        [ "${version:-0}" -lt 245 ] || printf 'ProtectClock=yes\nProtectHostname=yes\n'
        printf '\n[Install]\nWantedBy=multi-user.target\n'
    } > "$UNIT"
    # a log folder inside /home would be read-only otherwise
    case $DIR in /home/*|/root/*) sed -i 's/^ProtectHome=.*/ProtectHome=no/' "$UNIT" ;; esac
    chmod 644 "$UNIT"
}

start_service() {
    case $INIT in
        systemd)
            systemd_unit
            systemctl daemon-reload
            systemctl enable -q hostowl.service 2>/dev/null || systemctl enable hostowl.service
            systemctl restart hostowl.service ;;
        systemd-offline)
            systemd_unit
            systemctl enable hostowl.service >/dev/null 2>&1 || true
            msg "systemd is not running here, the service starts at the next boot"
            return 1 ;;
        openrc)
            cat > /etc/init.d/hostowl <<EOF
#!/sbin/openrc-run
description="HostOwl security logbook"
supervisor=supervise-daemon
command="$PYTHON"
command_args="-I $LIB/hostowl.py service"
supervise_daemon_args="--nicelevel 10"
respawn_delay=10
respawn_max=0
output_log=/var/log/hostowl-service.log
error_log=/var/log/hostowl-service.log
depend() {
    need localmount
    after firewall nftables iptables ufw syslog
}
EOF
            chmod 755 /etc/init.d/hostowl
            rc-update -q add hostowl default
            rc-service hostowl restart ;;
        runit)
            sv_dir=/etc/sv; [ ! -d /etc/runit/sv ] || sv_dir=/etc/runit/sv
            mkdir -p $sv_dir/hostowl
            printf '#!/bin/sh\nexec 2>&1\nexec nice -n 10 %s -I %s/hostowl.py service\n' "$PYTHON" "$LIB" > $sv_dir/hostowl/run
            chmod 755 $sv_dir/hostowl/run
            for active in /run/runit/service /etc/runit/runsvdir/default /var/service /etc/service /service; do
                if [ -d $active ]; then ln -sfn $sv_dir/hostowl $active/hostowl; break; fi
            done
            i=0; while [ $i -lt 10 ] && ! sv status hostowl >/dev/null 2>&1; do sleep 1; i=$((i+1)); done
            sv restart hostowl >/dev/null 2>&1 || sv start hostowl >/dev/null 2>&1 || true ;;
        sysv)
            cat > /etc/init.d/hostowl <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides:          hostowl
# Required-Start:    \$local_fs \$network
# Required-Stop:     \$local_fs
# Should-Start:      \$syslog ufw nftables
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: HostOwl security logbook
### END INIT INFO
PID=/var/run/hostowl.pid
case "\$1" in
    start) start-stop-daemon --start --quiet --oknodo --background --make-pidfile --pidfile \$PID --nicelevel 10 \\
               --exec $PYTHON -- -I $LIB/hostowl.py service ;;
    stop) start-stop-daemon --stop --quiet --oknodo --retry 15 --pidfile \$PID && rm -f \$PID ;;
    restart|force-reload) "\$0" stop; "\$0" start ;;
    status) start-stop-daemon --status --pidfile \$PID && echo running || { echo stopped; exit 3; } ;;
    *) echo "usage: \$0 start|stop|restart|status"; exit 1 ;;
esac
EOF
            chmod 755 /etc/init.d/hostowl
            update-rc.d hostowl defaults >/dev/null
            /etc/init.d/hostowl restart ;;
        *)
            warn "this init system is not supported. Make it run this as root at boot:"
            warn "  $PYTHON -I $LIB/hostowl.py service"
            return 1 ;;
    esac
}

install_root() {
    src=$1
    INIT=$(init_system)
    need_packages
    # EL 8 and others can have more than one python3, the first one that is new enough is used
    PYTHON=$(python3 -c 'import sys; sys.version_info >= (3, 6) or sys.exit(1); print(sys.executable)') ||
        die "Python 3.6 or newer is needed"
    old=$(get dir)
    DIR=${HOSTOWL_DIR:-${old:-/var/log/hostowl}}; DIR=${DIR%/}
    case $DIR in /*/*) ;; *) die "HOSTOWL_DIR must be a full path such as /mnt/disk/hostowl" ;; esac
    case $DIR in *[!A-Za-z0-9._/@+-]*) die "HOSTOWL_DIR may only have letters, numbers and . _ - + @" ;; esac
    LANGUAGE=${HOSTOWL_LANG:-$(get language)}
    if [ -z "$LANGUAGE" ]; then case ${HOSTOWL_SYSLANG:-${LANG:-}} in pt*) LANGUAGE=pt ;; *) LANGUAGE=en ;; esac; fi
    case $LANGUAGE in en|pt) ;; *) die "HOSTOWL_LANG must be en or pt" ;; esac

    stop_service
    umask 022
    fresh=1; [ ! -d "$DIR" ] || fresh=0
    mkdir -p "$DIR"
    if [ $fresh = 1 ] || [ -n "${HOSTOWL_GROUP:-}" ]; then
        chown "root:$(reader_group)" "$DIR"; chmod 2750 "$DIR"
    fi
    write_conf
    if [ -n "${HOSTOWL_DIR:-}" ] && [ "$old" != "$DIR" ]; then
        set_conf dir "$DIR"
        set_conf require_mount "$(mount_of "$DIR")"
    fi
    [ -z "${HOSTOWL_LANG:-}" ] || set_conf language "$LANGUAGE"

    mkdir -p "$LIB" /usr/local/bin
    for f in hostowl.py install.sh; do
        cp "$src/$f" "$LIB/$f.new"; chmod 755 "$LIB/$f.new"; mv -f "$LIB/$f.new" "$LIB/$f"
    done
    rm -f "$BIN"
    printf '#!/bin/sh\nexec %s -I %s/hostowl.py "$@"\n' "$PYTHON" "$LIB" > "$BIN"; chmod 755 "$BIN"
    if [ -d /etc/sysctl.d ]; then
        cat > $SYSCTL <<'EOF'
# HostOwl. The kernel writes down packets with impossible (forged) source addresses.
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
EOF
        sysctl -q -p $SYSCTL >/dev/null 2>&1 || true
    fi
    if start_service; then
        i=0
        while [ $i -lt 20 ]; do
            if "$BIN" 2>/dev/null | head -n 1 | grep -Eq 'service ON|LIGADO'; then break; fi
            sleep 1; i=$((i+1))
        done
        if [ $i -ge 20 ]; then
            warn "the service did not start. These lines say why:"
            if [ "$INIT" = systemd ]; then journalctl -u hostowl -n 15 --no-pager >&2 || true
            else tail -n 15 /var/log/hostowl-service.log >&2 2>/dev/null || true; fi
            die "HostOwl is installed but not running"
        fi
        msg "$("$PYTHON" -I "$LIB/hostowl.py" --version) is running ($INIT)"
    fi
    msg "logs: $DIR"
    msg "see them with: hostowl"
}

uninstall_root() {
    INIT=$(init_system); DIR=$(get dir); DIR=${DIR:-/var/log/hostowl}
    stop_service
    case $INIT in
        systemd|systemd-offline) systemctl disable hostowl.service >/dev/null 2>&1 || true ;;
        openrc) rc-update -q del hostowl default 2>/dev/null || true ;;
        runit) for a in /run/runit/service /etc/runit/runsvdir/default /var/service /etc/service /service; do
                   [ ! -L $a/hostowl ] || rm -f $a/hostowl
               done
               sleep 1; for d in /etc/sv /etc/runit/sv; do [ ! -e $d/hostowl/run ] || rm -rf $d/hostowl; done ;;
        sysv) update-rc.d -f hostowl remove >/dev/null 2>&1 || true ;;
    esac
    [ "$INIT" = runit ] || rm -f /etc/init.d/hostowl
    rm -f "$UNIT" "$BIN" $SYSCTL /var/log/hostowl-service.log "$LIB/hostowl.py" "$LIB/install.sh"
    rmdir "$LIB" 2>/dev/null || true
    [ "$INIT" != systemd ] || systemctl daemon-reload
    nft delete table inet hostowl 2>/dev/null || true
    if [ "${1:-}" = --purge ]; then
        # only what HostOwl itself creates, never the whole folder
        rm -rf "$DIR"/20[0-9][0-9]-[01][0-9] "$DIR/.state" "$DIR/journal"
        rmdir "$DIR" 2>/dev/null || warn "$DIR has other files, so the folder stays"
        rm -f "$CONF"
        msg "HostOwl and its logs were removed"
    else
        msg "HostOwl was removed. The logs are still in $DIR and the settings in $CONF"
    fi
}

main() {
    case ${1:-} in
        --root) shift; install_root "$1"; exit 0 ;;
        --root-uninstall) shift; uninstall_root "${1:-}"; exit 0 ;;
        --uninstall)
            shift
            tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
            if [ -f "$LIB/install.sh" ]; then cp "$LIB/install.sh" "$tmp/"; else die "HostOwl is not installed"; fi
            as_root sh "$tmp/install.sh" --root-uninstall "${1:-}"
            exit 0 ;;
        --local|'') ;;
        *) die "unknown option $1. See the top of this script" ;;
    esac
    [ "$(uname -s)" = Linux ] || die "HostOwl is for Linux only"
    [ ! -e /etc/NIXOS ] || die "NixOS builds /etc and services from its own configuration, this installer cannot be used there"
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    if [ "${1:-}" = --local ]; then
        here=$(cd "$(dirname "$0")" && pwd); cp "$here/hostowl.py" "$here/install.sh" "$tmp/"
    else
        msg "downloading HostOwl"
        download "$tmp"
    fi
    chmod 755 "$tmp"
    as_root env HOSTOWL_DIR="${HOSTOWL_DIR:-}" HOSTOWL_LANG="${HOSTOWL_LANG:-}" HOSTOWL_GROUP="${HOSTOWL_GROUP:-}" \
        HOSTOWL_SYSLANG="${LANG:-}" sh "$tmp/install.sh" --root "$tmp"
}

main "$@"
