#!/bin/sh
# Runs inside a container that booted its own init system. Installs, uses, updates and removes HostOwl.
set -u
fail() { echo "FAIL $*"; exit 1; }
cd /src || exit 1
sh install.sh --local > /tmp/i 2>&1 || { tail -n 25 /tmp/i; fail install; }
grep '==>.*running' /tmp/i || fail 'not running'
nft list table inet hostowl >/dev/null || fail rules
# somebody knocks: a neighbour in another network namespace
ip netns add t && ip link add h0 type veth peer name h1 && ip link set h1 netns t || fail netns
ip addr add 10.98.0.1/24 dev h0; ip link set h0 up
in_t='nsenter --net=/run/netns/t'      # ip netns exec needs mounts that containers forbid
$in_t ip addr add 10.98.0.2/24 dev h1; $in_t ip link set h1 up
# this one has no firewall that drops, so a drop rule plays that part
nft add table inet t && nft 'add chain inet t i { type filter hook input priority 0; }' && nft add rule inet t i tcp dport 22 drop || fail nft
sleep 1
$in_t python3 -c "
import socket
for p in (22, 4321):
    s=socket.socket(); s.settimeout(.5)
    try: s.connect(('10.98.0.1',p))
    except OSError: pass"
echo '# x' >> /etc/profile
if [ -d /run/systemd/system ]; then systemd-cat -t sshd echo 'Failed password for root from 192.0.2.7 port 9'; fi
sleep 9
for w in 'BLOCKED.*10.98.0.2.*port 22' 'ALLOWED.*10.98.0.2.*port 4321'; do hostowl search 10.98.0.2 | grep -q "$w" || { hostowl search 10.98; fail "$w"; }; done
if [ -d /run/systemd/system ]; then hostowl search 192.0.2.7 | grep -q ALERT || fail 'journal alert'; fi
hostowl | grep -q 'service ON' || fail summary
[ "$(stat -c %a /var/log/hostowl)" = 2750 ] || fail mode
python3 -I tests/unit.py >/tmp/u 2>&1 || { tail -n 5 /tmp/u; fail unit; }
# update keeps settings and logs, language can change
n=$(ls /var/log/hostowl/20*/ | wc -l)
HOSTOWL_LANG=pt sh install.sh --local > /tmp/i 2>&1 || { tail -n 25 /tmp/i; fail update; }
hostowl | grep -q 'servico LIGADO' || fail 'language'
[ "$(ls /var/log/hostowl/20*/ | wc -l)" -ge "$n" ] || fail 'logs lost'
hostowl uninstall > /tmp/i 2>&1 || { cat /tmp/i; fail uninstall; }
[ ! -e /usr/local/bin/hostowl ] && [ ! -e /usr/local/lib/hostowl ] && ls /var/log/hostowl/20*/ >/dev/null && [ -e /etc/hostowl.conf ] || fail 'after uninstall'
sleep 1; nft list tables | grep -q hostowl && fail 'rules stayed'
pgrep -f 'hostowl.py service' >/dev/null 2>&1 && fail 'still running'
sh install.sh --local >/tmp/i 2>&1 || { tail -n 25 /tmp/i; fail reinstall; }
touch /var/log/hostowl/mine
sh /usr/local/lib/hostowl/install.sh --uninstall --purge >/tmp/i 2>&1 || { cat /tmp/i; fail purge; }
[ "$(ls -A /var/log/hostowl)" = mine ] && [ ! -e /etc/hostowl.conf ] || { ls -la /var/log/hostowl; fail 'purge'; }
echo "PASS $(. /etc/os-release; echo "$PRETTY_NAME"), $(python3 --version), $(ps -p 1 -o comm= 2>/dev/null || cat /proc/1/comm)"
