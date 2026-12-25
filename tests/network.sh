#!/bin/bash
# Attacks HostOwl inside throwaway network namespaces, without touching this machine.
# Usage: tests/network.sh          (needs unprivileged user namespaces, nft, ip, python3)
here=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" != inside ]; then
    out=$(mktemp -d)
    timeout 100 unshare --map-auto --map-root-user -n -m -p --fork --mount-proc bash "$0" inside "$out" "${1:-packet}" 2>"$out/errors"
    bad=0
    expect() { grep -Eqs "$2" "$out"/logs/20*/*-"$1".log && echo "ok    $3" || { echo "FAIL  $3"; bad=1; }; }
    refuse() { grep -Eqs "$2" "$out"/logs/20*/*-"$1".log && { echo "FAIL  $3"; bad=1; } || echo "ok    $3"; }
    expect incoming 'BLOCKED +TCP from 10.99.0.2 .* port 22 ' 'blocked port'
    expect incoming 'BLOCKED +TCP .* port 22 .*\[\+2 times' 'repeats are counted'
    expect incoming 'ALLOWED +TCP from 10.99.0.2 .* port 25565 ' 'allowed port'
    expect incoming 'ALLOWED +ICMP from 10.99.0.2 .* ping' 'ping'
    expect incoming 'FORWARDED +TCP from 10.99.0.2 .* port 8080' 'published container port is not called blocked'
    expect outgoing 'FORWARDED +TCP from 10.88.0.2 ' 'container going out'
    refuse incoming ' 10.88.0.2 ' 'container going out is not an arrival'
    expect incoming 'more lines in 1 minute were not written' 'flood is cut and reported'
    expect alerts 'Port scan. 45.55.99.9' 'port scan'
    expect alerts 'ALLOWED a connection from the internet to TCP port 25565' 'open door to the internet'
    expect alerts 'MAC of router 10.99.0.2 changed' 'router MAC change'
    expect alerts 'logging rules disappeared' 'wiped rules are put back'
    expect dns 'QUERY +test-site.example A.* = 10.99.0.2' 'DNS answer'
    expect dns 'FAILED +missing.example A' 'DNS failure'
    expect outgoing 'OUT +python3[^ ]* -c\[[0-9]+\] to 10.99.0.2 port 443 TCP' 'program name'
    expect changes 'PORT .* port 25565 TCP' 'new listening port'
    grep -E '^(flood|cpu|memory|exit|tables)' "$out/result"
    grep -q '^exit 0' "$out/result" && grep -q '^tables left: 0' "$out/result" || { echo 'FAIL  clean exit'; bad=1; }
    [ $bad = 0 ] && rm -rf "$out" || { echo "files in $out"; cat "$out/errors" "$out/service"; }
    exit $bad
fi
O=$2; exec > "$O/result"
mount -t tmpfs t /run; mkdir -p /run/netns
r=$(readlink -m /etc/resolv.conf)
case $r in
    /run/*) mkdir -p "$(dirname "$r")"; echo 'nameserver 10.99.0.2' > "$r" ;;
    *) echo 'nameserver 10.99.0.2' > "$O/resolv"; mount --bind "$O/resolv" "$r" ;;
esac
ip link set lo up
for n in out box; do ip netns add $n; done
ip link add w0 type veth peer name w1 netns out; ip link add c0 type veth peer name c1 netns box
ip addr add 10.99.0.1/24 dev w0; ip link set w0 up; ip addr add 10.88.0.1/24 dev c0; ip link set c0 up
ip -n out addr add 10.99.0.2/24 dev w1; ip -n out addr add 45.55.99.9/32 dev w1; ip -n out link set w1 up; ip -n out link set lo up
ip -n out route add 10.88.0.0/24 via 10.99.0.1
ip -n box addr add 10.88.0.2/24 dev c1; ip -n box link set c1 up; ip -n box route add default via 10.88.0.1
ip route add default via 10.99.0.2; ip route add 45.55.99.9 dev w0
echo 1 > /proc/sys/net/ipv4/ip_forward
nft -f - <<'N'
table inet firewalld {
  chain input {
    type filter hook input priority 10; policy accept;
    ct state established,related accept
    iifname "lo" accept
    ct state invalid drop
    tcp dport 25565 accept
    meta l4proto { icmp, icmpv6 } accept
    reject with icmpx type admin-prohibited
  }
}
table ip publish {
  chain pre {
    type nat hook prerouting priority -100;
    tcp dport 8080 dnat to 10.88.0.2:80
  }
}
N
ip netns exec out python3 -I "$here/fake_dns.py" &
printf 'dir = %s/logs\nlanguage = en\n' "$O" > "$O/conf"
python3 -I "$here/../hostowl.py" --config "$O/conf" test > "$O/service" 2>&1 & P=$!
sleep 4
python3 -I -c "
import socket,time
l=socket.socket(); l.setsockopt(1,2,1); l.bind(('0.0.0.0',25565)); l.listen(9); time.sleep(12)" &
ip netns exec out python3 -I -c "
import socket,time
l=socket.socket(); l.bind(('10.99.0.2',443)); l.listen(9); time.sleep(12)" &
sleep .5
ip netns exec out python3 -I - <<'P'
import socket
def t(port, src=None):
    s = socket.socket(); s.settimeout(.3)
    if src: s.bind((src, 0))
    try: s.connect(('10.99.0.1', port)); s.close()
    except OSError: pass
for p in (22, 22, 22, 25565, 8080): t(p)
for p in range(1000, 1030): t(p, '45.55.99.9')
t(25565, '45.55.99.9')
P
ip netns exec out ping -c1 -W1 10.99.0.1 >/dev/null
ip netns exec box python3 -I -c "
import socket
s=socket.socket(); s.settimeout(1); s.connect(('10.99.0.2',443))"
python3 -I - <<'P'
import socket, struct
for n in (b'test-site', b'missing'):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.connect(('10.99.0.2', 53))
    s.send(b'\0\7\1\0\0\1\0\0\0\0\0\0' + bytes([len(n)]) + n + b'\7example\0\0\1\0\1'); s.recv(500)
P
python3 -I -c "
import socket,time
s=socket.socket(); s.connect(('10.99.0.2',443)); time.sleep(4)" &
sleep 1
ip -n out link set w1 address 02:00:00:00:00:99; ip netns exec out ping -c1 -W1 10.99.0.1 >/dev/null; sleep 4
nft delete table inet hostowl; sleep 7
a=$(awk '{print $14+$15}' /proc/$P/stat)
ip netns exec out python3 -I -c "
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('45.55.99.9',0)); t=time.time(); n=0
while time.time()-t<4:
    for i in range(200): s.sendto(b'x',('10.99.0.1',2000+n%60000)); n+=1
print('flood of',n,'packets in 4 s',flush=True)"
sleep 2; b=$(awk '{print $14+$15}' /proc/$P/stat)
echo "cpu used by it: $(( (b-a)*10 )) ms"; echo "memory: $(awk '/VmRSS/{print int($2/1024)}' /proc/$P/status) MB"
kill -TERM $P; wait $P; echo "exit $?"; echo "tables left: $(nft list tables | grep -c hostowl)"
kill $(jobs -p) 2>/dev/null
