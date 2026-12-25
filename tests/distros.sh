#!/bin/bash
# Boots each distro in a rootless podman container and runs tests/distro.sh in it.
# Usage: tests/distros.sh [name...]
here=$(cd "$(dirname "$0")/.." && pwd); out=${OUT:-$(mktemp -d)}; mkdir -p "$out"
deb='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq'
list="
arch|docker.io/library/archlinux:latest|pacman -Syu --noconfirm systemd|/usr/lib/systemd/systemd
debian13|docker.io/library/debian:13|$deb systemd systemd-sysv|/sbin/init
debian12|docker.io/library/debian:12|$deb systemd systemd-sysv|/sbin/init
ubuntu26|docker.io/library/ubuntu:26.04|$deb systemd systemd-sysv|/sbin/init
ubuntu24|docker.io/library/ubuntu:24.04|$deb systemd systemd-sysv|/sbin/init
ubuntu22|docker.io/library/ubuntu:22.04|$deb systemd systemd-sysv|/sbin/init
ubuntu20|docker.io/library/ubuntu:20.04|$deb systemd systemd-sysv|/sbin/init
ubuntu18|docker.io/library/ubuntu:18.04|$deb systemd systemd-sysv|/sbin/init
fedora45|registry.fedoraproject.org/fedora:45|dnf install -y -q systemd util-linux procps-ng|/usr/lib/systemd/systemd
fedora43|registry.fedoraproject.org/fedora:43|dnf install -y -q systemd util-linux procps-ng|/usr/lib/systemd/systemd
alma9|docker.io/library/almalinux:9|dnf install -y -q systemd util-linux procps-ng|/usr/lib/systemd/systemd
alma8|docker.io/library/almalinux:8|dnf install -y -q systemd util-linux procps-ng|/usr/lib/systemd/systemd
tumbleweed|registry.opensuse.org/opensuse/tumbleweed:latest|zypper -n -q install systemd util-linux procps|/usr/lib/systemd/systemd
leap156|registry.opensuse.org/opensuse/leap:15.6|zypper -n -q install systemd util-linux procps|/usr/lib/systemd/systemd
alpine|docker.io/library/alpine:latest|apk add -q openrc busybox-openrc|/sbin/init
void|ghcr.io/void-linux/void-glibc-full:latest|xbps-install -Syu xbps; xbps-install -y runit-void procps-ng|/sbin/init
devuan|docker.io/devuan/devuan:daedalus|$deb sysvinit-core procps|/sbin/init
"
one() {
    IFS='|' read -r name image prep init <<< "$1"; log=$out/$name.log; c=hostowl-test-$name
    {
        podman rm -f -t 0 "$c"
        printf 'FROM %s\nRUN %s\n' "$image" "$prep" | podman build -t "localhost/hostowl-test:$name" -f - . || { echo "FAIL image"; false; } &&
        podman run -d --name "$c" --privileged --systemd=always --cpus 2 --memory 1g -v "$here:/src:ro" "localhost/hostowl-test:$name" "$init" && {
        sleep 6
        timeout 200 podman exec -e LANG=C "$c" sh /src/tests/distro.sh; }
    } > "$log" 2>&1
    podman rm -f -t 0 "$c" >/dev/null 2>&1
    printf '%-11s %s\n' "$name" "$(grep -E '^(PASS|FAIL)' "$log" | tail -n 1 || true)"
}
export -f one; export out here
[ $# -eq 0 ] || pick="^($(IFS='|'; echo "$*"))\|"
cd "$(mktemp -d)" && grep -E "${pick:-.}" <<< "$list" | grep . | xargs -d '\n' -P "${JOBS:-6}" -I{} bash -c 'one "$1"' _ {}
echo "logs in $out"
