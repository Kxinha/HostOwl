# 🦉 HostOwl

**A security logbook for Linux.** It writes down who tried to connect to your computer, which program talked to which address, every DNS lookup, logins, root use, and changes to system files. One service, one readable text file per subject, one command to read it.

[Português (BR)](README.pt-BR.md)

```sh
curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh | sh
```

Then type `hostowl`:

```
HOSTOWL  2026-12-24   service ON

ALERTS
  2026-12-24 21:14:03  ALERT       Port scan. 203.0.113.9 (internet) tried 10 different ports in less than 1 minute. Blocked
  2026-12-24 21:40:51  ALERT       sshd. Failed password for root from 203.0.113.9 port 51122 ssh2

WHO TRIED TO CONNECT  blocked 42, allowed 3
      31x  BLOCKED    203.0.113.9 (internet) port 22
       8x  BLOCKED    192.168.0.1 (router) port 5353
       3x  ALLOWED    192.168.0.20 (local network) port 25565

PROGRAMS THAT USED THE NETWORK
     212x  firefox
      37x  steam
       9x  curl

CHANGES TO THE SYSTEM  2
  21:20:10  PACKAGE     [2026-12-24T21:20:08-0300] [ALPM] installed htop (3.5.1-1)
  21:22:47  PORT        java server.jar opened port 25565 TCP to the network
```

## 👀 It watches, it does not block

Your firewall keeps doing its job and HostOwl does not change its rules. Most firewalls drop connections in silence. HostOwl is the witness that writes down what happened.

It is not an antivirus and not an intrusion prevention system. If you want to allow or deny each program, look at [OpenSnitch](https://github.com/evilsocket/opensnitch).

## 📦 Install

| You want | Command |
|---|---|
| Install or update | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| sh` |
| The same without curl | `wget -qO- https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| sh` |
| Download from GitLab | `curl -fsSL https://gitlab.com/kxinha/HostOwl/-/raw/main/install.sh \| HOSTOWL_MIRROR=gitlab sh` |
| Logs in Portuguese | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_LANG=pt sh` |
| Logs on another disk | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_DIR=/mnt/disk/hostowl sh` |
| Let a group read the logs | `curl -fsSL https://raw.githubusercontent.com/Kxinha/HostOwl/main/install.sh \| HOSTOWL_GROUP=adm sh` |
| Update later | `hostowl update` |
| Remove, keep the logs | `hostowl uninstall` |
| Remove everything | `hostowl uninstall --purge` |

Prefer to read before running? [install.sh](install.sh) is one commented file. You can also clone this repository and run `sh install.sh --local`.

The installer checks the SHA256 of the download, asks for root once, and installs `python3`, `nftables` and `iproute2` only if they are missing. Nothing comes from pip.

### 🐧 Where it was tested

Each one was installed, attacked, updated and removed by [tests/distros.sh](tests/distros.sh), with its own init system running.

| Init | Distros |
|---|---|
| systemd | Arch, Debian 12 and 13, Ubuntu 18.04, 20.04, 22.04, 24.04 and 26.04, Fedora 43 and 45, AlmaLinux 8 and 9, openSUSE Leap 15.6 and Tumbleweed |
| OpenRC | Alpine |
| runit | Void |
| SysV init | Devuan |

Fedora 45 (SELinux enforcing, firewalld) and Ubuntu 26.04 (ufw) were also tested in virtual machines with a real reboot. Derivatives of these should work the same way. Other distros need Python 3.6, nftables and iproute2 installed by hand. NixOS is not supported by the installer. On immutable Fedora it asks you to layer `nftables` first if it is missing.

## ⌨️ Commands

| Command | What it shows |
|---|---|
| `hostowl` | Summary of today |
| `hostowl day 2026-12-24` | Summary of another day |
| `hostowl live` | Everything as it happens |
| `hostowl search 203.0.113.9` | Every line with that address, site or program |

## 📒 What is written

| File | Contents |
|---|---|
| 🚨 `alerts` | Only what deserves attention. **Start here** |
| 🚪 `incoming` | Who tried to connect, port, and if the firewall let it pass |
| 📤 `outgoing` | Which program talked to which address or site |
| 🔎 `dns` | Every name the computer looked up and the answer |
| 🔐 `system` | Logins, sudo, pkexec, ssh, kernel, firewall |
| 📡 `network` | Router, DNS servers, routes and devices seen on the local network |
| 🧬 `changes` | System files, packages, new listening ports, kernel modules |

Files are in `/var/log/hostowl/2026-12/2026-12-24-incoming.log` and so on, plain text, ready for `grep`.

**You get an alert for** a port scan, a connection from the internet that the firewall allowed, a wrong password, a router whose MAC address changed, changed DNS servers, a program that opened a new TCP port, a changed sensitive file (such as `/etc/passwd`, sudoers, ssh keys, systemd units, autostart), firewalld or ufw turned off, and somebody deleting HostOwl's own rules.

### How to read it calmly

- **BLOCKED** means the firewall did its job. TVs, phones and routers talk to the whole network all the time.
- **ALLOWED** means the firewall let it pass. It does not mean that a program answered.
- **STRAY** is almost always the tail of a connection that a program of yours already closed.
- **ECHO** is this computer hearing its own broadcast.
- **FORWARDED** is traffic of containers and virtual machines.
- `[+37 times since 14:00:00]` is the same event repeated. The first one is written at once, the count once per hour.
- A system update changes many files in `/etc`. Look for `PACKAGE` lines at the same time in `changes`.

## ⚙️ How it works

```mermaid
flowchart TD
    A[🌍 New packet] --> B[👁️ nftables, before the firewall]
    B --> C{🧱 Your firewall}
    C -->|passes| D[👁️ nftables, after the firewall]
    C -->|dropped| X[⛔ never gets there]
    D --> E[✅ ALLOWED]
    X --> F[🚫 BLOCKED]
    E --> H[🦉 HostOwl]
    F --> H
    G[🔎 DNS replies<br>📜 system journal<br>📡 ip monitor<br>🧬 file hashes] --> H
    H --> I[📒 Text files]
```

It looks at each new connection twice, before and after your firewall. If the packet shows up only the first time, it was blocked. That is why it works with firewalld, ufw, iptables or plain nftables without touching them.

Programs are found by matching the socket with `/proc`. Names of sites come from the DNS answers. Files are checked every 10 minutes with SHA256, ports and kernel modules every minute.

### 🪶 Cost

Measured on a Ryzen 7 9800X3D desktop in normal use:

| | |
|---|---|
| CPU | about 0.3 % of one core |
| Memory | about 15 MB of its own plus the helpers (`journalctl`, `ip`), 200 MB at most counting file cache |
| Network | about 1 µs more per round trip in a virtual link |
| Flood of 1.4 million packets in 4 s | about 1 s of CPU, and it kept working |

The service runs with low priority and at most 25 % of one core on systemd, so games and builds go first. The kernel audit system (`auditd`) is not used on purpose, because it adds a cost to every system call.

### 🔒 The service itself

It needs root to read the kernel log and `/proc`. On systemd it keeps only three capabilities (`CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`), can write only to the log folder, and is not allowed to send anything to the network. The other init systems do not have this sandbox, there it is a normal root service.

## 🙈 What it cannot see

- What your **router** blocked before it reached the computer.
- The **contents** of connections. Only who, when, where and which program.
- Lookups by programs that use **encrypted DNS** on their own, such as some browsers. The connection still appears in `outgoing`.
- The seconds of the boot before the service starts. Logins from that time are recovered from the journal, packets are not.
- Packets that the firewall throws away very early, such as forged addresses caught by firewalld's reverse path filter.
- The program behind some very short connections. They appear as `short connection` or with `(probably)`.
- In a flood it writes at most 600 lines per minute in each file, and says how many it cut.
- On systems without systemd, logins come from `/var/log/auth.log`, `secure` or `messages`, so a syslog program must be running.
- **Somebody who already is root** can stop the service or edit the logs. For a server, send copies to another machine.

## 🕵️ Privacy

`dns` and `outgoing` show which sites were visited, so treat the folder as private. It belongs to root. If your user has a private group, which is the default on Arch, Debian, Ubuntu and Fedora, that user can read it too. Anyone else needs the root password. Nothing leaves your computer. If other people use it, tell them that it is there.

## 🔧 Settings

`/etc/hostowl.conf`, restart the service after a change.

| Key | Default | Meaning |
|---|---|---|
| `dir` | `/var/log/hostowl` | Log folder. To move it, run the installer again with `HOSTOWL_DIR` |
| `language` | from the system | `en` or `pt` |
| `keep_days` | `365` | Older text logs are deleted |
| `max_text_gb` | `5` | Size limit of the text logs |
| `copy_journal` | `no` | `yes` keeps copies of the closed systemd journals too |
| `max_journal_gb` | `20` | Size limit of those copies |
| `require_mount` | | The service refuses to start if this disk is not mounted |
| `watch` | | More folders to check for changes |
| `nflog_group` | `5705` | Kernel log group, in case another program uses it |

## 🧪 Tests

```sh
python3 -I tests/unit.py     # logic
tests/network.sh             # port scan, flood, forged router and more, in throwaway network namespaces
tests/distros.sh debian13    # real install in a rootless podman container, no name runs all of them
```

## License

[MIT](LICENSE)
