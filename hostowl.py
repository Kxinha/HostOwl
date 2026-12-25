#!/usr/bin/python3 -I
"""HostOwl, a security logbook for Linux.

Writes down who tried to connect to this machine, which program talked to
which address, DNS lookups, logins, root use, and changes to system files,
packages, ports and the network. It only observes, it never blocks.

Python standard library only. Uses nftables, iproute2 and, when present,
systemd. https://github.com/Kxinha/HostOwl
"""
import collections
import glob
import gzip
import hashlib
import io
import ipaddress
import json
import os
import pwd
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

VERSION = '1.0.1'
CONF = '/etc/hostowl.conf'
REPO = 'https://github.com/Kxinha/HostOwl'
MIRROR = 'https://gitlab.com/kxinha/HostOwl'
TABLE = 'hostowl'
WINDOW = 3600             # equal events become one line per hour
MAX_KEYS = 20000
MAX_LINES_MIN = 600       # per file, against floods

DEFAULTS = {'dir': '/var/log/hostowl', 'language': 'en', 'keep_days': '365', 'max_text_gb': '5',
            'copy_journal': 'no', 'max_journal_gb': '20', 'require_mount': '', 'watch': '',
            'nflog_group': '5705'}
cfg = dict(DEFAULTS)

TAGS = {'ALLOWED': 'LIBERADO', 'BLOCKED': 'BLOQUEADO', 'ECHO': 'ECO', 'STRAY': 'SOLTO', 'FORWARDED': 'REPASSADO',
        'OUT': 'SAIU', 'QUERY': 'CONSULTA', 'FAILED': 'FALHOU', 'ALERT': 'ALERTA', 'STARTED': 'LIGADO',
        'STOPPED': 'DESLIGADO', 'WARNING': 'AVISO', 'TOTAL': 'TOTAL', 'CHANGED': 'MUDOU', 'DEVICE': 'APARELHO',
        'ROUTER': 'ROTEADOR', 'DNS': 'DNS', 'FIREWALL': 'FIREWALL', 'PORT': 'PORTA', 'MODULE': 'MODULO',
        'NEW': 'NOVO', 'REMOVED': 'REMOVIDO', 'MODIFIED': 'ALTERADO', 'MODE': 'PERMISSAO', 'PACKAGE': 'PACOTE'}
FILES = {'alerts': 'alertas', 'incoming': 'entrada', 'outgoing': 'saida', 'dns': 'dns', 'system': 'sistema',
         'network': 'rede', 'changes': 'mudancas'}

IDENTS = ['sudo', 'su', 'doas', 'pkexec', 'polkitd', 'polkit-agent-helper-1', 'sshd', 'sshd-session', 'login',
          'systemd-logind', 'elogind', 'elogind-daemon', 'sddm', 'sddm-helper', 'plasmalogin', 'plasmalogin-helper',
          'gdm-password', 'gdm-password]', 'gdm-fingerprint]', 'lightdm', 'kscreenlocker_greet', 'kcheckpass',
          'unix_chkpwd', 'firewalld', 'ufw', 'NetworkManager', 'dhcpcd', 'dhclient', 'systemd-networkd',
          'systemd-resolved', 'kernel', 'chromoting', 'useradd', 'usermod', 'userdel', 'groupadd', 'groupmod',
          'passwd', 'chpasswd', 'crontab', 'systemd-coredump', 'systemd-journald', 'zerotier-one', 'tailscaled']

WATCHED = ['/etc', '/usr/local/bin', '/usr/local/sbin', '/usr/local/libexec', '/usr/local/lib/systemd',
           '/usr/local/lib/hostowl', '/boot/grub', '/boot/grub2', '/boot/loader', '/boot/EFI', '/boot/efi',
           '/var/spool/cron']
WATCHED_HOME = ['.ssh', '.bashrc', '.bash_profile', '.profile', '.zshrc', '.zprofile', '.config/autostart',
                '.config/systemd/user', '.config/environment.d', '.config/plasma-workspace', '.config/fish/config.fish',
                '.local/bin']
SKIP = re.compile(r'^/etc/(\.updated|ld\.so\.cache|adjtime|resolv\.conf|mtab)$|/__pycache__/|\.sw[px]$|~$')
SENSITIVE = re.compile(r'^/etc/(passwd|shadow|group|gshadow|sudoers|doas\.conf|pam\.d|ssh/|security/|polkit-1|systemd/|'
                       r'init\.d|runit|sv/|ld\.so\.preload|ld\.so\.conf|cron|firewalld|ufw|nftables|iptables|hosts$|'
                       r'nsswitch|profile|xdg/autostart|modprobe\.d|modules-load\.d|NetworkManager|pacman|apt/|yum|dnf|'
                       r'zypp|apk/|hostowl)|/\.ssh/|^/usr/local/|/var/spool/cron|^/boot/|/autostart/|/systemd/user/|'
                       r'/\.bash|/\.z|/\.profile|/environment\.d/|/plasma-workspace/|/config\.fish$')
FAILURE = re.compile(r'authentication failure|incorrect password|Failed password|FAILED LOGIN|FAILED to authenticate|'
                     r'auth could not identify|martian', re.I)
# sudo -n probes, and the DHCP broadcasts that every kernel calls martian before it has an address
HARMLESS = re.compile(r'a password is required|martian.*255\.255\.255\.255')
PACKAGE_LOGS = {
    '/var/log/pacman.log': r'\] (installed|removed|upgraded|downgraded|reinstalled|Running) ?',
    '/var/log/dpkg.log': r'^\S+ \S+ (install|upgrade|remove|purge) ',
    '/var/log/dnf.rpm.log': r'(Installed|Upgraded|Erase|Removed|Reinstalled|Downgraded): ',
    '/var/log/dnf5.log': r'(Installed|Upgraded|Removed|Reinstalled|Downgraded|Executed) ',
    '/var/log/zypp/history': r'\|(install|remove *)\|',
    '/var/log/apk.log': r'(Installing|Upgrading|Purging|Replacing) ',
    '/var/log/emerge.log': r'(::: completed emerge|>>> unmerge success)'}
TEXT_LOGS = ['/var/log/auth.log', '/var/log/secure', '/var/log/messages', '/var/log/kern.log',
             '/var/log/socklog/everything/current']
PROTOS = {1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6', 47: 'GRE', 50: 'ESP', 132: 'SCTP'}
QTYPES = {1: 'A', 28: 'AAAA', 65: 'HTTPS', 12: 'PTR', 16: 'TXT', 33: 'SRV', 15: 'MX', 5: 'CNAME', 2: 'NS', 6: 'SOA'}
CGNAT = ipaddress.ip_network('100.64.0.0/10')
CLOSED = ('short connection', 'conexao curta')
SERVICE = ('service ', 'servico ')


def _(en, pt):
    return pt if cfg['language'] == 'pt' else en


def tag(t):
    return _(t, TAGS.get(t, t))


def rules(local=True, dns=True):
    """The nftables table. Every rule only logs, none has a verdict that drops."""
    g = 'group %s' % int(cfg['nflog_group'])
    here = 'fib daddr type { local, broadcast, multicast } ' if local else ''
    out = ['table inet %s {}' % TABLE, 'delete table inet %s' % TABLE, 'table inet %s {' % TABLE,
           '  counter arrived_total {', '  }', '  counter left_total {', '  }',
           '  chain saw_arrived {', '    type filter hook prerouting priority -150; policy accept;',
           '    iifname "lo" return']
    if dns:
        out.append('    udp sport 53 ct state established limit rate 300/second burst 600 packets '
                   'log prefix "dns" %s snaplen 1500' % g)
    out += ['    ' + here + 'ct state new counter name arrived_total',
            '    ' + here + 'ct state new limit rate 200/second burst 1000 packets log prefix "arrived" %s snaplen 96' % g,
            '    ' + here + 'ct state invalid limit rate 20/second burst 100 packets log prefix "stray" %s snaplen 96' % g,
            '  }', '  chain saw_passed {', '    type filter hook input priority 50; policy accept;',
            '    iifname != "lo" ct state new limit rate 2000/second burst 4000 packets log prefix "passed" %s snaplen 96' % g,
            '  }', '  chain saw_through {', '    type filter hook forward priority 50; policy accept;',
            '    ct state new limit rate 200/second burst 1000 packets log prefix "through" %s snaplen 96' % g,
            '  }', '  chain saw_left {', '    type filter hook output priority 50; policy accept;',
            '    oifname "lo" return', '    ct state new counter name left_total',
            '    ct state new limit rate 200/second burst 1000 packets log prefix "left" %s snaplen 96' % g, '  }', '}', '']
    return '\n'.join(out)


def now():
    return time.time()


def stamp(t=None):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now() if t is None else t))


def clean(s, n=400):
    """Text from outside must never break a line or send codes to the terminal."""
    s = ''.join(c if c.isprintable() else '?' for c in str(s))
    return s if len(s) <= n else s[:n] + '...'


def run(*cmd, **kw):
    """Returns (exit code, stdout, stderr). Never raises for a missing or slow command."""
    data = kw.get('data')
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding='utf-8', errors='replace')
    except OSError as e:
        return 127, '', str(e)
    try:
        out, err = p.communicate(data, timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return 124, '', 'timeout'
    return p.returncode, out, err


class Book:
    """One file per subject per day. Repeats are joined and floods are cut, and it says so."""

    def __init__(self, base):
        self.base, self.open, self.seen = base, {}, collections.OrderedDict()
        self.minute, self.lines, self.cut = 0, collections.Counter(), collections.Counter()
        self.disk_error = 0

    def _raw(self, name, line):
        day = time.strftime('%Y-%m-%d')
        f = self.open.get(name)
        try:
            if f is None or f[0] != day:
                if f:
                    f[1].close()
                folder = os.path.join(self.base, day[:7])
                os.makedirs(folder, mode=0o2750, exist_ok=True)
                path = os.path.join(folder, '%s-%s.log' % (day, _(name, FILES[name])))
                f = self.open[name] = (day, open(path, 'a', encoding='utf-8', errors='replace'))
            f[1].write(line + '\n')
        except OSError as e:
            if now() - self.disk_error > 600:
                self.disk_error = now()
                print('could not write:', e, file=sys.stderr, flush=True)

    def line(self, name, kind, text, t=None, limit=MAX_LINES_MIN):
        m = int(now() // 60)
        if m != self.minute:
            self.minute = m
            self.report_cut()
        if not (t and now() - t > 60):      # old journal lines, read after a boot, are not a flood
            if self.lines[name] >= limit:
                self.cut[name] += 1
                return
            self.lines[name] += 1
        self._raw(name, '%s  %-11s %s' % (stamp(t), tag(kind), clean(text)))

    def report_cut(self):
        for name, n in self.cut.items():
            self._raw(name, '%s  %-11s %s' % (stamp(), tag('WARNING'), _(
                '%d more lines in 1 minute were not written (flood)', 'mais %d linhas em 1 minuto nao foram escritas (enchente)') % n))
        self.lines.clear()
        self.cut.clear()

    def event(self, name, kind, text, key=None, t=None):
        """First time is written at once. Repeats become a count, once per hour."""
        k = (name, kind, key if key is not None else text)
        v = self.seen.get(k)
        if v:
            v[1] += 1
            v[3] = t or now()
            return False
        self.seen[k] = [now(), 0, text, t or now()]
        self.line(name, kind, text, t)
        if len(self.seen) > MAX_KEYS:
            self._close(*self.seen.popitem(last=False))
        return True

    def _close(self, k, v):
        if v[1]:
            self.line(k[0], k[1], '%s  [+%d %s %s]' % (v[2], v[1], _('times since', 'vezes desde'), stamp(v[0])[11:]), v[3], MAX_LINES_MIN * 10)    # counts survive a flood

    def alert(self, text, key=None, t=None):
        if self.event('alerts', 'ALERT', text, key, t):
            self.flush()

    def expire(self, everything=False):
        limit = now() - WINDOW
        while self.seen:
            k = next(iter(self.seen))
            if not everything and self.seen[k][0] > limit:
                break
            self._close(k, self.seen.pop(k))

    def flush(self):
        for name, (_day, f) in list(self.open.items()):
            try:
                f.flush()
            except OSError:
                self.open.pop(name, None)


# ---------- packets ----------

def attributes(b):
    i, out = 0, {}
    while i + 4 <= len(b):
        n, t = struct.unpack_from('=HH', b, i)
        if n < 4 or i + n > len(b):
            break
        out[t & 0x3fff] = b[i + 4:i + n]
        i += (n + 3) & ~3
    return out


def packet(p):
    """Returns ((protocol, source, port, destination, port), payload offset) or None."""
    if len(p) < 20:
        return None
    v = p[0] >> 4
    if v == 4:
        pr, o = p[9], (p[0] & 15) * 4
        src, dst = ipaddress.ip_address(p[12:16]), ipaddress.ip_address(p[16:20])
        if struct.unpack_from('>H', p, 6)[0] & 0x1fff:
            return (pr, src, 0, dst, 0), len(p)
    elif v == 6 and len(p) >= 40:
        pr, o = p[6], 40
        src, dst = ipaddress.ip_address(p[8:24]), ipaddress.ip_address(p[24:40])
        for _i in range(6):
            if pr not in (0, 43, 60) or o + 2 > len(p):
                break
            pr, o = p[o], o + (p[o + 1] + 1) * 8
    else:
        return None
    if pr in (6, 17, 132) and len(p) >= o + 4:
        sp, dp = struct.unpack_from('>HH', p, o)
        return (pr, src, sp, dst, dp), o + 8
    if pr in (1, 58) and len(p) > o:
        return (pr, src, 0, dst, p[o]), o
    return (pr, src, 0, dst, 0), o


def dns_name(b, i):
    """Reads a name, following compression at most 20 times. Returns (name, next offset)."""
    parts, end, jumps = [], None, 0
    while True:
        n = b[i]
        if n & 0xc0 == 0xc0:
            if end is None:
                end = i + 2
            i = (n & 0x3f) << 8 | b[i + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError('loop')
        elif n == 0:
            return '.'.join(parts) or '.', end if end is not None else i + 1
        else:
            parts.append(b[i + 1:i + 1 + n].decode('ascii', 'replace'))
            i += n + 1
            if len(parts) > 128:
                raise ValueError('long')


def dns_reply(b):
    """Returns (name, type, rcode, [answers]) of a DNS reply, or None."""
    answers = None
    try:
        flags, qd, an = struct.unpack_from('>HHH', b, 2)
        if not flags & 0x8000 or qd != 1:
            return None
        name, i = dns_name(b, 12)
        qtype, answers = struct.unpack_from('>H', b, i)[0], []
        i += 4
        for _i in range(min(an, 30)):
            _n, i = dns_name(b, i)
            t, _c, _ttl, size = struct.unpack_from('>HHIH', b, i)
            i += 10
            if t in (1, 28) and size in (4, 16) and i + size <= len(b):
                answers.append(str(ipaddress.ip_address(b[i:i + size])))
            elif t in (5, 12):
                answers.append(dns_name(b, i)[0])
            i += size
    except (IndexError, struct.error, ValueError):
        if answers is None:
            return None
    return name, qtype, flags & 15, answers


class Nflog:
    """Reads the packets that the nftables rules hand over."""

    def __init__(self, group):
        s = self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 2 ** 20)
        s.bind((0, 0))
        self._config(group, 1, struct.pack('=B', 1))
        self._config(group, 2, struct.pack('>IBx', 1500, 2))
        self._config(group, 4, struct.pack('>I', 10))
        s.setblocking(False)

    def _config(self, group, kind, data):
        a = struct.pack('=HH', 4 + len(data), kind) + data
        a += b'\0' * (-len(a) % 4)
        body = struct.pack('>BBH', 0, 0, group) + a
        self.s.send(struct.pack('=IHHII', 16 + len(body), (4 << 8) | 1, 5, 1, 0) + body)
        r = self.s.recv(65536)
        if struct.unpack_from('=H', r, 4)[0] == 2:
            e = -struct.unpack_from('=i', r, 16)[0]
            if e:
                raise OSError(e, 'NFLOG group %d: %s' % (group, os.strerror(e)))

    def read(self):
        """Everything that arrived. Returns (list, lost some)."""
        out, lost = [], False
        for _i in range(200):
            try:
                b = self.s.recv(262144)
            except BlockingIOError:
                break
            except OSError as e:
                if e.errno == 105:
                    lost = True
                    continue
                raise
            i = 0
            while i + 16 <= len(b):
                n, t = struct.unpack_from('=IH', b, i)
                if n < 16:
                    break
                if t == 4 << 8:
                    a = attributes(b[i + 20:i + n])
                    raw = a.get(9, b'')
                    p = packet(raw)
                    if p:
                        num = [struct.unpack('>I', a[k])[0] if k in a else None for k in (4, 5, 11)]
                        mac = ''
                        if 8 in a and a[8][:2] == b'\0\6':
                            mac = ':'.join('%02x' % x for x in a[8][4:10])
                        prefix = a.get(10, b'').rstrip(b'\0').decode('ascii', 'replace')
                        out.append((prefix, p[0], num[0], num[1], num[2], mac, raw[p[1]:] if prefix == 'dns' else b''))
                i += (n + 3) & ~3
        return out, lost


# ---------- which program ----------

class Programs:
    """Links a local port to its program. Looks at the busiest programs first instead of all of /proc."""

    def __init__(self):
        self.busy, self.last, self.map = collections.Counter(), 0, {}

    @staticmethod
    def sockets():
        t = {}
        for name, pr in (('tcp', 6), ('tcp6', 6), ('udp', 17), ('udp6', 17)):
            try:
                with open('/proc/net/' + name, encoding='utf-8', errors='replace') as f:
                    next(f)
                    for l in f:
                        c = l.split()
                        if c[9] != '0':
                            t.setdefault((pr, int(c[1].rsplit(':', 1)[1], 16)), (c[9], c[1], c[3]))
            except (OSError, StopIteration):
                pass
        return t

    @staticmethod
    def name(pid):
        try:
            exe = os.path.basename(os.readlink('/proc/%s/exe' % pid)).replace(' (deleted)', '')
            if re.match(r'^[\d.]+$', exe):              # some programs are installed under their version number
                with open('/proc/%s/comm' % pid, encoding='utf-8', errors='replace') as f:
                    exe = '%s %s' % (f.read().strip(), exe)
            if exe.startswith(('python', 'node', 'java', 'bash', 'sh', 'electron', 'wine', 'perl', 'ruby', 'busybox')):
                with open('/proc/%s/cmdline' % pid, 'rb') as f:
                    args = f.read(2000).split(b'\0')[1:]
                what = next((a for a in args if a and (a == b'-c' or not a.startswith(b'-'))), b'')
                exe += ' ' + os.path.basename(what.decode('utf-8', 'replace').replace('\\', '/'))[:40]
            return exe.strip()
        except OSError:
            try:
                with open('/proc/%s/comm' % pid, encoding='utf-8', errors='replace') as f:
                    return f.read().strip()
            except OSError:
                return '?'

    @staticmethod
    def inodes(pid):
        try:
            for fd in os.listdir('/proc/%s/fd' % pid):
                try:
                    l = os.readlink('/proc/%s/fd/%s' % (pid, fd))
                except OSError:
                    continue
                if l.startswith('socket:['):
                    yield l[8:-1]
        except OSError:
            return

    def find(self, want):
        """want is a set of inodes. Returns {inode: 'program[pid]'}."""
        out = {i: self.map[i] for i in want if i in self.map}
        missing = want - out.keys()
        for pid, _n in self.busy.most_common(12):
            if not missing:
                break
            self._take(pid, missing, out)
        if missing and now() - self.last > 1.5:
            self.last = now()
            self.map.clear()
            for p in os.listdir('/proc'):
                if p.isdigit():
                    self._take(p, missing, out)
                    if not missing:
                        break
        if len(self.map) > 5000:
            self.map.clear()
        return out

    def _take(self, pid, missing, out):
        found = missing.intersection(self.inodes(pid))
        if found:
            label = '%s[%s]' % (self.name(pid), pid)
            self.busy[pid] += len(found)
            for i in found:
                out[i] = self.map[i] = label
            missing -= found
        elif pid in self.busy and not os.path.exists('/proc/' + pid):
            del self.busy[pid]


# ---------- service ----------

class Source:
    """A command that stays open sending lines. If it dies it is started again."""

    def __init__(self, name, cmd, handle):
        self.name, self.cmd, self.handle, self.p, self.buf, self.back = name, cmd, handle, None, b'', 0


class Service:
    def __init__(self, base, testing=False):
        self.base, self.testing = base, testing
        self.book, self.programs = Book(base), Programs()
        self.sel = selectors.DefaultSelector()
        self.waiting, self.passed, self.through, self.leaving = collections.deque(), {}, {}, []
        self.names = collections.OrderedDict()     # address -> name seen in DNS
        self.talked = collections.OrderedDict()    # (address, port) -> last program
        self.ports, self.ifs, self.sources, self.stop = {}, {}, [], False
        self.routers, self.nets, self.mine = {}, [], set()
        self.next_net, self.firewall, self.use_monitor = 0, None, False
        self.state = self.load('state.json')
        self.files = self.load('files.json')

    def load(self, name):
        try:
            with open(os.path.join(self.base, '.state', name), encoding='utf-8', errors='replace') as f:
                v = json.load(f)
            return v if isinstance(v, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self, name, data):
        path = os.path.join(self.base, '.state', name)
        try:
            os.makedirs(os.path.dirname(path), mode=0o2750, exist_ok=True)
            with open(path + '.new', 'w', encoding='utf-8', errors='replace') as f:
                json.dump(data, f)
            os.replace(path + '.new', path)
        except OSError as e:
            print('could not save state:', e, file=sys.stderr, flush=True)

    # --- who is who ---
    def iface(self, i):
        if i is None:
            return '?'
        if i not in self.ifs:
            try:
                self.ifs[i] = socket.if_indextoname(i)
            except OSError:
                return 'if%d' % i
        return self.ifs[i]

    def who(self, ip):
        s = str(ip)
        if s in self.mine:
            r = _('this machine', 'este PC')
        elif s in self.routers:
            r = _('router', 'roteador')
        elif ip.is_multicast or s == '255.255.255.255' or any(
                n.version == 4 and n.prefixlen < 31 and ip == n.broadcast_address for n in self.nets):
            r = _('group or broadcast', 'grupo ou broadcast')
        elif ip.is_link_local or any(n.version == ip.version and ip in n for n in self.nets):
            r = _('local network', 'rede local')
        elif ip.is_private or (ip.version == 4 and ip in CGNAT):
            r = _('private network or VPN', 'rede privada ou VPN')
        else:
            r = 'internet'
        n = self.names.get(s)
        return '%s, %s' % (r, n) if n else r

    def look_network(self):
        """Router, local networks and DNS servers. A change becomes an alert."""
        routes = run('ip', 'route')[1].splitlines() + run('ip', '-6', 'route')[1].splitlines()
        near, addr = run('ip', 'neigh')[1], run('ip', '-o', 'addr')[1]
        self.mine = set(re.findall(r' inet6? ([0-9a-fA-F.:]+)', addr))
        nets, gws = [], {}
        for r in routes:
            c = r.split()
            if not c:
                continue
            if c[0] == 'default' and 'via' in c:
                gws[c[c.index('via') + 1]] = c[c.index('dev') + 1] if 'dev' in c else '?'
            elif '/' in c[0] and 'via' not in c:
                try:
                    nets.append(ipaddress.ip_network(c[0]))
                except ValueError:
                    pass
        self.nets, self.routers = nets, gws
        macs = {}
        for l in near.splitlines():
            c = l.split()
            if 'lladdr' in c:
                macs[c[0]] = c[c.index('lladdr') + 1]
        known = self.state.setdefault('routers', {})
        for g, dev in gws.items():
            mac = macs.get(g)
            if not mac:
                continue
            if g not in known:
                self.book.line('network', 'ROUTER', _('%s on %s, MAC %s', '%s em %s, MAC %s') % (g, dev, mac))
            elif known[g] != mac:
                self.book.alert(_(
                    'The MAC of router %s changed from %s to %s. Normal if the router or the network was changed, '
                    'otherwise someone may be in the middle',
                    'O MAC do roteador %s mudou de %s para %s. Normal se voce trocou de roteador ou de rede, '
                    'senao alguem pode estar no meio') % (g, known[g], mac))
            known[g] = mac
        for ip, mac in macs.items():
            self.neighbour(ip, mac)
        dns = []
        for path in ('/run/systemd/resolve/resolv.conf', '/etc/resolv.conf'):
            try:
                with open(path, encoding='utf-8', errors='replace') as f:
                    dns = sorted({l.split()[1] for l in f if l.startswith('nameserver') and len(l.split()) > 1})
            except OSError:
                continue
            if dns:
                break
        old = self.state.get('dns')
        if dns and old != dns:
            if old:
                self.book.alert(_('DNS servers changed from %s to %s', 'Servidores DNS mudaram de %s para %s') %
                                (', '.join(old), ', '.join(dns)))
            else:
                self.book.line('network', 'DNS', _('servers in use %s', 'servidores em uso %s') % ', '.join(dns))
            self.state['dns'] = dns

    def neighbour(self, ip, mac):
        v = self.state.setdefault('devices', {})
        if mac not in v:
            if len(v) < 5000:
                v[mac] = [ip]
            self.book.event('network', 'DEVICE', _('first contact with %s, address %s',
                                                   'primeiro contato com %s, IP %s') % (mac, ip))
        elif ip not in v[mac] and not ip.startswith('fe80'):
            self.book.event('network', 'DEVICE', _('%s also uses %s', '%s tambem usa %s') % (mac, ip))
            v[mac] = v[mac][-30:] + [ip]

    # --- packets ---
    def packets(self):
        events, lost = self.nflog.read()
        if lost:
            self.book.event('incoming', 'WARNING', _(
                'packets came faster than they could be read, some were not written down',
                'chegou pacote mais rapido do que deu pra ler, alguns nao foram anotados'))
        t, left = now(), False
        for prefix, p, iif, oif, uid, mac, data in events:
            if prefix == 'arrived':
                self.waiting.append((t, p, iif, mac))
            elif prefix == 'passed':
                self.passed[p] = t
            elif prefix == 'through':
                self.through[p[:3]] = t
                self.forwarded(p, iif, oif)
            elif prefix == 'stray':
                self.stray(p)
            elif prefix == 'dns':
                self.dns_packet(data)
            elif prefix == 'left':
                self.leaving.append((t, p, oif, uid, None))
                left = True
        if left:
            self.departures()

    def stray(self, p):
        pr, src, sp, _dst, _dp = p
        prog = self.talked.get((str(src), sp))
        extra = _('left over from a connection opened by %s', 'resto de conexao que o %s abriu') % prog if prog else \
            _('does not belong to any open connection', 'nao pertence a nenhuma conexao aberta')
        self.book.event('incoming', 'STRAY', _('%s from %s port %s (%s), %s', '%s de %s porta %s (%s), %s') % (
            PROTOS.get(pr, pr), src, sp, self.who(src), extra), ('stray', pr, str(src), sp))

    def target(self, pr, dp):
        if pr in (1, 58):
            if (pr, dp) in ((1, 8), (58, 128)):
                return 'ping'
            return _('type %d', 'tipo %d') % dp
        if pr not in (6, 17):
            return ''
        r = _('port %d', 'porta %d') % dp
        try:
            r += ' (%s)' % socket.getservbyport(dp, 'tcp' if pr == 6 else 'udp')
        except OSError:
            pass
        return r

    def forwarded(self, p, iif, oif):
        pr, src, _sp, dst, dp = p
        self.book.event('outgoing', 'FORWARDED', _('%s from %s (%s) to %s (%s) %s, %s to %s',
                                                   '%s de %s (%s) para %s (%s) %s, %s para %s') % (
            PROTOS.get(pr, pr), src, self.iface(iif), dst, self.who(dst), self.target(pr, dp), self.iface(iif), self.iface(oif)),
            (pr, str(src), str(dst), dp))

    def arrivals(self, everything=False):
        """A packet that reached the input hook after the firewall was allowed. One that did not, was blocked."""
        t = now()
        while self.waiting and (everything or t - self.waiting[0][0] > 1):
            when, p, iif, mac = self.waiting.popleft()
            pr, src, _sp, dst, dp = p
            ok, sent_on = p in self.passed, p[:3] in self.through
            who = self.who(src)
            echo = str(src) in self.mine and not mac
            kind = 'ECHO' if echo else 'ALLOWED' if ok else 'FORWARDED' if sent_on else 'BLOCKED'
            ether = ', MAC %s' % mac if mac and not who.startswith('internet') else ''
            self.book.event('incoming', kind, _('%s from %s (%s%s) to %s %s on %s', '%s de %s (%s%s) para %s %s em %s') % (
                PROTOS.get(pr, pr), src, who, ether, dst, self.target(pr, dp), self.iface(iif)),
                (pr, str(src), str(dst), dp), when)
            if (ok or sent_on) and pr in (6, 17) and who.startswith('internet'):
                self.book.alert(_(
                    'The firewall ALLOWED a connection from the internet to %s port %d. The first one came from %s. '
                    'All of them are in the incoming file',
                    'O firewall LIBEROU entrada vinda da internet na porta %s %d. A primeira veio de %s. '
                    'Todas estao no arquivo entrada') % (PROTOS[pr], dp, src), ('allowed', pr, dp), when)
            if kind == 'BLOCKED' and pr in (6, 17) and not dst.is_multicast:
                start, tried = self.ports.get(src, (when, None))
                if tried is None or when - start > 60:
                    start, tried = when, set()
                tried.add((pr, dp))
                self.ports[src] = (start, tried)
                if len(tried) == 10:
                    self.book.alert(_('Port scan. %s (%s) tried 10 different ports in less than 1 minute. Blocked',
                                      'Varredura de portas. %s (%s) tentou 10 portas diferentes em menos de 1 minuto. Bloqueado')
                                    % (src, who), ('scan', str(src)), when)
        if not self.waiting:
            self.passed.clear()
            self.through.clear()
        elif len(self.passed) > 20000:
            self.passed = {k: v for k, v in self.passed.items() if t - v < 3}
        if len(self.ports) > 2000:
            self.ports.clear()

    def departures(self):
        """Links each outgoing connection to its program. Unknown ones wait up to 12 s for another try."""
        batch, self.leaving = self.leaving, []
        table, limit = self.programs.sockets(), now() - 12
        inode = [e[4] or table.get((e[1][0], e[1][2]), (None,))[0] for e in batch]
        want = {i for i in inode if i}
        alive = {v[0] for v in table.values()}
        found = self.programs.find(want) if want else {}
        for (t, p, oif, uid, _i), i in zip(batch, inode):
            pr, _src, _sp, dst, dp = p
            prog = found.get(i)
            if not prog and uid is not None and (i in alive or not 0 < uid < 1000) and t > limit and not self.stop:
                self.leaving.append((t, p, oif, uid, i))
                continue
            if not prog:
                if uid is None:
                    prog = 'kernel'
                else:
                    try:
                        owner = pwd.getpwuid(uid).pw_name
                    except KeyError:
                        owner = str(uid)
                    other = self.talked.get((str(dst), dp))
                    if 0 < uid < 1000:
                        prog = _('service %s', 'servico %s') % owner
                    elif other and not other.startswith(CLOSED + SERVICE):
                        prog = _('%s (probably)', '%s (provavel)') % other
                    else:
                        prog = _('short connection (user %s)', 'conexao curta (usuario %s)') % owner
            short = re.sub(r' \((probably|provavel)\)$', '', prog.split('[')[0])
            where = _(' port %d', ' porta %d') % dp if pr in (6, 17) else ''
            self.book.event('outgoing', 'OUT', _('%s to %s%s %s (%s) on %s', '%s para %s%s %s (%s) por %s') % (
                prog, dst, where, PROTOS.get(pr, pr), self.who(dst), self.iface(oif)), (short, pr, str(dst), dp), t)
            k = (str(dst), dp)
            if not short.startswith(CLOSED) or k not in self.talked:
                self.talked[k] = short
            self.talked.move_to_end(k)
            if len(self.talked) > MAX_KEYS:
                self.talked.popitem(last=False)

    # --- DNS ---
    def dns_event(self, name, types, ok, answers, error=''):
        name = clean(name, 200)
        for a in answers:
            try:
                ipaddress.ip_address(a)
            except ValueError:
                continue
            self.names[a] = name
            self.names.move_to_end(a)
            if len(self.names) > MAX_KEYS:
                self.names.popitem(last=False)
        r = (', '.join(answers[:6]) or _('no address', 'sem endereco')) if ok else error
        self.book.event('dns', 'QUERY' if ok else 'FAILED', '%s %s = %s' % (name, types, r), (name, types))

    def dns_packet(self, data):
        r = dns_reply(data)
        if r:
            self.dns_event(r[0], QTYPES.get(r[1], str(r[1])), r[2] == 0, r[3],
                           {3: 'NXDOMAIN', 2: 'SERVFAIL', 5: 'REFUSED'}.get(r[2], 'rcode %d' % r[2]))

    def dns_monitor(self, l):
        try:
            j = json.loads(l)
        except ValueError:
            return
        asked = isinstance(j, dict) and (j.get('question') or j.get('collectedQuestions'))
        if not isinstance(asked, list):
            return
        answers, names = [], []
        for a in j.get('answer') or []:
            rr = a.get('rr') or {}
            if isinstance(rr.get('address'), list):
                try:
                    answers.append(str(ipaddress.ip_address(bytes(rr['address']))))
                except ValueError:
                    pass
            elif isinstance(rr.get('name'), str):
                names.append(rr['name'])
        types = '/'.join(sorted({QTYPES.get(q.get('type'), str(q.get('type'))) for q in asked}))
        error = str(j.get('state') or '?') + (' rcode %s' % j['rcode'] if j.get('rcode') else '')
        self.dns_event(asked[0].get('name') or '.', types, j.get('state') == 'success', answers + names, error)

    # --- system log ---
    def message(self, ident, text, t=None):
        text = clean(' '.join((text.splitlines() or [''])[0].split()) if ident == 'systemd-coredump' else ' '.join(text.split()))
        key = (ident, re.sub(r'\d+', '#', text) if ident in ('polkitd', 'chromoting') else text)
        self.book.event('system', ident[:11], text, key, t)
        if FAILURE.search(text) and not HARMLESS.search(text):
            self.book.alert('%s. %s' % (ident, text), key, t)

    def journal(self, l):
        try:
            j = json.loads(l)
        except ValueError:
            return
        if j.get('__CURSOR'):
            self.state['cursor'] = j['__CURSOR']
        m = j.get('MESSAGE')
        if isinstance(m, list):
            m = bytes(m).decode('utf-8', 'replace')
        if m:
            self.message(j.get('SYSLOG_IDENTIFIER', '?'), m, int(j.get('__REALTIME_TIMESTAMP', 0)) / 1e6 or None)

    def textlog(self, l):
        """A line of a classic syslog file, for machines without systemd."""
        m = re.search(r'(?:^|\s)([\w./-]+?\]?)(?:\[\d+\])?: (.*)', l[14:])
        if m and m.group(1).split('/')[-1] in IDENTS:
            self.message(m.group(1).split('/')[-1], m.group(2))

    def monitor(self, l):
        l = l.strip()
        if not l:
            return
        soon = now() + 2
        if l.startswith('[NEIGH]'):
            c = l[7:].split()
            if 'lladdr' in c and c[0] != 'Deleted':
                self.neighbour(c[0], c[c.index('lladdr') + 1])
                self.next_net = min(self.next_net, soon)
            return
        self.ifs.clear()
        l = re.sub(r'(valid_lft|preferred_lft|expires) \w+', '', l.replace('\\', ' '))
        self.book.event('network', 'CHANGED', ' '.join(l.split()))
        self.next_net = min(self.next_net, soon)

    # --- periodic checks ---
    def listening(self):
        table, want = self.programs.sockets(), {}
        for (pr, port), (inode, end, st) in table.items():
            h = end.rsplit(':', 1)[0]
            local = len(h) == 8 and h.endswith('7F') or h == '0' * 24 + '01000000' or \
                h.startswith('0' * 16 + 'FFFF0000') and h.endswith('7F')
            if not local and st == ('0A' if pr == 6 else '07'):
                want[inode] = (pr, port)
        known = self.state.setdefault('listening', {})
        first = not known
        found = self.programs.find(set(want)) if want else {}
        for inode, (pr, port) in want.items():
            prog = found.get(inode, _('kernel (WireGuard tunnel or similar)', 'kernel (tunel WireGuard ou parecido)')).split('[')[0]
            k = '%s %s %s' % (PROTOS[pr], port if port < 32768 else 'high', prog)
            if k not in known:
                known[k] = stamp()
                text = _('%s opened port %d %s to the network', '%s abriu a porta %d %s para a rede') % (prog, port, PROTOS[pr])
                self.book.line('changes', 'PORT', text)
                if pr == 6 and not first:
                    self.book.alert(text + _('. The firewall still decides who gets in', '. O firewall ainda decide quem entra'), k)

    def modules(self):
        try:
            with open('/proc/modules', encoding='utf-8', errors='replace') as f:
                m = {l.split()[0] for l in f}
        except OSError:
            return
        before = set(self.state.get('modules', []))
        if before:
            for n in sorted(m - before):
                self.book.line('changes', 'MODULE', _('kernel loaded %s', 'kernel carregou %s') % n)
        self.state['modules'] = sorted(before | m)

    @staticmethod
    def fingerprint(st, path):
        if os.path.islink(path):
            return 'link ' + os.readlink(path)
        if st.st_size > 32 * 2 ** 20:
            return '%d bytes' % st.st_size
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]

    def watch_list(self):
        out = WATCHED + [w for w in cfg['watch'].split() if w.startswith('/')]
        for u in pwd.getpwall():
            if (u.pw_uid == 0 or 1000 <= u.pw_uid < 60000) and u.pw_dir.count('/') >= 1 and u.pw_dir != '/':
                out += [os.path.join(u.pw_dir, h) for h in WATCHED_HOME]
        seen, unique = set(), []
        for w in out:           # /boot/EFI and /boot/efi are the same folder on FAT
            try:
                st = os.stat(w)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) not in seen:
                seen.add((st.st_dev, st.st_ino))
                unique.append(w)
        return unique

    def check_files(self):
        old, new = self.files, {}

        def look(path):
            if SKIP.search(path) or path in new:
                return
            try:
                st = os.lstat(path)
                if not (os.path.islink(path) or os.path.isfile(path)):
                    return
                mark = [st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_mode, st.st_uid]
                a = old.get(path)
                new[path] = a if a and a[0] == mark else [mark, self.fingerprint(st, path)]
            except OSError:
                pass
        for root in self.watch_list():
            if os.path.isfile(root):
                look(root)
            for folder, dirs, files in os.walk(root):
                for a in files + [x for x in dirs if os.path.islink(os.path.join(folder, x))]:
                    look(os.path.join(folder, a))
        alerts = []
        if old:
            for path in sorted(new.keys() | old.keys()):
                a, n = old.get(path), new.get(path)
                if a == n:
                    continue
                if a is None:
                    what = 'NEW'
                elif n is None:
                    what = 'REMOVED'
                elif a[1] != n[1]:
                    what = 'MODIFIED'
                elif a[0][3:] != n[0][3:]:
                    what = 'MODE'
                else:
                    continue
                extra = _(' (owner %d, mode %o)', ' (dono %d, modo %o)') % (n[0][4], n[0][3] & 0o7777) if n else ''
                self.book.line('changes', what, path + extra)
                if SENSITIVE.search(path):
                    alerts.append(_('Sensitive file %s. %s%s', 'Arquivo sensivel %s. %s%s') % (tag(what).lower(), path, extra))
        for a in alerts[:10]:
            self.book.alert(a)
        if len(alerts) > 10:
            self.book.alert(_(
                '%d more sensitive files changed at the same time, usually a system update. The list is in the changes file',
                'Mais %d arquivos sensiveis mudaram ao mesmo tempo, em geral e atualizacao do sistema. '
                'A lista esta no arquivo mudancas') % (len(alerts) - 10), 'many%d' % int(now()))
        if new != old:
            self.files = new
            self.save('files.json', new)

    def packages(self):
        pos = self.state.setdefault('packages', {})
        for path, pattern in PACKAGE_LOGS.items():
            try:
                size = os.path.getsize(path)
                start = pos.get(path)
                if start is not None and size != start:
                    with open(path, encoding='utf-8', errors='replace') as f:
                        f.seek(start if size > start else 0)
                        for l in f:
                            if re.search(pattern, l):
                                self.book.line('changes', 'PACKAGE', l.strip())
                pos[path] = size
            except OSError:
                if path not in pos and os.path.isdir(os.path.dirname(path)):
                    pos[path] = 0

    def totals(self):
        text = run('nft', 'list', 'table', 'inet', TABLE)[1]
        n = {k: v for k, v in re.findall(r'counter (\w+) \{\s*packets (\d+)', text)}
        self.book.line('incoming', 'TOTAL', _('%s new packets arrived since the log started',
                                              '%s pacotes novos chegaram desde que o registro ligou') % n.get('arrived_total', '?'))
        self.book.line('outgoing', 'TOTAL', _('%s new connections left since the log started',
                                              '%s conexoes novas sairam desde que o registro ligou') % n.get('left_total', '?'))

    def which_firewall(self):
        tables = run('nft', 'list', 'tables')[1]
        if re.search(r'\bfirewalld\b', tables):
            return 'firewalld'
        try:
            with open('/etc/ufw/ufw.conf', encoding='utf-8', errors='replace') as f:
                if re.search(r'^ENABLED=yes', f.read(), re.M):
                    return 'ufw'
        except OSError:
            pass
        others = [l.split()[1:] for l in tables.splitlines() if l.startswith('table') and l.split()[-1] != TABLE]
        for t in others:
            if len(t) == 2 and 'hook input' in run('nft', 'list', 'table', *t)[1]:
                return 'nftables'
        try:
            with open('/proc/net/ip_tables_names', encoding='utf-8', errors='replace') as f:
                if f.read().strip():
                    return 'iptables'
        except OSError:
            pass
        return None

    def guard(self):
        """If someone wipes nftables, puts the logging rules back and says so. Watches the firewall too."""
        tables = run('nft', 'list', 'tables')[1]
        if not re.search(r'inet %s\b' % TABLE, tables):
            self.book.alert(_('The logging rules disappeared from nftables. They were put back',
                              'As regras de registro sumiram do nftables. Recoloquei'), 'rules%d' % int(now()))
            self.load_rules()
        if self.firewall in ('firewalld', 'ufw') and self.which_firewall() != self.firewall:
            self.book.alert(_('The firewall (%s) is OFF', 'O firewall (%s) esta DESLIGADO') % self.firewall, 'firewall off')
        elif self.firewall not in ('firewalld', 'ufw'):
            self.firewall = self.which_firewall()

    def load_rules(self):
        error = ''
        for local in (True, False):
            code, _out, error = run('nft', '-f', '/dev/stdin', data=rules(local, not self.use_monitor))
            if code == 0:
                return
        raise RuntimeError('nft: ' + error.strip()[:500])

    def housekeeping(self):
        """Runs in a thread. Copies closed journals if asked, compresses and deletes what passed the limits."""
        try:
            for f in glob.glob('/var/log/journal/*/*@*.journal*') if cfg['copy_journal'] == 'yes' else []:
                folder = os.path.join(self.base, 'journal', f.split('/')[-2])
                to = os.path.join(folder, os.path.basename(f).rstrip('~'))
                if os.path.exists(to):
                    continue
                os.makedirs(folder, mode=0o2750, exist_ok=True)
                with open(f, 'rb') as a, open(to + '.part', 'wb') as b:
                    while True:
                        block = a.read(2 ** 20)
                        if not block:
                            break
                        b.write(block)
                    b.flush()
                    os.fdatasync(b.fileno())
                    for x in (a, b):        # do not keep the copy in memory
                        os.posix_fadvise(x.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                os.utime(to + '.part', (os.path.getatime(f), os.path.getmtime(f)))
                os.rename(to + '.part', to)
            for f in glob.glob(self.base + '/20??-??/*.log'):
                if os.path.getmtime(f) < now() - 2 * 86400:
                    with open(f, 'rb') as a, gzip.open(f + '.gz', 'wb', 6) as b:
                        shutil.copyfileobj(a, b)
                    os.utime(f + '.gz', (os.path.getmtime(f),) * 2)
                    os.unlink(f)
            for pattern, top, days in (('/20??-??/*.gz', float(cfg['max_text_gb']), int(cfg['keep_days'])),
                                       ('/journal/*/*.journal', float(cfg['max_journal_gb']), 3650)):
                fs = sorted(glob.glob(self.base + pattern), key=os.path.getmtime)
                total = sum(map(os.path.getsize, fs))
                for f in fs:
                    if total <= top * 2 ** 30 and os.path.getmtime(f) > now() - days * 86400:
                        break
                    total -= os.path.getsize(f)
                    os.unlink(f)
        except OSError as e:
            print('housekeeping:', e, file=sys.stderr, flush=True)

    # --- main loop ---
    def start(self, s):
        try:
            s.p = subprocess.Popen(s.cmd(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        except OSError:
            s.back = now() + 30
            return
        os.set_blocking(s.p.stdout.fileno(), False)
        s.buf = b''
        self.sel.register(s.p.stdout, selectors.EVENT_READ, s)

    def read(self, s):
        try:
            b = os.read(s.p.stdout.fileno(), 262144)
        except BlockingIOError:
            return
        if not b:
            self.sel.unregister(s.p.stdout)
            s.p.stdout.close()
            s.p.wait()
            s.p, s.back = None, now() + 5
            self.book.event('system', 'WARNING', _('reading %s stopped, trying again in 5 seconds',
                                                   'a leitura de %s parou, volta em 5 segundos') % s.name)
            return
        parts = (s.buf + b).split(b'\n')
        s.buf = parts.pop()[-2 ** 20:]
        for l in parts:
            try:
                s.handle(l.decode('utf-8', 'replace'))
            except Exception as e:      # one odd line must not stop the log
                self.book.event('system', 'WARNING', _('line from %s not understood (%s)', 'linha de %s que nao entendi (%s)')
                                % (s.name, type(e).__name__))

    def journal_cmd(self):
        c = ['journalctl', '-f', '-o', 'json', '--no-pager', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER']
        c += ['--after-cursor=' + self.state['cursor']] if self.state.get('cursor') else ['-b', '--no-tail']
        return c + ['SYSLOG_IDENTIFIER=' + i for i in IDENTS]

    def choose_sources(self):
        self.sources = [Source('network', lambda: ['ip', '-o', 'monitor', 'label', 'link', 'address', 'route', 'neigh'], self.monitor)]
        try:
            with open('/etc/resolv.conf', encoding='utf-8', errors='replace') as f:
                stub = re.search(r'^nameserver\s+127\.0\.0\.5[34]', f.read(), re.M)
        except OSError:
            stub = None
        self.use_monitor = bool(stub and os.path.exists('/run/systemd/resolve/io.systemd.Resolve.Monitor'))
        if self.use_monitor:
            self.sources.append(Source('dns', lambda: ['resolvectl', 'monitor', '--json=short'], self.dns_monitor))
        if self.testing:
            return
        if os.path.isdir('/run/systemd/system'):
            self.sources.append(Source('journal', self.journal_cmd, self.journal))
        else:
            logs = [l for l in TEXT_LOGS if os.path.exists(l)]
            if logs:
                self.sources.append(Source('syslog', lambda: ['tail', '-n', '0', '-F'] + logs, self.textlog))
            else:
                self.book.line('system', 'WARNING', _(
                    'no system log was found, so logins and sudo are not written here. Install a syslog program such as rsyslog',
                    'nenhum log de sistema encontrado, entao logins e sudo nao aparecem aqui. Instale um syslog como o rsyslog'))

    def save_state(self, stopped=False):
        self.state.update(alive=now(), stopped=stopped, version=VERSION)
        self.save('state.json', self.state)

    def run(self):
        r, w = os.pipe()
        for fd in (r, w):
            os.set_blocking(fd, False)
        signal.set_wakeup_fd(w)
        for s in (signal.SIGTERM, signal.SIGINT):
            signal.signal(s, lambda *_a: setattr(self, 'stop', True))
        alive = self.state.get('alive')
        self.book.line('alerts', 'STARTED', _('log started', 'registro comecou') + (
            _(', it was off since %s', ', estava parado desde %s') % stamp(alive) if alive else _(' for the first time', ' pela primeira vez')))
        self.nflog = Nflog(int(cfg['nflog_group']))
        self.choose_sources()
        self.load_rules()
        self.firewall = self.which_firewall()
        self.book.line('network', 'FIREWALL', self.firewall or _(
            'none was recognized, so nothing blocks connections to open ports',
            'nenhum reconhecido, entao nada barra conexoes em portas abertas'))
        self.sel.register(self.nflog.s, selectors.EVENT_READ, self.nflog)
        self.sel.register(r, selectors.EVENT_READ, None)
        self.look_network()
        self.next_net = now() + 300
        for s in self.sources:
            self.start(s)
        due = {'minute': 0, 'files': 0, 'hour': now() + 3600, 'clean': now() + 60, 'flush': 0, 'early': now() + 5}
        while not self.stop:
            for k, _e in self.sel.select(1 if self.waiting or self.leaving else 5):
                if k.data is self.nflog:
                    self.packets()
                elif k.data is not None:
                    self.read(k.data)
            self.arrivals()
            t = now()
            if self.leaving and t - self.programs.last > 1.5:
                self.departures()
            for s in self.sources:
                if s.p is None and t >= s.back:
                    self.start(s)
            if t >= self.next_net:
                self.next_net = t + 300
                self.look_network()
            if t >= due['early']:           # keeps the place in the journal soon after the start
                due['early'] = float('inf')
                self.save_state()
            if t >= due['minute']:
                due['minute'] = t + (5 if self.testing else 60)
                self.listening()
                self.modules()
                self.packages()
                self.guard()
                self.book.expire()
                self.save_state()
            if t >= due['files']:
                due['files'] = t + 600
                self.check_files()
            if t >= due['hour']:
                due['hour'] = t + 3600
                self.totals()
            if t >= due['clean']:
                due['clean'] = t + 6 * 3600
                threading.Thread(target=self.housekeeping, daemon=True).start()
            if t >= due['flush']:
                due['flush'] = t + 5
                self.book.flush()
        self.arrivals(True)
        self.departures()
        self.book.expire(True)
        self.book.report_cut()
        self.book.line('alerts', 'STOPPED', _('log stopped (shutdown, update or someone stopped the service)',
                                              'registro parou (desligamento, atualizacao ou alguem parou o servico)'))
        self.save_state(True)
        self.book.flush()
        for s in self.sources:
            if s.p:
                s.p.terminate()
        run('nft', 'delete', 'table', 'inet', TABLE)


# ---------- command line ----------

COLORS = {'ALERT': 31, 'BLOCKED': 33, 'ALLOWED': 32, 'STARTED': 32, 'STOPPED': 31, 'FAILED': 31, 'WARNING': 33}
COLORS.update({TAGS[k]: v for k, v in list(COLORS.items())})


def show(l):
    l = l.rstrip('\n')
    if sys.stdout.isatty():
        m = re.match(r'(\S+ \S+  )(\S+)(.*)', l)
        if m and m.group(2) in COLORS:
            l = '%s\033[1;%dm%s\033[0m%s' % (m.group(1), COLORS[m.group(2)], m.group(2), m.group(3))
    return l


def open_log(f):
    return (gzip.open if f.endswith('.gz') else open)(f, 'rt', encoding='utf-8', errors='replace')


def read_day(base, day, name):
    for n in {name, FILES[name]}:
        for f in glob.glob('%s/%s/%s-%s.log*' % (base, day[:7], day, n)):
            with open_log(f) as a:
                for l in a:
                    m = re.search(r'\[\+(\d+) (?:times|vezes) ', l)
                    yield l.rstrip('\n'), int(m.group(1)) if m else 1


def is_on(base):
    try:
        with open(os.path.join(base, '.state', 'state.json'), encoding='utf-8', errors='replace') as f:
            s = json.load(f)
        return not s.get('stopped') and now() - s.get('alive', 0) < 180
    except (OSError, ValueError):
        return False


def summary(base, day):
    print('HOSTOWL  %s   %s' % (day, _('service ON', 'servico LIGADO') if is_on(base) else _('service OFF', 'servico PARADO')))
    print('\n' + _('ALERTS', 'ALERTAS'))
    alerts = [l for l, _n in read_day(base, day, 'alerts')]
    print('\n'.join('  ' + show(l) for l in alerts[-15:]) or _('  none', '  nenhum'))
    total, origin, prog = collections.Counter(), collections.Counter(), collections.Counter()
    back = {v: k for k, v in TAGS.items()}
    for l, n in read_day(base, day, 'incoming'):
        m = re.match(r'\S+ \S+  (\S+) +(\S+) (?:from|de) (\S+) (?:(?:port|porta) \d+ )?\(([^)]*?)(?:, MAC[^)]*)?\)'
                     r'(?:.*?((?:port|porta) \d+|ping))?', l)
        if m and back.get(m.group(1), m.group(1)) in ('ALLOWED', 'BLOCKED', 'FORWARDED', 'STRAY', 'ECHO'):
            k = tag(back.get(m.group(1), m.group(1)))
            total[k] += n
            if k not in (tag('ECHO'), tag('STRAY')):
                origin['%-10s %s (%s) %s' % (k, m.group(3), m.group(4), m.group(5) or m.group(2))] += n
    print('\n%s  %s' % (_('WHO TRIED TO CONNECT', 'QUEM TENTOU ENTRAR'), ', '.join('%s %d' % (k.lower(), v) for k, v in total.items())))
    print('\n'.join('  %6dx  %s' % (v, k) for k, v in origin.most_common(12)) or _('  nobody', '  ninguem'))
    for l, n in read_day(base, day, 'outgoing'):
        m = re.match(r'\S+ \S+  (?:OUT|SAIU) +(.+?)(?:\[\d+\])? (?:to|para) \S+', l)
        if m:
            prog[re.sub(r' \((probably|provavel)\)$', '', m.group(1))] += n
    print('\n' + _('PROGRAMS THAT USED THE NETWORK', 'PROGRAMAS QUE USARAM A REDE'))
    print('\n'.join('  %6dx  %s' % (v, k) for k, v in prog.most_common(12)) or _('  none', '  nenhum'))
    changes = [l for l, _n in read_day(base, day, 'changes')]
    print('\n%s  %d' % (_('CHANGES TO THE SYSTEM', 'MUDANCAS NO SISTEMA'), len(changes)))
    print('\n'.join('  ' + l[11:] for l in changes[-8:]) or _('  none', '  nenhuma'))
    print('\n' + _('More: hostowl live | hostowl search TEXT | hostowl day YYYY-MM-DD\nFolder: ',
                   'Mais: hostowl vivo | hostowl busca TEXTO | hostowl dia AAAA-MM-DD\nPasta: ') + base)


def live(base):
    """Follows every file of today, also across midnight."""
    pos, first = {}, True
    while True:
        day = time.strftime('%Y-%m-%d')
        for f in sorted(glob.glob('%s/%s/%s-*.log' % (base, day[:7], day))):
            with open(f, encoding='utf-8', errors='replace') as a:
                if f in pos:
                    a.seek(pos[f])
                elif first:
                    a.seek(max(0, os.path.getsize(f) - 600))
                    a.readline() if a.tell() else None
                name = os.path.basename(f)[11:-4]
                while True:
                    at, l = a.tell(), a.readline()
                    if not l.endswith('\n'):
                        pos[f] = at
                        break
                    print(name.ljust(9), show(l), flush=True)
        first = False
        time.sleep(1)


def search(base, text):
    text, found = text.lower(), False
    for f in sorted(glob.glob(base + '/20??-??/*.log*')):
        with open_log(f) as x:
            for l in x:
                if text in l.lower():
                    found = True
                    print(re.sub(r'\.log(\.gz)?$', '', os.path.basename(f))[11:].ljust(9), show(l))
    if not found:
        print(_('nothing found', 'nada encontrado'))


def latest():
    """(version, base url) of the newest release, from GitHub or else GitLab."""
    import urllib.request
    for url, files in ((REPO + '/releases/latest', REPO + '/releases/download/v%s'),
                       (MIRROR + '/-/releases/permalink/latest', MIRROR + '/-/releases/v%s/downloads')):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'hostowl'}), timeout=15) as r:
                m = re.search(r'/v(\d+(?:\.\d+)+)/?$', r.geturl())
            if m:
                return m.group(1), files % m.group(1)
        except OSError:
            continue
    sys.exit(_('could not reach GitHub or GitLab', 'nao consegui falar com o GitHub nem com o GitLab'))


def update():
    import urllib.request
    version, files = latest()
    if tuple(map(int, version.split('.'))) <= tuple(map(int, VERSION.split('.'))):
        print(_('HostOwl %s is the newest version', 'HostOwl %s ja e a versao mais nova') % VERSION)
        return
    print('HostOwl %s -> %s' % (VERSION, version), flush=True)
    got = {}
    for name in ('SHA256SUMS', 'install.sh'):
        with urllib.request.urlopen(urllib.request.Request(files + '/' + name, headers={'User-Agent': 'hostowl'}), timeout=30) as r:
            got[name] = r.read()
    sums = dict(reversed(l.split()) for l in got['SHA256SUMS'].decode().splitlines() if len(l.split()) == 2)
    if hashlib.sha256(got['install.sh']).hexdigest() != sums.get('install.sh'):
        sys.exit(_('the checksum does not match, nothing was changed', 'o checksum nao confere, nada foi alterado'))
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'install.sh')
        with open(path, 'wb') as f:
            f.write(got['install.sh'])
        sys.exit(subprocess.call(['sh', path], env=dict(os.environ, HOSTOWL_VERSION=version)))


def as_root(args):
    """The logs belong to root. Asks for the password when this user cannot read them."""
    if os.geteuid() == 0:
        return
    for tool in ('sudo', 'doas', 'pkexec'):
        if shutil.which(tool):
            os.execvp(tool, [tool, sys.executable, '-I', os.path.abspath(__file__)] + args)
    sys.exit(_('run this as root', 'rode como root'))


def read_conf(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for l in f:
                k, eq, v = l.partition('=')
                if eq and not l.lstrip().startswith('#') and k.strip() in cfg:
                    cfg[k.strip()] = v.strip()
    except OSError:
        pass


def main():
    if (sys.stdout.encoding or '').lower().replace('-', '') != 'utf8':      # LANG=C on old systems
        sys.stdout = io.TextIOWrapper(sys.stdout.detach(), 'utf-8', 'replace', line_buffering=True)
    os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    args = sys.argv[1:]
    conf = CONF
    if args[:1] == ['--config']:
        conf, args = args[1], args[2:]
    read_conf(conf)
    base, cmd = cfg['dir'].rstrip('/'), args[0] if args else 'today'
    if cmd in ('service', 'test'):
        if cfg['require_mount'] and not os.path.ismount(cfg['require_mount']):
            sys.exit('%s is not mounted, refusing to write somewhere else' % cfg['require_mount'])
        os.umask(0o027)
        os.makedirs(base, mode=0o2750, exist_ok=True)
        return Service(base, cmd == 'test').run()
    if cmd in ('--version', 'version'):
        return print('HostOwl', VERSION)
    if cmd == 'update':
        return update()
    if cmd == 'uninstall':
        return subprocess.call(['sh', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'install.sh'), '--uninstall'] + args[1:])
    usage = _('usage: hostowl | hostowl live | hostowl search TEXT | hostowl day YYYY-MM-DD | hostowl update | hostowl uninstall',
              'uso: hostowl | hostowl vivo | hostowl busca TEXTO | hostowl dia AAAA-MM-DD | hostowl update | hostowl uninstall')
    if cmd in ('-h', '--help', 'help'):
        return print(usage)
    if not os.access(base, os.R_OK | os.X_OK):
        as_root(args)
        sys.exit(_('there is no log folder at %s yet', 'ainda nao existe pasta de registro em %s') % base)
    if cmd == 'today':
        summary(base, time.strftime('%Y-%m-%d'))
    elif cmd in ('day', 'dia') and len(args) == 2 and re.match(r'^\d{4}-\d\d-\d\d$', args[1]):
        summary(base, args[1])
    elif cmd in ('live', 'vivo'):
        live(base)
    elif cmd in ('search', 'busca') and len(args) >= 2:
        search(base, ' '.join(args[1:]))
    else:
        sys.exit(usage)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (KeyboardInterrupt, BrokenPipeError):
        pass
