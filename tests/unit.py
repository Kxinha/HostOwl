"""Unit tests. Run with: python3 -I tests/unit.py"""
import importlib.util
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('hostowl', os.path.join(here, '..', 'hostowl.py'))
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
ip = h.ipaddress.ip_address


def noise(n):
    return bytes(random.getrandbits(8) for _ in range(n))


def suite(lang):
    h.cfg.update(h.DEFAULTS, language=lang)
    top = tempfile.mkdtemp()
    base, home = top + '/logs', top + '/home'
    os.makedirs(base)
    os.makedirs(home + '/.ssh')
    s = h.Service(base, True)
    T = h.tag

    def log(name):
        s.book.flush()
        f = '%s/%s/%s-%s.log' % (base, time.strftime('%Y-%m'), time.strftime('%Y-%m-%d'), h._(name, h.FILES[name]))
        return open(f, encoding='utf-8').read() if os.path.exists(f) else ''

    # the same folder under two names is watched once
    os.symlink(home, top + '/again')
    h.cfg['watch'] = '%s %s/again %s/none' % (home, top, top)
    assert [w for w in s.watch_list() if w.startswith(top)] == [home]
    h.cfg['watch'] = ''

    # files: new, removed, mode, content, and one summary when many change at once
    s.watch_list = lambda: [home]
    for n in ('.bashrc', 'gone', 'text'):
        open(home + '/' + n, 'w').write('a')
    s.check_files()
    assert log('changes') == ''
    open(home + '/.ssh/authorized_keys', 'w').write('k')
    os.remove(home + '/gone')
    os.chmod(home + '/.bashrc', 0o777)
    open(home + '/text', 'w').write('bb')
    s.check_files()
    c = log('changes')
    for t in ('NEW', 'REMOVED', 'MODE', 'MODIFIED'):
        assert T(t) in c, (t, c)
    assert 'authorized_keys' in log('alerts') and '.bashrc' in log('alerts') and 'text' not in log('alerts')
    s.check_files()
    assert log('changes') == c
    for i in range(30):
        open(home + '/.ssh/k%d' % i, 'w').write('x')
    n = log('alerts').count('\n')
    s.check_files()
    assert log('alerts').count('\n') == n + 11

    # journal: repeats become a count, a failure becomes an alert, terminal codes do not pass
    def j(ident, m, t=None):
        s.journal(json.dumps({'__CURSOR': 'c', 'SYSLOG_IDENTIFIER': ident, 'MESSAGE': m,
                              '__REALTIME_TIMESTAMP': str(int((t or time.time()) * 1e6))}))
    for _ in range(500):
        j('sudo', 'joe : a password is required ; COMMAND=/usr/bin/true')
    j('sudo', 'pam_unix(sudo:auth): authentication failure; user=joe')
    j('kernel', 'IPv4: martian source 255.255.255.255 from 10.0.0.1, on dev eth0')
    j('kernel', 'hi \x1b[31m\nfake 2026')
    j('kernel', list('bytes é'.encode()))
    s.book.expire(True)
    x = log('system')
    assert '[+499 ' in x and '\x1b' not in x and x.count('\n') == 6 and 'martian' not in log('alerts'), x
    assert 'authentication failure' in log('alerts') and 'password is required' not in log('alerts')
    # an old backlog passes whole, even above the flood limit
    for i in range(2000):
        j('kernel', 'boot %d' % i, time.time() - 86400)
    assert log('system').count('\n') == 2006
    # classic syslog lines
    s.textlog('Dec 24 10:00:00 box sshd[77]: Failed password for root from 192.0.2.7 port 1')
    s.textlog('2026-12-24T10:00:00.1-03:00 box sudo:   joe : COMMAND=/bin/ls')
    s.textlog('Dec 24 10:00:00 box auth.info su[9]: + /dev/pts/0 joe:root')
    s.textlog('Dec 24 10:00:00 box chatty[1]: nothing')
    x = log('system')
    assert 'Failed password for root' in x and 'COMMAND=/bin/ls' in x and 'joe:root' in x and 'nothing' not in x, x[-500:]
    assert '192.0.2.7' in log('alerts')

    # DNS replies from packets and from the resolved monitor
    q = b'\x03www\x07example\x03org\x00'
    ans = b'\xc0\x0c' + struct.pack('>HHIH', 5, 1, 9, 6) + b'\x03cdn\xc0\x10' + b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 9, 4) + bytes([192, 0, 2, 5])
    good = b'\0\1' + struct.pack('>HHHHH', 0x8180, 1, 2, 0, 0) + q + b'\0\1\0\1' + ans
    assert h.dns_reply(good) == ('www.example.org', 1, 0, ['cdn.example.org', '192.0.2.5']), h.dns_reply(good)
    s.dns_packet(good)
    s.dns_packet(good[:2] + struct.pack('>HHHHH', 0x8183, 1, 0, 0, 0) + b'\x04nope\0\0\1\0\1')
    assert 'www.example.org A = cdn.example.org, 192.0.2.5' in log('dns') and 'nope A = NXDOMAIN' in log('dns')
    assert s.who(ip('192.0.2.5')).endswith('www.example.org')
    assert h.dns_reply(b'\0\1' + struct.pack('>HHHHH', 0x8180, 1, 1, 0, 0) + b'\xc0\x0c' + b'\0' * 9) is None
    for l in ('', '{', '[]', 'null', '{"question":3}', '{"question":[{}],"answer":[]}',
              '{"question":[{"name":"x","type":1}],"answer":[{"rr":{"address":[1,2]}}]}'):
        s.dns_monitor(l)
    s.dns_monitor('{"state":"success","question":[{"type":1,"name":"a.test"}],"answer":[{"rr":{"address":[192,0,2,9]}}]}')
    assert 'a.test A = 192.0.2.9' in log('dns')
    # garbage never raises
    for _ in range(15000):
        h.packet(noise(random.randrange(96)))
        h.attributes(noise(random.randrange(60)))
        h.dns_reply(noise(2) + b'\x81\x80\0\1\0\3' + noise(random.randrange(80)))
        h.packet(b'\x60' + noise(random.randrange(39, 90)))

    # arrivals: echo, blocked, allowed, docker published port, scan, one alert per open port
    s.mine, s.nets = {'192.168.7.5'}, [h.ipaddress.ip_network('192.168.7.0/24')]
    old, me = time.time() - 5, ip('192.168.7.5')

    def arrive(src, dp, mac='aa:bb:cc:dd:ee:ff', dst=me, sp=1000):
        p = (6, ip(src), sp, dst, dp)
        s.waiting.append((old, p, 1, mac))
        return p
    arrive('192.168.7.5', 27036, '', ip('192.168.7.255'))
    arrive('192.168.7.9', 22)
    s.passed[arrive('8.8.4.4', 25565)] = old
    s.passed[arrive('8.8.4.5', 25565)] = old
    s.through[arrive('192.168.7.9', 8080, sp=1001)[:3]] = old
    for i in range(12):
        arrive('9.9.9.10', 7000 + i)
    a0 = log('alerts').count('\n')
    s.arrivals(True)
    e = log('incoming')
    for t in ('ECHO', 'BLOCKED', 'ALLOWED', 'FORWARDED'):
        assert T(t) in e, (t, e)
    assert e.count(T('BLOCKED')) == 13 and log('alerts').count('\n') == a0 + 2, log('alerts')
    assert s.who(ip('192.168.7.255')) == h._('group or broadcast', 'grupo ou broadcast') and s.who(ip('8.8.4.255')) == 'internet'

    # departures: a closed socket gets the name of who used the same address and port, never a service
    s.talked.update({('9.9.9.9', 443): 'Telegram', ('9.9.9.8', 53): 'service x', ('9.9.9.7', 443): h._('service x', 'servico x')})
    s.stop = True
    s.leaving = [(time.time(), (6, me, 1, ip(d), 443), 1, 1000, None) for d in ('9.9.9.9', '9.9.9.8', '9.9.9.7')]
    s.departures()
    s.stop = False
    o = log('outgoing')
    assert h._('Telegram (probably) to 9.9.9.9', 'Telegram (provavel) para 9.9.9.9') in o and o.count(h.CLOSED[lang == 'pt']) == 2, o

    # flood limit, state, summary
    for i in range(3000):
        s.book.line('outgoing', 'OUT', str(i))
    s.book.report_cut()
    assert log('outgoing').count('\n') <= 604
    s.save_state()
    again = h.Service(base, True)
    assert again.state['cursor'] == 'c' and again.files and h.is_on(base)
    s.save_state(True)
    assert not h.is_on(base)
    s.book.line('alerts', 'ALERT', 'café')
    s.book.flush()
    out = subprocess.check_output([sys.executable, '-I', os.path.join(here, '..', 'hostowl.py'), '--config', conf(top, base, lang)],
                                  env={'LANG': 'C', 'LC_ALL': 'C'}).decode('utf-8')
    assert 'café' in out
    assert re.search(r'1x  %s +9\.9\.9\.10 \(internet\) (port|porta) 7000' % T('BLOCKED'), out) and '%s 13' % T('BLOCKED').lower() in out, out
    assert 'Telegram' in out

    # housekeeping compresses and deletes by age, and leaves other files alone
    old_dir = base + '/2025-01'
    os.makedirs(old_dir)
    for name, days in (('2025-01-01-dns.log', 3), ('2025-01-02-dns.log.gz', 400), ('mine.txt', 900)):
        open(old_dir + '/' + name, 'w').write('x\n')
        os.utime(old_dir + '/' + name, (time.time() - days * 86400,) * 2)
    s.housekeeping()
    assert sorted(os.listdir(old_dir)) == ['2025-01-01-dns.log.gz', 'mine.txt'], os.listdir(old_dir)
    shutil.rmtree(top)


def conf(top, base, lang):
    with open(top + '/conf', 'w') as f:
        f.write('# test\ndir = %s\nlanguage = %s\nunknown = 1\n' % (base, lang))
    return top + '/conf'


for l in ('en', 'pt'):
    suite(l)
    print('unit tests ok (%s, Python %s)' % (l, sys.version.split()[0]))
