"""Tiny DNS server for tests/network.sh. Everything exists except names with 'missing' in them."""
import socket
import struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.99.0.2', 53))
while True:
    b, a = s.recvfrom(2000)
    i = 12
    while b[i]:
        i += b[i] + 1
    q = b[12:i + 5]
    t = struct.unpack('>H', b[i + 1:i + 3])[0]
    gone = b'missing' in q
    ans = b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + bytes([10, 99, 0, 2]) if t == 1 and not gone else b''
    s.sendto(b[:2] + struct.pack('>HHHHH', 0x8183 if gone else 0x8180, 1, 1 if ans else 0, 0, 0) + q + ans, a)
