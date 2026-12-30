#!/usr/bin/env python3
"""One end of a cable between two gVisor sandboxes that have no network, for
tools/two-networks.sh. Packets go over standard input and output, each after its length
in two bytes; the devices and the addresses exist inside the sandboxes only.

sandbox-wire.py host ADDRESS GATEWAY           a computer: eth0 and the default route
sandbox-wire.py router NAME PUBLIC ADDRESS     the home router of ADDRESS, on the internet's side

The router translates addresses as a home router does (UDP and TCP, the port is kept) and
drops what comes in unasked. While /tmp/NAME.noudp exists it drops all UDP. /tmp/NAME.traffic
has "DIRECTION PROTOCOL PEER BYTES" for what went through and "drop ..." for what did not.
"""
import collections, fcntl, os, select, socket, struct, subprocess, sys, time

TCP, UDP = 6, 17
PRIVATE = [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("100.64.0.0", 10)]


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def tun(name):
    os.makedirs("/dev/net", exist_ok=True)
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x1001))  # TUNSETIFF: TUN, no header
    return fd


def read_all(n):
    b = b""
    while len(b) < n:
        c = os.read(0, n - len(b))
        if not c:
            sys.exit(0)
        b += c
    return b


def private(addr):
    n = struct.unpack("!I", addr)[0]
    return any(n >> (32 - bits) == struct.unpack("!I", socket.inet_aton(net))[0] >> (32 - bits) for net, bits in PRIVATE)


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Router:
    def __init__(self, name, public, inside):
        self.name, self.public, self.inside = name, socket.inet_aton(public), socket.inet_aton(inside)
        self.asked = {}  # (protocol, own port, peer, its port): when it was last used from inside
        self.count = collections.Counter()
        self.written = 0

    def note(self, what, proto, peer, n):
        self.count[f"{what} {({TCP: 'tcp', UDP: 'udp'}).get(proto, proto)} {socket.inet_ntoa(peer)}"] += n
        if time.monotonic() - self.written > 0.5:
            self.save()

    def save(self):
        self.written = time.monotonic()
        with open(f"/tmp/{self.name}.new", "w") as f:
            f.writelines(f"{k} {v}\n" for k, v in sorted(self.count.items()))
        os.replace(f"/tmp/{self.name}.new", f"/tmp/{self.name}.traffic")

    def translate(self, p, out):
        """The packet as it goes on, or None."""
        if len(p) < 20 or p[0] >> 4 != 4:
            return None  # no IPv6 here
        hl, proto, src, dst = (p[0] & 15) * 4, p[9], p[12:16], p[16:20]
        peer = dst if out else src
        fragment = struct.unpack("!H", p[6:8])[0] & 0x3FFF
        if proto not in (TCP, UDP) or fragment or len(p) < hl + 8 or (out and private(dst)):
            return self.note("drop", proto, peer, len(p))
        if proto == UDP and os.path.exists(f"/tmp/{self.name}.noudp"):
            return self.note("drop", proto, peer, len(p))
        sport, dport = struct.unpack("!HH", p[hl:hl + 4])
        now = time.monotonic()
        if out:
            self.asked[proto, sport, dst, dport] = now
            src = self.public
        else:
            limit = 120 if proto == UDP else 7200
            if dst != self.public or now - self.asked.get((proto, dport, src, sport), -1e9) > limit:
                return self.note("drop", proto, peer, len(p))
            dst = self.inside
        head = bytearray(p[:hl])
        head[12:16], head[16:20], head[10:12] = src, dst, b"\0\0"
        head[10:12] = struct.pack("!H", checksum(bytes(head)))
        body = bytearray(p[hl:])
        at = 6 if proto == UDP else 16
        body[at:at + 2] = b"\0\0"
        c = checksum(src + dst + struct.pack("!BBH", 0, proto, len(body)) + bytes(body))
        body[at:at + 2] = struct.pack("!H", c or (0xFFFF if proto == UDP else 0))
        self.note("out" if out else "in", proto, peer, len(p))
        return bytes(head + body)


def main():
    if sys.argv[1] == "host":
        address, gateway = sys.argv[2:]
        fd, router = tun("eth0"), None
        ip("address", "add", address + "/24", "dev", "eth0")
        ip("link", "set", "eth0", "up")
        ip("route", "add", "default", "via", gateway, "dev", "eth0")
    else:
        name, public, inside = sys.argv[2:]
        fd, router = tun(name), Router(name, public, inside)
        ip("link", "set", name, "up")
        ip("route", "add", public + "/32", "dev", name)
        router.save()
    print("wire up", file=sys.stderr, flush=True)
    while True:
        for r in select.select([0, fd], [], [])[0]:
            if r == 0:
                p = read_all(struct.unpack("!H", read_all(2))[0])
                if router:
                    p = router.translate(p, True)
                if p:
                    try:
                        os.write(fd, p)
                    except OSError:
                        pass  # as on a wire: the packet is lost
            else:
                try:
                    p = os.read(fd, 65535)
                except BlockingIOError:
                    continue
                if router:
                    p = router.translate(p, False)
                if p:
                    os.write(1, struct.pack("!H", len(p)) + p)


main()
