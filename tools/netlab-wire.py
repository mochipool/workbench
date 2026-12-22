#!/usr/bin/env python3
"""A long wire between two network namespaces, for netlab.sh slow: two TUN devices and
the packets between them, late and some of them lost. (The kernel's own way, tc netem,
is not in every kernel.)

netlab-wire.py NETNS1 DEVICE1 NETNS2 DEVICE2 MILLISECONDS LOSS-PERCENT
"""
import collections, fcntl, os, random, select, struct, sys, time

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 1, 0x1000


def tun(netns, name):
    with open("/run/netns/" + netns) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN | IFF_NO_PI))
    return fd


ns1, dev1, ns2, dev2, ms, loss = sys.argv[1:]
a, b = tun(ns1, dev1), tun(ns2, dev2)
delay, loss = float(ms) / 1000, float(loss) / 100
other = {a: b, b: a}
queue = collections.deque()  # (when, to, packet); the delay is constant, so it is in order
while True:
    wait = max(0, queue[0][0] - time.monotonic()) if queue else None
    for fd in select.select([a, b], [], [], wait)[0]:
        try:
            p = os.read(fd, 65535)
        except OSError:  # not up yet
            time.sleep(0.01)
            continue
        if random.random() >= loss and len(queue) < 20000:
            queue.append((time.monotonic() + delay, other[fd], p))
    while queue and queue[0][0] <= time.monotonic():
        _, fd, p = queue.popleft()
        try:
            os.write(fd, p)
        except OSError:  # a device that is down, or a full one: the packet is lost
            pass
