#!/usr/bin/env python3
"""One side of the two-machine test of the peer link (issue #44).

.github/workflows/two-machines.yml runs this on two runners, once as alice and
once as bob. Each runs the real binary on a throwaway workspace; the two exchange
link cards as workflow artifacts, open a session through the default relay map,
send a message each way and wait for the receipts.

    two_machines.py preflight                       is the default relay reachable
    two_machines.py setup --me alice --dir D        workspace, identity, link card
    two_machines.py meet  --me alice --peer bob     enrol from the peer's card
    two_machines.py talk  --me alice --peer bob     session, messages, receipts

D holds the workspace (D/ws), what goes to the peer (D/out) and what came from it
(D/peer). Exit status 75 means that the relay, not spo, could not be reached.

The workspace and its passphrase are made for one run, hold no key of value and
go with the runner. A card names where its device can be called; only an enrolled
identity is admitted there.
"""
import argparse
import fcntl
import json
import os
import re
import secrets
import select
import signal
import subprocess
import sys
import termios
import time
import urllib.error
import urllib.request

# tailcat.DefaultDERPMapURL, the default of the tunnel library (docs/reference/hosts.md)
MAP_URL = "https://tailcat.dev/derpmap.json"
# A session needs the network's genesis, and a binary built with `go build`
# bundles none (issue #78): the fields of preview's that are used.
PREVIEW_GENESIS = ('{"systemStart":"2022-10-25T00:00:00Z","slotLength":1,"epochLength":86400,'
                   '"slotsPerKESPeriod":129600,"maxKESEvolutions":62,"networkMagic":2}')
UNREACHABLE = 75
FINGERPRINT = re.compile(r"fingerprint\s+((?:[a-z2-7]{4}-){7}[a-z2-7]{4})")


def say(text):
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] {text}", flush=True)


def error(title, text, status=1):
    print(f"::error title={title}::{text}", flush=True)
    sys.exit(status)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "spo-ci"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read(4 << 20)


def relay_reachable(map_url):
    """(True, what answered) or (False, why not)."""
    why = ""
    for attempt in range(3):
        try:
            regions = json.loads(fetch(map_url))["Regions"]
            break
        except Exception as e:  # noqa: BLE001 - any failure is the same answer
            why = f"the relay map {map_url} did not come: {e}"
            time.sleep(10 * attempt)
    else:
        return False, why
    nodes = [n for r in regions.values() for n in r.get("Nodes") or [] if not n.get("STUNOnly")]
    for n in nodes[:8]:
        url = f"https://{n['HostName']}:{n.get('DERPPort') or 443}/derp/probe"
        try:
            fetch(url)
            return True, f"{len(regions)} regions; {n['HostName']} answers"
        except urllib.error.HTTPError as e:
            return True, f"{len(regions)} regions; {n['HostName']} answers {e.code}"
        except Exception as e:  # noqa: BLE001
            why = f"{n['HostName']}: {e}"
    return False, f"the map came, but none of its relays answered ({why})"


def preflight(a):
    ok, text = relay_reachable(a.map_url)
    if not ok:
        error("Default relay unreachable (infrastructure, not spo)", text, UNREACHABLE)
    say(text)


class Term:
    """spo on a pseudo-terminal of its own, with the passphrase on a descriptor."""

    def __init__(self, a, *args, extra_fds=()):
        passphrase = os.pipe()
        with open(os.path.join(a.dir, "passphrase"), "rb") as f:
            os.write(passphrase[1], f.read())
        os.close(passphrase[1])
        self.master, slave = os.openpty()
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, b"\x3c\x00\xf0\x00\x00\x00\x00\x00")  # 60 x 240
        argv = [a.spo, "-C", os.path.join(a.dir, "ws"), *args, "--passphrase-fd", str(passphrase[0])]
        for flag, fd in extra_fds:
            argv += [flag, str(fd)]
        self.args = " ".join(args)
        say(f"$ spo {self.args}")
        self.proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
            pass_fds=[passphrase[0], *[fd for _, fd in extra_fds]])
        os.close(slave)
        os.close(passphrase[0])
        self.raw = b""
        self.shown = 0

    def text(self):
        return self.raw.decode("utf-8", "replace").replace("\r", "")

    def read(self, seconds):
        """Takes what arrives within seconds and prints it. False at the end."""
        r, _, _ = select.select([self.master], [], [], seconds)
        if not r:
            return True
        try:
            chunk = os.read(self.master, 4096)
        except OSError:
            chunk = b""
        self.raw += chunk
        end = self.text().rfind("\n") + 1
        if end > self.shown:
            sys.stdout.write(self.text()[self.shown:end])
            sys.stdout.flush()
            self.shown = end
        return bool(chunk)

    def finish(self, answers=(), seconds=180):
        """Runs to the end, typing answers (prompt, line) as they are asked."""
        answers = list(answers)
        deadline = time.time() + seconds
        while self.read(0.2):
            if answers and answers[0][0] in self.text():
                time.sleep(0.3)
                os.write(self.master, (answers.pop(0)[1] + "\n").encode())
            if time.time() > deadline:
                self.proc.kill()
                print(self.text()[self.shown:], flush=True)
                error("spo did not end", f"spo {self.args}")
        status = self.proc.wait()
        os.close(self.master)
        print(self.text()[self.shown:], flush=True)
        if status != 0:
            error("spo failed", f"spo {self.args}: exit status {status}")
        return self.text()


def run(a, *args, **kw):
    return Term(a, *args).finish(**kw)


def card(a, who, where):
    return os.path.join(a.dir, where, f"{who}.card")


def setup(a):
    os.makedirs(os.path.join(a.dir, "out"), mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(a.dir, "ws"), mode=0o700, exist_ok=True)
    with open(os.open(os.path.join(a.dir, "passphrase"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(secrets.token_urlsafe(24) + "\n")
    with open(os.path.join(a.dir, "shelley.json"), "w") as f:
        f.write(PREVIEW_GENESIS)
    r, w = os.pipe()  # the recovery key goes to a pipe and is dropped
    t = Term(a, "init", "--network", "preview", "--mode", "light", "--yes", extra_fds=[("--recovery-key-fd", w)])
    os.close(w)
    t.finish()
    os.close(r)
    if a.setting:  # for a run by hand against a relay of one's own
        with open(os.path.join(a.dir, "ws", "config.toml"), "a") as f:
            f.write("\n" + a.setting + "\n")
    run(a, "party", "init", "--label", a.me)
    out = run(a, "party", "card", "export", card(a, a.me, "out"))
    m = FINGERPRINT.search(out)
    if not m:
        error("no fingerprint", "spo party card export printed none")
    # A person reads these out to the other. Here they travel with the card.
    with open(os.path.join(a.dir, "out", f"{a.me}.groups"), "w") as f:
        f.write(m.group(1)[:19])


def meet(a):
    with open(os.path.join(a.dir, "peer", f"{a.peer}.groups")) as f:
        groups = f.read().strip()
    if not re.fullmatch(r"(?:[a-z2-7]{4}-){3}[a-z2-7]{4}", groups):
        error("bad exchange", "the peer's fingerprint groups are not four groups")
    out = run(a, "party", "enroll", card(a, a.peer, "peer"), "--as", a.peer, "--role", "signer",
              answers=[("Type the first 4 groups: ", groups)])
    for want in (f"Enrolled {a.peer}", f"Imported the link card of {a.peer}"):
        if want not in out:
            error("enrolment", f"no {want!r} in the output")


def message(who, to):
    return f"hello from {who} to {to}, run {os.environ.get('GITHUB_RUN_ID', 'local')}"


def talk(a):
    mine, theirs = message(a.me, a.peer), message(a.peer, a.me)
    run(a, "message", a.peer, mine)
    session = Term(a, "session", "--shelley-genesis", os.path.join(a.dir, "shelley.json"))
    wanted = {
        "online": f"{a.peer} is online",
        "received": f"    | {theirs}",
        "receipt": f"was delivered to {a.peer}'s device",
    }
    seen = {}
    start = time.time()
    while len(seen) < len(wanted):
        alive = session.read(1)
        for key, want in wanted.items():
            if key not in seen and want in session.text():
                seen[key] = time.time() - start
                say(f"observed: {key} after {seen[key]:.0f} s")
        if not alive or time.time() - start > a.wait:
            session.proc.kill()
            missing = ", ".join(k for k in wanted if k not in seen)
            state = "the session ended" if not alive else f"nothing more after {a.wait} s"
            # whose failure: ask the relay again
            ok, why = (True, "") if a.setting else relay_reachable(a.map_url)
            if not ok:
                error("Default relay unreachable (infrastructure, not spo)", f"missing: {missing}. {why}", UNREACHABLE)
            error("peer link failed", f"{state}; missing: {missing}. The relay is reachable from this runner; "
                  "look at the other job too: it may have failed first.")
    say(f"staying {a.linger} s, so that the peer gets its receipt")
    end = time.time() + a.linger
    while time.time() < end and session.read(1):
        pass
    os.kill(session.proc.pid, signal.SIGINT)
    session.finish()

    if f"delivered to {a.peer}'s device at " not in run(a, "outbox"):
        error("receipt", "the outbox does not say that the message was delivered")
    if theirs not in run(a, "inbox"):
        error("receipt", "the inbox does not hold the peer's message")
    say(f"OK: messages both ways; online after {seen['online']:.0f} s, receipt after {seen['receipt']:.0f} s")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"**{a.me}**: peer online after {seen['online']:.0f} s, its message after "
                    f"{seen['received']:.0f} s, receipt after {seen['receipt']:.0f} s\n")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("step", choices=["preflight", "setup", "meet", "talk"])
    p.add_argument("--spo", default="spo")
    p.add_argument("--dir", default=".")
    p.add_argument("--me")
    p.add_argument("--peer")
    p.add_argument("--map-url", default=MAP_URL)
    p.add_argument("--setting", help="lines to add to config.toml, such as a [tailcat] relay")
    p.add_argument("--wait", type=int, default=900, help="seconds to wait for the peer")
    p.add_argument("--linger", type=int, default=60)
    a = p.parse_args()
    a.dir = os.path.abspath(a.dir)
    {"preflight": preflight, "setup": setup, "meet": meet, "talk": talk}[a.step](a)


if __name__ == "__main__":
    main()
