#!/usr/bin/env python3
"""Step 1 of dividing internal/ports: the few edits that are not a move of a port.
Run in spo/. Each replacement must match exactly as often as it says."""
import os, re, subprocess

M = "github.com/mochipool/workbench/spo/"


def sub(path, *pairs):
    s = open(path).read()
    for a, b in pairs:
        assert s.count(a) == 1, (path, s.count(a), a[:80])
        s = s.replace(a, b)
    open(path, "w").write(s)


def cut(path, start, end):
    """cut takes the text from start up to end out of the file."""
    s = open(path).read()
    assert s.count(start) == 1, (path, start)
    i = s.index(start)
    j = s.index(end, i) if end else len(s)
    open(path, "w").write(s[:i] + s[j:])
    return s[i:j]


def everywhere(rx, to, roots=(".", "../docs", "../spec")):
    rx = re.compile(rx)
    for root in roots:
        for d, _, fs in os.walk(root):
            for f in fs:
                if f.endswith((".go", ".md")) and f not in ("security-review-2026-12.md", "architecture-audit.md"):
                    p = os.path.join(d, f)
                    s = open(p).read()
                    n = rx.sub(to, s)
                    if n != s:
                        open(p, "w").write(n)


# What nobody may sign raw is a rule about COSE, which every context sees.
W, C = "internal/domain/walletproof/", "internal/domain/cose/"
reserved = cut(W + "payload.go", "// IsReserved reports whether", "// --- text helpers")
subprocess.check_call(["git", "mv", W + "rawguard.go", C + "rawguard.go"])
sub(C + "rawguard.go", ("package walletproof", "package cose"))
open(C + "rawguard.go", "a").write("\n" + reserved.rstrip() + "\n")
everywhere(r"\bwalletproof\.(IsReserved|LooksLikeSignedStatementInput|ErrRawStatementInput)\b", r"cose.\1")

# Whether a signer is a device is asked of the capability to witness a transaction.
H = "internal/app/hwkeys/hwkeys.go"
isdev = cut(H, "// IsHardware reports whether", "// Export makes the key")
ondev = cut(H, "// OnDevice reports whether", None)
s = open(H).read().rstrip() + "\n"
open(H, "w").write(s)
P = "internal/ports/hardware.go"
t = open(P).read().rstrip() + "\n\n" + (isdev.rstrip() + "\n\n" + ondev.rstrip() + "\n").replace("ports.", "")
open(P, "w").write(t)
everywhere(r"\bhwkeys\.(IsHardware|OnDevice)\b", r"ports.\1")

# A pool registration asks who a name of an old descriptor is, and nothing else of the parties.
R = "internal/app/poolops/register_pool.go"
sub(R, ("	Parties ports.PartyReader\n", "	Parties func(r ports.NamedReader, name string) (identity.Fingerprint, error)\n"),
    ("			p, err := uc.Parties.ByName(r, n)\n			return p.Fingerprint, err == nil", "			fp, err := uc.Parties(r, n)\n			return fp, err == nil"),
    ("				if p, err := uc.Parties.ByName(r, o.Witness); err == nil {\n					oi.party = p.Fingerprint", "				if fp, err := uc.Parties(r, o.Witness); err == nil {\n					oi.party = fp"))
A = "internal/adapters/cli/pool.go"
cut(A, "// partyRegistryOf is", "func partyRegistryOf")
s = open(A).read()
i = s.index("func partyRegistryOf")
j = s.index("\n}\n", i) + 3
open(A, "w").write(s[:i] + """// partyNamesOf gives the fingerprint of a party's name, or nil when the build has
// no parties.
func partyNamesOf(env *Env) func(ports.NamedReader, string) (identity.Fingerprint, error) {
	if env == nil || env.Party == nil || env.Party.Registry == nil {
		return nil
	}
	return func(r ports.NamedReader, name string) (identity.Fingerprint, error) {
		p, err := env.Party.Registry.ByName(r, name)
		return p.Fingerprint, err
	}
}
""" + s[j:])
sub(A, ("Parties: partyRegistryOf(env),", "Parties: partyNamesOf(env),"))
for f, who, body in (("internal/app/poolops/pool_rig_test.go", '"external": externalFP', None), ("test/hardware/keyref_test.go", '"bobparty": fp', None)):
    s = open(f).read()
    i = s.index("// fakeParties resolves")
    # to the end of the last method of the type
    j = max(m.start() for m in re.finditer(r"^func \(\w* ?fakeParties\)", s, re.M))
    line = s.index("\n", j)
    k = line + 1 if s[line - 1] == "}" else s.index("\n}\n", j) + 3
    s = s[:i] + """// fakeParties resolves party names to fingerprints.
func fakeParties(m map[string]identity.Fingerprint) func(ports.NamedReader, string) (identity.Fingerprint, error) {
	return func(_ ports.NamedReader, name string) (identity.Fingerprint, error) {
		if fp, ok := m[name]; ok {
			return fp, nil
		}
		return identity.Fingerprint{}, ports.ErrNotFound
	}
}
""" + s[k:]
    s = s.replace("fakeParties{" + who + "}", "fakeParties(map[string]identity.Fingerprint{" + who + "})")
    open(f, "w").write(s)
sub("test/multiparty/world_test.go", ("AllowPending: true, Parties: w.C.Registry}", """AllowPending: true, Parties: func(r ports.NamedReader, name string) (identity.Fingerprint, error) {
			p, err := w.C.Registry.ByName(r, name)
			return p.Fingerprint, err
		}}"""))

# The migration of a store needs the fingerprint, which is of the shared kernel.
L = "internal/ports/labels/plan.go"
s = open(L).read().replace("party.Fingerprint", "identity.Fingerprint")
open(L, "w").write(s)

# Two words that ports of several contexts use are of the shared kernel: the text
# envelope of a key file, and the hash of a verification key.
E_, K = "internal/domain/pool/envelope.go", "internal/domain/keyfile/envelope.go"
s = open(E_).read()
i = s.index("// Envelope is a cardano-cli text envelope.")
j = s.index("\n}\n", s.index("func (e Envelope) Key32()")) + 3
open(K, "w").write('package keyfile\n\nimport (\n\t"encoding/hex"\n\t"encoding/json"\n\t"errors"\n\t"fmt"\n)\n\n' + s[i:j])
open(E_, "w").write(s[:i] + s[j:].lstrip("\n"))
everywhere(r"\bpool\.(Envelope|ParseEnvelope|MarshalEnvelope|ErrBadEnvelope)\b", r"keyfile.\1")
T = "internal/domain/txbuild/witness.go"
s = cut(T, "// KeyHash is the blake2b-224", "// HashKey returns")
open("internal/domain/chain/keyhash.go", "w").write("package chain\n\n" + s.rstrip() + "\n")
everywhere(r"\btxbuild\.KeyHash\b", "chain.KeyHash")


def inside(d, rx, to):
    for f in os.listdir(d):
        if f.endswith(".go"):
            p = os.path.join(d, f)
            s = open(p).read()
            n = "".join(l if l.lstrip().startswith("//") else re.sub(rx, to, l) for l in s.splitlines(True))
            if n != s:
                open(p, "w").write(n)


inside("internal/domain/pool", r"(?<![\w.])(ParseEnvelope|MarshalEnvelope|ErrBadEnvelope)\b", r"keyfile.\1")
inside("internal/domain/pool", r"(?<![\w.])Envelope\{", "keyfile.Envelope{")
inside("internal/domain/pool", r"\bvar e Envelope\b", "var e keyfile.Envelope")
inside("internal/domain/txbuild", r"(?<![\w.])KeyHash\b", "chain.KeyHash")
