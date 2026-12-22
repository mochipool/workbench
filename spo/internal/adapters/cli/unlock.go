package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// useFactors decides, from the slot table alone (no key), whether this command
// unlocks through FIDO2 factors, and refuses before any prompt when it must and
// the binary cannot reach a factor source (ADR 0008 capability typing).
func (a *app) useFactors() (bool, error) { return a.useFactorsFor(a.workspaceFile()) }

// useFactorsFor is useFactors for the workspace or backup file at path: the
// file's own slot table decides.
func (a *app) useFactorsFor(path string) (bool, error) {
	switch a.unlock {
	case "", "passphrase", "fido2", "recovery-composite", "backend":
	default:
		return false, fmt.Errorf("--unlock %q: use passphrase, fido2, backend or recovery-composite", a.unlock)
	}
	if a.d.Sealed.Describe == nil {
		if a.unlock == "fido2" || a.unlock == "recovery-composite" || a.unlock == "backend" {
			return false, fmt.Errorf("--unlock %s is not available in this build", a.unlock)
		}
		return false, nil
	}
	info, err := a.d.Sealed.Describe(path)
	if err != nil {
		return false, err
	}
	if a.unlock == "backend" {
		return true, a.checkBackendUnlock(info)
	}
	hasPass := false
	for _, s := range info.Slots {
		if s.Kind == "passphrase" {
			hasPass = true
		}
	}
	want := a.unlock == "fido2" || a.unlock == "recovery-composite" || (a.unlock == "" && !hasPass)
	if a.unlock == "passphrase" && !hasPass {
		return false, fmt.Errorf("this workspace has the policy %s and no passphrase slot: nothing opens from a passphrase alone; use --unlock fido2", info.Policy)
	}
	if want && a.d.Factors == nil {
		return false, errors.New("this workspace unlocks through a FIDO2 authenticator, and this binary has no FIDO2 factor source (the libfido2 tools fido2-token, fido2-cred and fido2-assert must be in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
	}
	return want, nil
}

var errAuthenticatorHasNoSlot = errors.New("the authenticator presented does not open this workspace: it holds no credential of any slot")

// recoverHardware opens a hardware workspace whose daily authenticator is gone.
const recoverHardware = "spo --unlock recovery-composite --fido2-device RECOVERY-DEVICE workspace rotate --policy hardware --new-fido2-device NEW-DAILY --recovery-device NEW-RECOVERY"

// withNextStep adds to an unlock that was refused what to do next, by the policy
// of the workspace: what to try again, and what opens it when the passphrase or
// the authenticator is gone.
//
// spec: SPO-Xunlock-OUT-025
func (a *app) withNextStep(err error) error {
	info := WorkspaceInfo{}
	if a.d.Sealed.Describe != nil {
		info, _ = a.d.Sealed.Describe(a.workspaceFile())
	}
	gone := ""
	if a.unlock != "recovery-composite" && a.unlock != "backend" {
		switch info.Policy {
		case "standard":
			gone = " If it is lost, open the workspace with the passphrase: --unlock passphrase."
		case "hardware":
			gone = " If it is lost, use another one that has a slot, or the recovery key with the recovery authenticator: " + recoverHardware
		case "strict":
			gone = " If it is lost, only another one that has a slot opens the workspace: strict has no recovery key."
		}
	}
	next := ""
	switch {
	case errors.Is(err, ErrWrongPassphrase):
		next = "If it is lost, the recovery key sets a new one: spo store recover"
	case errors.Is(err, errAuthenticatorHasNoSlot):
		next = "Plug in the one that has a slot (spo workspace slot list)." + gone
	case errors.Is(err, ports.ErrFactorNoDevice):
		next = "Plug the security key of this workspace into this computer; with more than one connected, name it with --fido2-device (fido2-token -L lists them)." + gone
	case errors.Is(err, ports.ErrFactorPINBlocked):
		next = "Unplug the key, plug it in again and try once more. If it stays blocked, only a reset frees it, and a reset destroys the passkeys on it." + gone
	case errors.Is(err, ports.ErrFactorPIN):
		next = "Try again with care: the key allows only a few wrong PINs before it blocks itself."
	case errors.Is(err, ports.ErrFactorTimeout):
		next = "Run the command again and touch the key when it blinks."
	default:
		return err
	}
	return &explained{err: err, msg: textsafe.Text(err.Error()) + ". " + next}
}

// destroyPINs wipes every authenticator PIN this command read.
func (a *app) destroyPINs() {
	a.destroyCold()
	if a.recText != nil {
		a.recText.Destroy()
		a.recText = nil
	}
	for k, p := range a.pins {
		p.Destroy()
		delete(a.pins, k)
	}
	if a.compositePass != nil {
		a.compositePass.Destroy()
		a.compositePass = nil
	}
}

// pinCallback returns the PIN callback of one authenticator role. The PIN is read
// once per command and role: from fd when it is >= 0, else from a prompt that
// names the device and the role (an empty answer means "no PIN": the
// authenticator verifies the user itself). The PIN is held in guarded memory in
// a.pins; every call returns a fresh copy that the caller destroys. fresh makes
// a prompt (no descriptor) ask again every time instead of using the held PIN:
// the re-authentication before a signature, which never takes a PIN from a
// descriptor: a PIN that was given on --fido2-pin-fd at start does not satisfy a
// fresh presentation, so the gate needs a terminal.
func (a *app) pinCallback(role string, device func() string, fd func() int, fresh bool) func(ctx context.Context) (*secret.Buffer, error) {
	return func(ctx context.Context) (*secret.Buffer, error) {
		if a.pins == nil {
			a.pins = map[string]*secret.Buffer{}
		}
		held, have := a.pins[role]
		if have && fresh {
			held.Destroy()
			delete(a.pins, role)
			have = false
		}
		if !have {
			var p *secret.Buffer
			var err error
			if f := fd(); f >= 0 && !fresh {
				what := "the authenticator PIN"
				if role == "recovery" {
					what = "the recovery authenticator PIN"
				}
				p, err = readFDSecret(f, what)
			} else {
				dev := device()
				if dev == "" {
					dev = "the only connected authenticator"
				}
				p, err = a.term.ReadSecret(ctx, fmt.Sprintf("PIN of the %s authenticator (%s; empty if it has none): ", role, dev))
				if errors.Is(err, ErrNoTerminal) {
					flag := "--fido2-pin-fd N"
					switch role {
					case "recovery":
						flag = "--recovery-pin-fd N"
					case "new-daily":
						flag = "--new-fido2-pin-fd N"
					case "checkpoint":
						flag = "--checkpoint-pin-fd N"
					case "old-checkpoint":
						flag = "--old-checkpoint-pin-fd N"
					}
					return nil, fmt.Errorf("no terminal to ask for the %s authenticator PIN on; give it on a file descriptor with %s", role, flag)
				}
			}
			if err != nil {
				return nil, err
			}
			if p.Len() == 0 {
				p.Destroy()
				p = nil
			}
			a.pins[role] = p
			held = p
		}
		if held == nil {
			return nil, nil
		}
		return secret.Fill(held.Len(), func(dst []byte) error {
			return held.Use(func(b []byte) error { copy(dst, b); return nil })
		})
	}
}

// factorOpen is what this command can present to the slots: the daily
// authenticator named by --fido2-device with the PIN of --fido2-pin-fd.
func (a *app) factorOpen() FactorOpen { return a.factorOpenFor(false) }

func (a *app) factorOpenFor(fresh bool) FactorOpen {
	f := FactorOpen{
		Source: a.d.Factors, Device: a.fido2Device,
		PIN:        a.pinCallback("daily", func() string { return a.fido2Device }, func() int { return a.fido2PinFD }, fresh),
		Passphrase: a.factorPassphrase(),
		Recovery:   a.factorRecovery(),
		Notify:     func(m string) { fmt.Fprintln(a.d.Err, m) },
	}
	if a.unlock == "backend" {
		// a backend composite's other factor: its own passphrase (prompt or
		// --passphrase-fd; at the approval gate the terminal only), or the FIDO2
		// authenticator above. The slot's backend is checked against spo.toml
		// before anything of the slot is asked.
		f.Backend = a.backendResolver()
		f.BackendCheck = a.backendCheck
		f.Passphrase = a.compositePassphraseFor(fresh)
	}
	return f
}

// backendCheck compares the backend a slot claims with [vault] or [kms] of
// spo.toml: the local configuration is the authority. A slot whose kind,
// address, namespace or key differs, or whose kind has no section, is refused
// with both values shown, before any credential is loaded, any other factor is
// asked for, or any call is made.
func (a *app) backendCheck(claim ports.BackendRef) error {
	cfg, err := a.backendConfig()
	if err != nil {
		return err
	}
	return checkClaim(claim, cfg)
}

// backendConfig reads spo.toml for a backend; a missing file names none.
func (a *app) backendConfig() (WorkspaceConfig, error) {
	if a.d.Config.Load == nil {
		return WorkspaceConfig{}, nil
	}
	c, err := a.d.Config.Load(a.workspace)
	if errors.Is(err, os.ErrNotExist) {
		return WorkspaceConfig{}, nil
	}
	return c, err
}

// checkClaim compares the backend a slot claims with what cfg names. A file
// that cannot name a backend (SPO-Xunlock-PRE-050) refuses every claim.
func checkClaim(claim ports.BackendRef, cfg WorkspaceConfig) error {
	if cfg.BackendRefusal != nil {
		return cfg.BackendRefusal
	}
	kind := ""
	switch claim.Kind {
	case ports.BackendVaultTransit:
		kind = "vault"
	case ports.BackendAWSKMS:
		kind = "kms"
	default:
		return fmt.Errorf("%w: the slot names a backend of kind %q, which spo.toml cannot name", ports.ErrBackendMismatch, claim.Kind)
	}
	local, err := backendRefFromConfig(kind, cfg)
	if err != nil {
		return fmt.Errorf("%w: the slot names %s, and %v", ports.ErrBackendMismatch, claim, err)
	}
	return ports.CheckBackendClaim(claim, local)
}

// checkBackendUnlock refuses --unlock backend before any prompt when the binary
// has no backend client or no slot of the table has a backend factor.
func (a *app) checkBackendUnlock(info WorkspaceInfo) error {
	if a.d.KeyWrap == nil {
		return errors.New("--unlock backend: this binary has no Vault or KMS client: nothing was asked")
	}
	for _, s := range info.Slots {
		for _, f := range s.Factors {
			if f == "backend" {
				return nil
			}
		}
	}
	return errors.New("--unlock backend: no slot of this workspace has a Vault or KMS factor (see: spo workspace slot list): nothing was asked")
}

// compositePassphraseFor reads the passphrase of a backend composite. For an
// open (fresh false): from --passphrase-fd, read once per run and handed out as
// copies (a second backend slot, or the cold factor, gets the same passphrase,
// not the end of the descriptor), else a prompt. For the approval gate (fresh
// true): the terminal only, every time; a descriptor given at start does not
// satisfy a fresh presentation, as with the passphrase and FIDO2 gates.
func (a *app) compositePassphraseFor(fresh bool) func(context.Context) (*secret.Buffer, error) {
	return func(ctx context.Context) (*secret.Buffer, error) {
		if !fresh && a.passphraseFDSet() {
			if a.compositePass == nil {
				p, err := readFDSecret(a.passFD, "the passphrase")
				if err != nil {
					return nil, err
				}
				a.compositePass = p
			}
			held := a.compositePass
			return secret.Fill(held.Len(), func(dst []byte) error { return held.Use(func(b []byte) error { copy(dst, b); return nil }) })
		}
		prompt := "Passphrase of the Vault or KMS composite slot: "
		if fresh {
			prompt = "Passphrase of the Vault or KMS composite slot, again to sign: "
		}
		p, err := a.term.ReadSecret(ctx, prompt)
		if errors.Is(err, ErrNoTerminal) {
			if fresh {
				return nil, errors.New("no terminal to ask for the composite's passphrase on: an approval needs it typed again, and --passphrase-fd does not satisfy that; nothing was signed")
			}
			return nil, errors.New("no terminal to ask for the passphrase on; give it on a file descriptor with --passphrase-fd N")
		}
		return typed(p, err, "passphrase of the composite slot")
	}
}

// backendResolver returns the client of the backend a slot names, with the
// client-side settings of spo.toml ([vault] and [kms]: CA file, auth method,
// web identity, the private-endpoint opt-ins). The reference is checked against
// spo.toml again here (the store checks it before it asks for any factor), so
// no client is ever built for a backend the file does not name. A missing
// spo.toml names no backend.
func (a *app) backendResolver() func(ctx context.Context, ref ports.BackendRef) (ports.KeyWrapBackend, error) {
	if a.d.KeyWrap == nil {
		return nil
	}
	return func(ctx context.Context, ref ports.BackendRef) (ports.KeyWrapBackend, error) {
		// one read of the file: the client is built from the settings checked
		cfg, err := a.backendConfig()
		if err != nil {
			return nil, err
		}
		if err := checkClaim(ref, cfg); err != nil {
			return nil, err
		}
		kb, err := a.d.KeyWrap(ref, cfg.Vault, cfg.KMS)
		if err != nil || kb == nil {
			return kb, err
		}
		return fingerprinted{kb, backendFingerprint(ref, cfg)}, nil
	}
}

// fingerprinted is a backend client with the fingerprint of the settings it was
// built from (SPO-Xunlock-OUT-023): the notice before the unwrap shows it.
// Close reaches the client's own, which ends the credential's life.
type fingerprinted struct {
	ports.KeyWrapBackend
	fp string
}

func (f fingerprinted) BackendFingerprint() string { return f.fp }

func (f fingerprinted) Close() {
	if c, ok := f.KeyWrapBackend.(interface{ Close() }); ok {
		c.Close()
	}
}

// backendSettings are the client-side settings of [vault] or [kms] that decide
// where a credential goes or which identity is asked for, by key name and value
// (a path, not the file's contents), in a fixed order; a setting at its default
// is left out. The timeouts and role_session_name are not among them; the
// address, namespace, mount, key and the KMS endpoint are in the reference.
func backendSettings(kind ports.BackendKind, c WorkspaceConfig) []ports.BackendSetting {
	var out []ports.BackendSetting
	add := func(name, value string) {
		if value != "" {
			out = append(out, ports.BackendSetting{Name: name, Value: value})
		}
	}
	flag := func(name string, on bool) {
		if on {
			add(name, "true")
		}
	}
	switch {
	case kind == ports.BackendVaultTransit && c.Vault != nil:
		v := c.Vault
		add("ca_file", v.CAFile)
		if v.Auth != "token" {
			add("auth", v.Auth)
		}
		add("token_file", v.TokenFile)
		add("jwt_mount", v.JWTMount)
		add("jwt_role", v.JWTRole)
		add("jwt_file", v.JWTFile)
		flag("allow_loopback_http", v.AllowLoopbackHTTP)
	case kind == ports.BackendAWSKMS && c.KMS != nil:
		k := c.KMS
		add("private_ca_file", k.PrivateCAFile)
		add("private_sts_endpoint", k.PrivateSTSEndpoint)
		add("private_sts_ca_file", k.PrivateSTSCAFile)
		add("role_arn", k.RoleARN)
		add("web_identity_token_file", k.WebIdentityTokenFile)
		flag("allow_loopback_http", k.AllowLoopbackHTTP)
	}
	return out
}

// backendFingerprint is the fingerprint of ref with spo.toml's client settings.
func backendFingerprint(ref ports.BackendRef, c WorkspaceConfig) string {
	return ref.ClientFingerprint(backendSettings(ref.Kind, c))
}

// enrolmentLine is what add-backend prints for a new slot.
func enrolmentLine(id []byte, ref ports.BackendRef, fp, with string) string {
	return fmt.Sprintf("added composite slot %x: %s (fingerprint %s) AND a %s factor. Unlock with --unlock backend.\nNote the fingerprint: slot list and every unlock through this slot show it; it changes when the backend or a client setting of [vault] or [kms] changes.\n", id, ref, fp, with)
}

// backendRefFromConfig is the backend [vault] or [kms] names, for a new slot.
// A file that cannot name a backend (SPO-Xunlock-PRE-050) names none.
func backendRefFromConfig(kind string, c WorkspaceConfig) (ports.BackendRef, error) {
	if c.BackendRefusal != nil && (kind == "vault" || kind == "kms") {
		return ports.BackendRef{}, c.BackendRefusal
	}
	switch kind {
	case "vault":
		v := c.Vault
		if v == nil || v.Address == "" || v.Key == "" {
			return ports.BackendRef{}, fmt.Errorf("spo.toml has no [vault] section with address and key: add one (see docs/how-to/unlock-with-vault-or-kms.md)")
		}
		mount := v.Mount
		if mount == "" {
			mount = "transit"
		}
		return ports.BackendRef{Kind: ports.BackendVaultTransit, Address: v.Address, Namespace: v.Namespace, Key: mount + "/" + v.Key}, nil
	case "kms":
		k := c.KMS
		if k == nil || k.KeyARN == "" {
			return ports.BackendRef{}, fmt.Errorf("spo.toml has no [kms] section with key_arn: add one (see docs/how-to/unlock-with-vault-or-kms.md)")
		}
		ep := k.PrivateEndpoint // an opt-in for a private endpoint only
		if ep == "" {
			var err error
			if ep, err = defaultKMSEndpoint(k.KeyARN); err != nil {
				return ports.BackendRef{}, err
			}
		}
		return ports.BackendRef{Kind: ports.BackendAWSKMS, Address: ep, Key: k.KeyARN}, nil
	}
	return ports.BackendRef{}, fmt.Errorf("--backend %q: use vault or kms", kind)
}

// defaultKMSEndpoint is the public KMS endpoint of the region in a key ARN
// (arn:<partition>:kms:<region>:...).
func defaultKMSEndpoint(arn string) (string, error) {
	p := strings.Split(arn, ":")
	if len(p) < 6 || p[0] != "arn" || p[2] != "kms" || p[3] == "" {
		return "", fmt.Errorf("[kms] key_arn is not a KMS key ARN (arn:aws:kms:<region>:<account>:key/<id>)")
	}
	suffix := ".amazonaws.com"
	if p[1] == "aws-cn" {
		suffix += ".cn"
	}
	return "https://kms." + p[3] + suffix, nil
}

func (a *app) slotAddBackend() *cobra.Command {
	var backend, with string
	newPassFD := -1
	cmd := &cobra.Command{
		Use:   "add-backend --backend vault|kms --with passphrase|fido2",
		Short: "Add a composite slot of a Vault or KMS factor AND a passphrase or FIDO2 factor",
		Long: `Opens the workspace with its current factors and adds a composite slot of two
factors (ADR 0011 decisions 5 and 6): a Vault Transit or AWS KMS key that wraps a
random 32-byte secret for this slot, AND a factor the backend does not control.
Neither alone opens the slot: whoever runs the backend lacks the other factor, and
a copy of the workspace with the other factor lacks the backend.

  --backend vault  the key in the [vault] section of spo.toml (address,
                   namespace, mount, key). The Vault token is yours: VAULT_TOKEN,
                   the token helper file of "vault login", or a JWT login
                   ([vault] auth = "jwt"). It is never stored in the workspace.
  --backend kms    the key ARN in the [kms] section. Credentials must be
                   short-lived: AWS_SESSION_TOKEN with the access key in the
                   environment, or a web identity token file and role ARN.
                   Static access keys are refused.

  --with passphrase  a NEW passphrase for this slot only (asked twice, or
                     --new-passphrase-fd). Under hardware and strict this is
                     refused: a backend there needs a FIDO2 factor.
  --with fido2       a NEW credential on the authenticator --fido2-device.

The slot stores the backend's address and key name (or ARN) and the wrapped
secret; the slot's associated data binds them. Unlock with --unlock backend.
spo.toml stays the authority: an unlock refuses a slot whose backend differs
from [vault] or [kms] before it reads any credential or asks anything.
Under standard the passphrase and recovery slots still open the workspace alone,
so this slot adds a way in, not strength. Remove it with workspace slot remove.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			if a.d.KeyWrap == nil {
				return errors.New("this binary has no Vault or KMS client: nothing was asked")
			}
			switch with {
			case "passphrase":
			case "fido2":
				if a.d.Factors == nil {
					return errors.New("--with fido2: this binary has no FIDO2 factor source (the libfido2 tools are not in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
				}
			default:
				return errors.New("--with is required: passphrase or fido2")
			}
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			ref, err := backendRefFromConfig(backend, cfg)
			if err != nil {
				return err
			}
			if err := ref.Validate(); err != nil {
				return err
			}
			if a.d.Sealed.Describe != nil {
				if info, derr := a.d.Sealed.Describe(a.workspaceFile()); derr == nil && info.Policy != "standard" && with == "passphrase" {
					return fmt.Errorf("this workspace has the policy %s: a Vault or KMS factor there needs a FIDO2 factor beside it (--with fido2); a backend with a passphrase is not hardware: nothing was asked", info.Policy)
				}
			}
			client, err := a.d.KeyWrap(ref, cfg.Vault, cfg.KMS)
			if err != nil {
				return err
			}
			s, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			defer s.closeInto(&err)
			adm, ok := s.Sealed.(BackendSlotAdmin)
			if !ok {
				return errors.New("this workspace handle cannot add a backend slot")
			}
			req := AddBackendRequest{Client: client}
			if with == "passphrase" {
				if req.Passphrase, err = a.newPassphrase(cmd.Context(), newPassFD, "--new-passphrase-fd"); err != nil {
					return err
				}
				defer req.Passphrase.Destroy()
			} else {
				f := a.factorOpen()
				f.Backend = nil
				req.FIDO2 = &f
			}
			id, err := adm.AddBackendSlot(cmd.Context(), req)
			if err != nil {
				return err
			}
			fmt.Fprint(a.d.Out, enrolmentLine(id, ref, backendFingerprint(ref, cfg), with))
			return nil
		},
	}
	cmd.Flags().StringVar(&backend, "backend", "", "vault or kms: the backend that [vault] or [kms] in spo.toml names")
	cmd.Flags().StringVar(&with, "with", "", "passphrase or fido2: the factor beside the backend, new for this slot")
	cmd.Flags().IntVar(&newPassFD, "new-passphrase-fd", -1, "read the NEW passphrase of the composite (--with passphrase) from this file descriptor instead of prompting (twice)")
	return cmd
}

// reauthOpen is what the approval gate presents of a factor session: the daily
// authenticator again, with a PIN prompt of its own when the PIN did not come on
// a descriptor.
func (a *app) reauthOpen() FactorOpen { return a.factorOpenFor(true) }

func (a *app) workspaceSlotCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "slot",
		Short: "The unlock slots of the workspace (ADR 0011)",
	}
	c.AddCommand(a.slotList(), a.slotAddFIDO2(), a.slotAddBackend(), a.slotRemove())
	return c
}

// slotDetail is a slot's line of slot list. fp gives the fingerprint shown with
// a backend factor's reference (SPO-Xunlock-OUT-023).
func slotDetail(s Slot, fp func(ports.BackendRef) string) string {
	d := ""
	for i, f := range s.Factors {
		if i > 0 {
			d += " + "
		}
		d += f
		if i < len(s.Touch) && s.Touch[i] != "" {
			d += " (" + s.Touch[i] + ")"
		}
		if i < len(s.Backend) && s.Backend[i] != "" {
			d += " (" + s.Backend[i]
			if i < len(s.BackendRef) && s.BackendRef[i].Kind != "" {
				d += ", fingerprint " + fp(s.BackendRef[i])
			}
			d += ")"
		}
	}
	if s.Legacy {
		d += " legacy (rekey to bind policy)"
	}
	return d
}

func (a *app) slotList() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the policy and the slots (kinds, ids, factors; nothing secret)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.d.Sealed.Describe == nil {
				return errors.New("slot list is not available in this build")
			}
			if !exists(a.workspaceFile()) {
				return fmt.Errorf("no workspace in %s", a.workspace)
			}
			info, err := a.d.Sealed.Describe(a.workspaceFile())
			if err != nil {
				return err
			}
			// the fingerprint with spo.toml's client settings when spo.toml names
			// the slot's backend; the reference's own, and a note, when it does not
			cfg, cerr := a.backendConfig()
			fp := func(ref ports.BackendRef) string {
				if cerr == nil && checkClaim(ref, cfg) == nil {
					return backendFingerprint(ref, cfg)
				}
				return ref.Fingerprint() + "; spo.toml does not name it"
			}
			w := a.d.Out
			fmt.Fprintf(w, "policy: %s\n", info.Policy)
			for _, s := range info.Slots {
				fmt.Fprintf(w, "%-10s %x  %s\n", s.Kind, s.ID, slotDetail(s, fp))
			}
			if info.Policy == "standard" {
				fmt.Fprintln(w, "note: under standard a passphrase slot and a recovery slot open the workspace alone, so a FIDO2 slot is a convenience, not a strengthening. Keep a standard workspace on this machine.")
			}
			return nil
		},
	}
}

func (a *app) slotAddFIDO2() *cobra.Command {
	var newDevice string
	newPinFD := -1
	cmd := &cobra.Command{
		Use:   "add-fido2 [--new-fido2-device DEV] [--new-fido2-pin-fd N]",
		Short: "Add a passkey on a security key as a way to open the workspace (a fido2-hmac slot)",
		Long: `Opens the workspace with its current factors, makes a passkey (a FIDO2 credential)
on the authenticator and wraps the workspace key under a secret that only this
authenticator gives, and only after its PIN or fingerprint and a touch
(hmac-secret, which browsers call prf, with credProtect 3). Each authenticator has
a slot of its own; one that has a slot already is refused.

The new authenticator is --new-fido2-device; without it --fido2-device, or the only
one connected. In a workspace that already opens with an authenticator, that one is
--fido2-device, so name the new one: both are needed, plugged in together.

Only a passkey that stays on its authenticator is accepted. One that can be synced
to other devices (a phone, a password manager, a browser profile) is refused:
whoever holds the account that syncs it could open a copy of the workspace.

Under standard this is a convenience, not a strengthening: the passphrase and the
recovery key go on opening the workspace alone. To open it with authenticators
only: spo workspace rotate --policy hardware (two authenticators and a recovery
key). A workspace migrated from format 2 needs a rekey first (it binds no recovery
public key yet). Removing a slot is a rotation: spo workspace slot remove.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			if a.d.Factors == nil {
				return errors.New("this binary has no FIDO2 factor source (the libfido2 tools are not in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
			}
			info := WorkspaceInfo{}
			if a.d.Sealed.Describe != nil {
				if info, err = a.d.Sealed.Describe(a.workspaceFile()); err != nil {
					return err
				}
			}
			s, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			defer s.closeInto(&err)
			defer a.destroyPINs()
			adm, ok := s.Sealed.(SlotAdmin)
			if !ok {
				return errors.New("this workspace handle cannot change its slots")
			}
			in := a.factorOpen()
			if newDevice != "" || newPinFD >= 0 {
				in.Device = newDevice
				in.PIN = a.pinCallback("new-daily", func() string { return newDevice }, func() int { return newPinFD }, false)
			}
			id, err := adm.AddFIDO2Slot(cmd.Context(), in)
			if errors.Is(err, ports.ErrFactorHasSlot) {
				return &explained{err: err, msg: textsafe.Text(err.Error()) + ". A second slot on it would not help when it is lost. Plug the other authenticator in and name it with --new-fido2-device (fido2-token -L lists them; --fido2-device stays the one that opens the workspace)"}
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "added fido2-hmac slot %x\n", id)
			fmt.Fprintln(a.d.Out, "This authenticator now opens the workspace, with its PIN or fingerprint and a touch: --unlock fido2 --fido2-device <its path>. The passkey does not leave it: there is no copy to restore when it is lost.")
			switch info.Policy {
			case "standard":
				fmt.Fprintln(a.d.Out, "The passphrase and the recovery key still open the workspace alone. When the authenticator is lost, use one of them, then: spo workspace slot remove "+hex.EncodeToString(id)[:8])
			case "hardware":
				fmt.Fprintln(a.d.Out, "When one authenticator is lost, open the workspace with another and remove the slot of the lost one: spo workspace slot remove <id>. Cold keys open only with the authenticator they were made with; the recovery key and the recovery authenticator bring them back.")
			case "strict":
				fmt.Fprintln(a.d.Out, "There is no recovery key: when every authenticator is lost, so is the workspace. Cold keys open only with the authenticator they were made with.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&newDevice, "new-fido2-device", "", "the authenticator to add, when it is not --fido2-device")
	cmd.Flags().IntVar(&newPinFD, "new-fido2-pin-fd", -1, "read the PIN of the authenticator to add from this file descriptor instead of prompting")
	return cmd
}

var _ = ports.NeedsOfSlot

func (a *app) workspacePolicyCommand() *cobra.Command {
	c := &cobra.Command{Use: "policy", Short: "The unlock policy (standard, hardware or strict); a change is a rotation: spo workspace rotate"}
	c.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Print the unlock policy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.d.Sealed.Describe == nil || !exists(a.workspaceFile()) {
				return errors.New("no workspace here, or this build cannot read one")
			}
			info, err := a.d.Sealed.Describe(a.workspaceFile())
			if err != nil {
				return err
			}
			fmt.Fprintln(a.d.Out, info.Policy)
			return nil
		},
	}, a.workspacePolicySet())
	return c
}

func (a *app) workspaceRotateCommand() *cobra.Command {
	var policy, recDevice, curRecDevice, newDevice, keepCopy string
	var yes bool
	var yesRemove, leave []string
	rkFD, recPinFD, curRecPinFD, recKeyInFD, newPinFD, newPassFD := -1, -1, -1, -1, -1, -1
	cmd := &cobra.Command{
		Use:   "rotate --policy standard|hardware|strict [--recovery-device PATH]",
		Short: "Replace the workspace key and every data key, and write a new slot table under a policy",
		Long: `Rotation draws a new workspace key and a fresh data key for every record,
re-encrypts every payload, writes the slot table of the chosen policy and commits
in one transaction. It is how a slot or factor is removed and how the policy
changes. It makes no copy of the file: a copy opens with the credentials the
rotation revokes. --keep-copy FILE makes one on request (never overwriting a
file, mode 0600); it is removed again when the rotation fails, and you destroy it
yourself once the new factors are confirmed.

A rotation of a workspace that has a recovery path (standard or hardware)
replaces the recovery key, so it first asks for the CURRENT recovery credential
(the recovery key, from --recovery-key-in-fd or a prompt, and under hardware the
recovery authenticator --current-recovery-device, default --recovery-device, with
its PIN from --old-recovery-pin-fd or --recovery-pin-fd) and checks it
against the recovery public key hash bound in the slots. The daily credential
alone cannot rotate. A strict workspace has no recovery path, needs none, and
cannot be rotated to a weaker policy.

  standard  a new passphrase (asked twice) and a new recovery key.
  hardware  the new daily authenticator in a fido2-hmac slot (--new-fido2-device,
            default --fido2-device; its PIN from --new-fido2-pin-fd, or from
            --fido2-pin-fd when it is the session device) and a recovery
            composite: a new recovery key AND a second authenticator
            (--recovery-device, PIN from --recovery-pin-fd). Two authenticators
            are required, each with its own PIN (or a prompt for each, naming
            the device). Both PINs are checked before any credential is made on
            either.

Recovering after the daily authenticator is lost (hardware workspace): open the
session with the recovery composite and name a new daily authenticator,

  spo --unlock recovery-composite --fido2-device RECOVERY-DEVICE workspace rotate \
      --policy hardware --new-fido2-device NEW-DAILY --recovery-device NEW-RECOVERY

In that session --fido2-device is the CURRENT recovery authenticator (its PIN is
--fido2-pin-fd), --new-fido2-device is required, and the recovery key typed to
open the session is presented again as the proof. The lost authenticator's slot
is removed and nothing is enrolled on it.

Cold-role keys are sealed again under the new factor: through their recovery
wrap, with a check against their key identity, when the recovery credential is
present, and with the old cold factor otherwise. A cold record that neither can
open is NOT left behind: the rotation is refused with the record named, unless
you accept leaving it with --leave-unreachable KIND/LABEL (one per record,
recovery credential presented); it then keeps its old cold factor and
"spo store verify" lists it until it is re-established.
  strict    one authenticator and no recovery key at all: losing it loses the
            workspace. Needs --yes-strict.

What a rotation cannot delete: backups, snapshots, remnants on the medium and any
copy a removed party already holds. Hot keys (KES, VRF), tokens and party
identities that the removed factor could read must be rotated by you as well;
payment, stake and cold keys cannot be rotated without moving funds.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			switch policy {
			case "standard", "hardware", "strict":
			default:
				return errors.New("--policy is required: standard, hardware or strict")
			}
			if a.d.Sealed.Describe == nil {
				return errors.New("this build cannot read the slot table")
			}
			info, err := a.d.Sealed.Describe(a.workspaceFile())
			if err != nil {
				return err
			}
			if (policy != "standard" || info.Policy == "hardware") && a.d.Factors == nil {
				return errors.New("this binary has no FIDO2 factor source (the libfido2 tools are not in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
			}
			if info.Policy == "strict" && policy != "strict" {
				return errors.New("a strict workspace has no recovery credential to authorise a weaker policy, and this tool does not loosen it: nothing was asked")
			}
			recSession := a.unlock == "recovery-composite"
			a.keepRecovery = recSession
			a.recoveryFD = recKeyInFD
			// The new daily authenticator: --new-fido2-device, else the session device. In a
			// recovery-composite session the session device is the recovery token, which is
			// never a daily authenticator, so it must be named.
			newDaily := newDevice
			if newDaily == "" && !recSession {
				newDaily = a.fido2Device
			}
			if policy != "standard" && recSession && newDaily == "" {
				return errors.New("in a recovery-composite session --fido2-device is the CURRENT recovery authenticator; name the new daily authenticator with --new-fido2-device (a device path as fido2-token -L prints it): nothing was asked")
			}
			if policy == "hardware" && recDevice == "" {
				return errors.New("hardware needs a second authenticator for the recovery composite: give --recovery-device (the device path of fido2-token -L), and --new-fido2-device (or --fido2-device) for the daily one")
			}
			if policy == "hardware" && recDevice == newDaily {
				return errors.New("the recovery authenticator must be a different device from the daily authenticator (the check is by device path and credential only: use two physically separate tokens)")
			}
			if policy == "strict" && !yes {
				return errors.New("strict has no recovery key: if the authenticator is lost the workspace is lost. Add --yes-strict to go on")
			}
			if info.Policy == "strict" {
				// One daily factor rewrites a strict table: every slot it replaces may be
				// another holder's authenticator, so each is named and confirmed.
				have := map[string]bool{}
				for _, id := range yesRemove {
					have[strings.ToLower(id)] = true
				}
				for _, sl := range info.Slots {
					fmt.Fprintf(a.d.Err, "warning: this rotation removes %s slot %x and every authenticator in it\n", sl.Kind, sl.ID)
					if !have[fmt.Sprintf("%x", sl.ID)] {
						return fmt.Errorf("a strict rotation removes every existing slot; confirm each with --yes-remove %x (slot %s). Nothing was changed", sl.ID, sl.Kind)
					}
				}
			}
			if info.Policy == "hardware" && recSession {
				// the session device is the recovery authenticator the proof presents
				if curRecDevice != "" && curRecDevice != a.fido2Device {
					return errors.New("in a recovery-composite session --fido2-device is the current recovery authenticator; --current-recovery-device must not name another")
				}
				curRecDevice = a.fido2Device
			}
			if info.Policy == "hardware" && curRecDevice == "" {
				curRecDevice = recDevice
			}
			if info.Policy == "hardware" && curRecDevice == "" {
				return errors.New("this workspace is under hardware: give --current-recovery-device (or --recovery-device), the authenticator of its recovery composite")
			}
			if info.Policy == "hardware" && !recSession && curRecDevice == a.fido2Device {
				return errors.New("the current recovery authenticator must be a different device from the daily authenticator")
			}
			if info.Policy == "hardware" && policy != "standard" && newDaily == curRecDevice {
				return errors.New("the new daily authenticator is the device of the current recovery composite: the recovery authenticator is kept apart from the daily one; name another device with --new-fido2-device")
			}
			s, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			defer s.closeInto(&err)
			adm, ok := s.Sealed.(SlotAdmin)
			if !ok {
				return errors.New("this workspace handle cannot change its slots")
			}
			req := RotateRequest{Policy: policy, Daily: a.factorOpen(), KeepCopy: keepCopy, YesRemove: yesRemove, ColdPassphrase: a.newColdPassphrase, LeaveUnreachable: leave}
			if newDaily != "" && (recSession || newDaily != a.fido2Device) {
				// a new daily authenticator other than the session device: its own device and PIN
				req.Daily.Device = newDaily
				req.Daily.PIN = a.pinCallback("new-daily", func() string { return newDaily }, func() int { return newPinFD }, false)
			}
			req.Recovery, req.CurrentRecovery = a.recoveryOpens(info.Policy, recDevice, curRecDevice, recPinFD, curRecPinFD, recKeyInFD)
			if recSession && info.Policy == "hardware" {
				// the session already asked this authenticator's PIN: the proof reuses it
				req.CurrentRecovery.PIN = a.pinCallback("daily", func() string { return a.fido2Device }, func() int { return a.fido2PinFD }, false)
			}
			if policy == "standard" {
				if req.Passphrase, err = a.newPassphrase(cmd.Context(), newPassFD, "--new-passphrase-fd"); err != nil {
					return err
				}
				defer req.Passphrase.Destroy()
			}
			rec, copyPath, err := adm.Rotate(cmd.Context(), req)
			if rec != nil {
				defer rec.Destroy()
			}
			if err != nil && rec == nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "rotated: policy %s\n", policy)
			if copyPath != "" {
				fmt.Fprintf(a.d.Out, "A copy of the file from before the rotation is %s. It opens with the OLD credentials, which this rotation revoked. Destroy it once you have confirmed the new factors.\n", copyPath)
			}
			if rec != nil {
				unknown := err != nil
				if derr := a.deliverRecoveryKeyMode(cmd.Context(), rec, rkFD, unknown); derr != nil {
					return derr
				}
				fmt.Fprintln(a.d.Out, rekeyNote)
			}
			return err
		},
	}
	markRecoveryComposite(cmd)
	cmd.Flags().IntVar(&rkFD, "recovery-key-fd", -1, "write the new recovery key to this file descriptor instead of showing it")
	cmd.Flags().IntVar(&recKeyInFD, "recovery-key-in-fd", -1, "read the CURRENT recovery key from this file descriptor instead of prompting")
	cmd.Flags().IntVar(&recPinFD, "recovery-pin-fd", -1, "read the PIN of the recovery authenticator (--recovery-device) from this file descriptor; never the daily PIN")
	cmd.Flags().IntVar(&curRecPinFD, "old-recovery-pin-fd", -1, "read the PIN of the current recovery authenticator from this file descriptor when it is not --recovery-device")
	cmd.Flags().StringVar(&policy, "policy", "", "standard, hardware or strict")
	cmd.Flags().IntVar(&newPassFD, "new-passphrase-fd", -1, "read the NEW workspace passphrase of a standard table from this file descriptor instead of prompting (twice)")
	cmd.Flags().IntVar(&newPinFD, "new-fido2-pin-fd", -1, "read the PIN of the NEW daily authenticator (--new-fido2-device) from this file descriptor")
	cmd.Flags().StringVar(&newDevice, "new-fido2-device", "", "the NEW daily authenticator of the table (hardware, strict); default --fido2-device, and required in a --unlock recovery-composite session, where --fido2-device is the current recovery authenticator")
	cmd.Flags().StringSliceVar(&leave, "leave-unreachable", nil, "accept leaving this cold record (KIND/LABEL, as the refusal names it) under its old cold factor instead of re-establishing it; needs the recovery credential; repeat per record")
	cmd.Flags().StringVar(&recDevice, "recovery-device", "", "the second authenticator of the recovery composite (hardware)")
	cmd.Flags().StringVar(&curRecDevice, "current-recovery-device", "", "the authenticator of the CURRENT recovery composite (hardware workspace); default --recovery-device, or the session device with --unlock recovery-composite")
	cmd.Flags().StringVar(&keepCopy, "keep-copy", "", "also write a copy of the file from before the rotation to FILE (never overwritten, mode 0600); it opens with the OLD credentials: destroy it after the new factors are confirmed")
	cmd.Flags().StringSliceVar(&yesRemove, "yes-remove", nil, "confirm the removal of this slot id (strict workspace: one flag per existing slot; see workspace slot list)")
	cmd.Flags().BoolVar(&yes, "yes-strict", false, "accept that a strict workspace has no recovery key")
	return cmd
}

// recoveryOpens builds what a rotation or a slot removal presents of the
// recovery path: the authenticator of the NEW recovery composite (newRec: its
// own device and PIN) and the CURRENT recovery credential (cur: the recovery key
// from --recovery-key-in-fd or a prompt and, under a hardware workspace, the
// second authenticator with its own PIN). A strict workspace has no current
// recovery credential: cur is empty.
func (a *app) recoveryOpens(curPolicy, recDevice, curRecDevice string, recPinFD, curRecPinFD, recKeyInFD int) (newRec, cur FactorOpen) {
	notify := func(m string) { fmt.Fprintln(a.d.Err, m) }
	recPin := a.pinCallback("recovery", func() string { return recDevice }, func() int { return recPinFD }, false)
	newRec = FactorOpen{Source: a.d.Factors, Device: recDevice, PIN: recPin, Notify: notify}
	if curPolicy == "strict" {
		return newRec, cur
	}
	cur = FactorOpen{Source: a.d.Factors, Device: curRecDevice, Notify: notify,
		Recovery: func(ctx context.Context) (*secret.Buffer, error) {
			if a.recText != nil { // the recovery session was opened with it: used once, for the proof
				text := a.recText
				a.recText = nil
				defer text.Destroy()
				return secret.Fill(text.Len(), func(dst []byte) error {
					return text.Use(func(b []byte) error { copy(dst, b); return nil })
				})
			}
			if recKeyInFD >= 0 {
				return readFDSecret(recKeyInFD, "the current recovery key")
			}
			t, err := a.term.ReadSecret(ctx, "Current recovery key: ")
			if errors.Is(err, ErrNoTerminal) {
				return nil, errors.New("no terminal to ask for the current recovery key on; give it on a file descriptor with --recovery-key-in-fd N")
			}
			return typed(t, err, "current recovery key")
		}}
	if curRecDevice == recDevice {
		cur.PIN = recPin
	} else {
		cur.PIN = a.pinCallback("current-recovery", func() string { return curRecDevice }, func() int { return curRecPinFD }, false)
	}
	return newRec, cur
}

// slotByPrefix finds the one slot whose id starts with the hex text given.
func slotByPrefix(info WorkspaceInfo, prefix string) (Slot, error) {
	var found []Slot
	for _, s := range info.Slots {
		if prefix != "" && strings.HasPrefix(fmt.Sprintf("%x", s.ID), strings.ToLower(prefix)) {
			found = append(found, s)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return Slot{}, fmt.Errorf("no slot has an id starting with %q; see: spo workspace slot list", prefix)
	}
	return Slot{}, fmt.Errorf("%d slots have an id starting with %q; give more of it", len(found), prefix)
}

// keepsAWayIn refuses, before anything is asked, to remove the last slot that the
// policy needs. The store refuses it too.
//
// spec: SPO-Xunlock-OUT-024
func keepsAWayIn(info WorkspaceInfo, gone Slot) error {
	class := func(s Slot) string {
		if s.Kind == "passphrase" || s.Kind == "recovery" {
			return s.Kind
		}
		for _, f := range s.Factors {
			if f == "recovery" {
				return "recovery"
			}
		}
		return "daily"
	}
	c := class(gone)
	if info.Policy == "standard" && c == "daily" {
		return nil
	}
	for _, s := range info.Slots {
		if !bytes.Equal(s.ID, gone.ID) && class(s) == c {
			return nil
		}
	}
	switch c {
	case "passphrase":
		return errors.New("this is the last passphrase slot, and under standard a workspace keeps at least one passphrase slot and one recovery slot. To open it with authenticators only: spo workspace rotate --policy hardware. To change the passphrase: spo store passphrase change. Nothing was asked")
	case "recovery":
		return errors.New("this is the only way to recover the workspace, so it stays. For a new recovery key: spo store recovery-key new, or spo workspace rotate under hardware. Nothing was asked")
	}
	return errors.New("this is the last slot that opens the workspace day to day, so it stays. Add another authenticator first (spo workspace slot add-fido2 --new-fido2-device DEV), then remove this one with the other as --fido2-device. Nothing was asked")
}

func (a *app) slotRemove() *cobra.Command {
	var recDevice, curRecDevice, keepCopy string
	rkFD, recPinFD, curRecPinFD, recKeyInFD := -1, -1, -1, -1
	cmd := &cobra.Command{
		Use:   "remove <slot id or its first characters>",
		Short: "Remove a slot (a rotation: the workspace key and every data key are replaced)",
		Long: `Removing a slot revokes nothing unless the workspace key changes, so this is a
rotation: a new workspace key, a fresh data key for every record, and every
other slot re-created, which needs the factors of every slot that stays (the
passphrase of a passphrase slot, the authenticator of a FIDO2 slot, the recovery
authenticator of a hardware workspace). It asks for the CURRENT recovery
credential as workspace rotate does, and refuses to remove the last slot the
policy needs (the last passphrase or recovery slot of standard, the last
slot besides the recovery composite of hardware or strict). A recovery slot or
composite that stays gets a NEW recovery key. It makes no copy of the file
(--keep-copy FILE asks for one that opens with the OLD credentials). The removal
is written to the audit chain. What it cannot delete: backups, snapshots and any
copy the removed factor's holder already has.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			if a.d.Sealed.Describe == nil {
				return errors.New("this build cannot read the slot table")
			}
			info, err := a.d.Sealed.Describe(a.workspaceFile())
			if err != nil {
				return err
			}
			slot, err := slotByPrefix(info, args[0])
			if err != nil {
				return err
			}
			if err := keepsAWayIn(info, slot); err != nil {
				return err
			}
			if info.Policy == "hardware" && curRecDevice == "" {
				curRecDevice = recDevice
			}
			if info.Policy == "hardware" && curRecDevice == "" {
				return errors.New("this workspace is under hardware: give --recovery-device, the authenticator of its recovery composite")
			}
			s, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			defer s.closeInto(&err)
			adm, ok := s.Sealed.(SlotAdmin)
			if !ok {
				return errors.New("this workspace handle cannot change its slots")
			}
			req := RemoveSlotRequest{ID: slot.ID, Daily: a.factorOpen(), KeepCopy: keepCopy}
			if !s.factorSession && s.Pass != nil {
				pass := s.Pass
				req.Daily.Passphrase = func(context.Context) (*secret.Buffer, error) {
					return secret.Fill(pass.Len(), func(dst []byte) error { return pass.Use(func(b []byte) error { copy(dst, b); return nil }) })
				}
			}
			_, req.CurrentRecovery = a.recoveryOpens(info.Policy, recDevice, curRecDevice, recPinFD, curRecPinFD, recKeyInFD)
			rec, copyPath, err := adm.RemoveSlot(cmd.Context(), req)
			if rec != nil {
				defer rec.Destroy()
			}
			if err != nil && rec == nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "removed %s slot %x; the workspace key and every data key were replaced.\n", slot.Kind, slot.ID)
			if copyPath != "" {
				fmt.Fprintf(a.d.Out, "A copy of the file from before the removal is %s. It opens with the OLD credentials, including the removed one. Destroy it once you have confirmed the remaining factors.\n", copyPath)
			}
			if rec != nil {
				if derr := a.deliverRecoveryKeyMode(cmd.Context(), rec, rkFD, err != nil); derr != nil {
					return derr
				}
				fmt.Fprintln(a.d.Out, rekeyNote)
			}
			return err
		},
	}
	cmd.Flags().IntVar(&rkFD, "recovery-key-fd", -1, "write the new recovery key to this file descriptor instead of showing it")
	cmd.Flags().IntVar(&recKeyInFD, "recovery-key-in-fd", -1, "read the CURRENT recovery key from this file descriptor instead of prompting")
	cmd.Flags().IntVar(&recPinFD, "recovery-pin-fd", -1, "read the PIN of the recovery authenticator (--recovery-device) from this file descriptor")
	cmd.Flags().IntVar(&curRecPinFD, "old-recovery-pin-fd", -1, "read the PIN of the current recovery authenticator from this file descriptor when it is not --recovery-device")
	cmd.Flags().StringVar(&recDevice, "recovery-device", "", "the authenticator of the recovery composite (hardware workspace)")
	cmd.Flags().StringVar(&curRecDevice, "current-recovery-device", "", "the authenticator of the CURRENT recovery composite when it is not --recovery-device")
	cmd.Flags().StringVar(&keepCopy, "keep-copy", "", "also write a copy of the file from before the removal to FILE (never overwritten, mode 0600); it opens with the OLD credentials")
	return cmd
}

// workspacePolicySet is `workspace policy set`: the same operation as
// `workspace rotate --policy`, whose rules (the recovery credential presented,
// no loosening of strict) it inherits unchanged.
func (a *app) workspacePolicySet() *cobra.Command {
	c := a.workspaceRotateCommand()
	c.Use = "set --policy standard|hardware|strict [--recovery-device PATH]"
	c.Short = "Change the unlock policy (the same operation as workspace rotate --policy)"
	c.Long = "Changing the policy is a rotation and follows every rule of `spo workspace rotate` (run `spo workspace rotate --help`): the current recovery credential is presented first, the workspace key and every data key are replaced, and a strict workspace cannot be loosened.\n\n" + c.Long
	return c
}

// factorPassphrase offers the passphrase to a composite slot only when the
// operator gave one (--passphrase-fd): a prompt for a slot the operator did not
// choose would be a prompt for nothing.
func (a *app) factorPassphrase() func(context.Context) (*secret.Buffer, error) {
	if !a.passphraseFDSet() {
		return nil
	}
	return a.readPassphrase
}

// factorRecovery offers the recovery key to a recovery composite only under
// --unlock recovery-composite.
func (a *app) factorRecovery() func(context.Context) (*secret.Buffer, error) {
	if a.unlock != "recovery-composite" {
		return nil
	}
	return func(ctx context.Context) (*secret.Buffer, error) {
		var t *secret.Buffer
		var err error
		if a.recoveryFD >= 0 {
			t, err = readFDSecret(a.recoveryFD, "the recovery key")
		} else {
			t, err = a.term.ReadSecret(ctx, "Recovery key: ")
			if errors.Is(err, ErrNoTerminal) {
				err = errors.New("no terminal to ask for the recovery key on; give it on a file descriptor with --recovery-key-in-fd N")
			}
			t, err = typed(t, err, "recovery key")
		}
		if err != nil {
			return nil, err
		}
		// kept only for the rotation that recovers the workspace, which presents the same
		// recovery key again as its proof (and destroys the copy when it has)
		if !a.keepRecovery {
			return t, nil
		}
		if a.recText != nil {
			a.recText.Destroy()
		}
		if a.recText, err = secret.Fill(t.Len(), func(dst []byte) error {
			return t.Use(func(b []byte) error { copy(dst, b); return nil })
		}); err != nil {
			t.Destroy()
			return nil, err
		}
		return t, nil
	}
}

// recoveryCompositeAnnotation marks the commands that accept --unlock recovery-composite.
const recoveryCompositeAnnotation = "spo/recovery-composite"

// recoveryCompositeCommands are the commands the recovery procedure uses: the rotation
// that re-establishes the workspace (and its alias, workspace policy set) and the
// read-only listing of the slots.
const recoveryCompositeCommands = "workspace rotate, workspace policy set, store slots"

// checkUnlockScope refuses --unlock recovery-composite for a command that does not need
// it, before any prompt: a long-running command (session, serve) would otherwise hold the
// recovery key for its lifetime.
func (a *app) checkUnlockScope(cmd *cobra.Command) error {
	if a.unlock != "recovery-composite" || cmd.Annotations[recoveryCompositeAnnotation] == "true" {
		return nil
	}
	return fmt.Errorf("--unlock recovery-composite is accepted only by %s; %q does not need the recovery credential: nothing was asked", recoveryCompositeCommands, cmd.CommandPath())
}

func markRecoveryComposite(c *cobra.Command) {
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations[recoveryCompositeAnnotation] = "true"
}

// cleanupAfterEveryCommand wraps every runnable command so that, whatever way it ends,
// the PINs, cold-key passphrases and recovery text this command read are destroyed (the
// per-command defers stay).
func (a *app) cleanupAfterEveryCommand(root *cobra.Command) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if run := c.RunE; run != nil {
			c.RunE = func(cmd *cobra.Command, args []string) (err error) {
				release, err := a.takeTurn(cmd)
				if err != nil {
					return err
				}
				defer release() // last: the state is closed before another command opens it
				defer func() { a.closeState(cmd.Context(), &err) }()
				defer a.destroyPINs()
				defer a.closeLayout() // the scratch store file of a layout opened read-only, on every exit
				if a.inLayout() && LayoutAccess(cmd) == LayoutOpens {
					if err := a.layoutSetup(cmd.Context()); err != nil {
						return err
					}
				}
				if err := a.stateSetup(cmd); err != nil {
					return explain(safeError(err))
				}
				return run(cmd, args)
			}
		} else if run := c.Run; run != nil {
			c.Run = func(cmd *cobra.Command, args []string) {
				defer a.destroyPINs()
				run(cmd, args)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}
