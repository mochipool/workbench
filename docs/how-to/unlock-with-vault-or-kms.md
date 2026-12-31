# Unlock with a Vault or KMS key

Reference: [`spo-cli.md`](../reference/spo-cli.md) and [`config-toml.md`](../reference/config-toml.md). Background: [ADR 0011](../explanation/adr/0011-key-custody-and-unlock.md), decisions 5 and 6.

**What has been tested.** The Vault client ran against real servers: Vault 2.2.3 and 1.13.0, and OpenBao 2.7.4, with TLS, raft storage and a policy as below. The KMS client ran only against emulators (moto and LocalStack), **never against AWS**. Try KMS on a throw-away workspace first. The list and the command to run the tests on your own service are in [Tests against real services](../development/real-service-tests.md).

## Where it works

**Linux and macOS.** `config.toml` says where your token goes, so the tool must be able to tell that nobody else may change it. On macOS that includes two more things. `config.toml` and the workspace directory must have no access control list, whatever the list says (`ls -le` shows it, `chmod -N` removes it). macOS itself puts a list on `Documents`, `Desktop` and a few other folders of your home directory, so do not use one of those as the workspace directory itself; a folder inside it is fine. And the workspace directory must not be on a volume that ignores ownership, which is the usual setting of an external drive (Finder, Get Info, "Ignore ownership on this volume"): every user of the computer has the owner's rights there. Vault and KMS unlock are **not supported on the BSDs**, where the tool does not read access control lists: `add-backend` and an unlock through a backend slot refuse there, before anything is read, asked or sent; every other command works, and a workspace that has a backend slot opens with `--unlock passphrase` or `--unlock fido2`. **Windows is not supported at all** (`spo` says so and exits). The macOS check has run in CI on a Mac only, not yet on an operator's machine.

## What it gives you

A Vault or KMS key is one factor of a `composite` slot. The slot needs two things to open:

* the backend, which unwraps a random 32-byte secret stored in the slot, and
* a factor the backend does not control: a passphrase for this slot only, or a FIDO2 authenticator.

Whoever runs the backend has the first half and not the second. A stolen copy of the workspace with the passphrase has the second half and not the first. The wrap at the backend is bound to this workspace and this slot, so it cannot be moved to another one.

Under the `standard` policy the passphrase slot and the recovery slot still open the workspace alone. A backend slot there is another way in, not more strength. Under `hardware` and `strict` the backend must be paired with a FIDO2 authenticator; a backend with a passphrase is refused there.

Your credential stays yours. The tool never stores a Vault token or an AWS key in the workspace or in `config.toml`, never puts one on a command line, and never passes one to another program.

## `config.toml` decides where your credential goes

The slot stores the backend's kind, address, namespace and key. That copy is only a claim: anyone who can write the workspace file or a backup could change it. So at every unlock, `store verify`, backup check and restore, the tool compares the slot's backend with `[vault]` or `[kms]` in `config.toml` first. If any field differs, it stops before it reads your token, before it asks for the slot's passphrase and before it contacts anything. The error shows both values and says the workspace file may have been altered.

Keep `config.toml` as the record of your backend. If you move Vault to a new address, the old slots no longer open through it: open with `--unlock passphrase` (or `fido2`), remove the backend slot and add it again.

Because `config.toml` decides where your token goes, only you may be able to change it. The tool uses `[vault]` or `[kms]` only when `config.toml` is a regular file (not a symbolic link) with one name (no second hard link), owned by you (or root), not writable by group or others, in a workspace directory that is yours (or root's) and that group and others cannot write. A world-writable directory such as `/tmp` is refused even with its sticky bit. Otherwise an unlock through the backend and `add-backend` stop before anything is read, asked or sent, and the error names the file, the reason and the fix. The fix is not only `chmod 600`: someone else may have written the file. Read it, above all `[vault]` and `[kms]`, then write a new file and move it into place:

    umask 077
    cp config.toml config.toml.new     # after you have read it
    mv config.toml.new config.toml
    chmod 700 .                  # the workspace directory

Commands that do not use a backend keep working with such a file, without a warning. But no command rewrites it: `provider set`, `provider order` and `mode set` refuse with the same error and change nothing, because a rewrite would turn the file into your own and make its `[vault]` and `[kms]` trusted.

When you add a slot, the tool prints a fingerprint of the backend (16 hex digits). `workspace slot list` shows it, and so does the notice before every backend call. Note it down. It covers the backend's kind, address, namespace and key, and the client settings that decide where your credential goes: `ca_file`, `auth`, `token_file`, the JWT mount, role and file, the private STS endpoint, the CA files, the role ARN and web identity token file, and `allow_loopback_http`. It covers the paths, not what the files hold. If someone changed one of those settings, or both `config.toml` and the slot, to point at their own server, the fingerprint changes. The tool cannot catch that case by itself: it trusts `config.toml`. The notice comes just before the call, so a changed fingerprint tells you after the fact that your token went somewhere else. If you change a client setting yourself, the fingerprint changes too: note the new one.

## Vault Transit

You need Vault 1.13 or later, or OpenBao: Transit must support `associated_data`. An older server (tested: 1.12.11) ignores the parameter and says so in a warning. The tool refuses an encrypt or decrypt answer that warns about an ignored parameter, and when it adds a slot it checks that an unwrap under another slot id is refused. A server that ignores the binding is refused at that point and no slot is added.

1. Make a Transit key that takes associated data and is not derived:

   ```
   vault secrets enable transit
   vault write -f transit/keys/spo-unlock type=aes256-gcm96
   ```

   Give your policy these three rights and no more:

   ```
   vault policy write spo-unlock - <<'EOF'
   path "transit/keys/spo-unlock" { capabilities = ["read"] }
   path "transit/encrypt/spo-unlock" { capabilities = ["update"] }
   path "transit/decrypt/spo-unlock" { capabilities = ["update"] }
   EOF
   ```

   `encrypt` is needed only to add a slot. A policy for a computer that only unlocks can leave it out.

2. Name it in `config.toml`:

   ```toml
   [vault]
   address = "https://vault.example:8200"
   key = "spo-unlock"
   ca_file = "/etc/spo/vault-ca.pem"   # if your CA is not in the system roots
   ```

   The address must use `https`. Plain `http` is accepted only to a loopback IP address (`http://127.0.0.1:8200`, a local agent or a test server) and only with `allow_loopback_http = true` in the section.

3. Log in the way you normally do. `vault login` keeps the token in `~/.vault-token`, which the tool reads. `VAULT_TOKEN` in the environment works too. For a JWT or OIDC token in a file, set `auth = "jwt"`, `jwt_role` and `jwt_file`.

   Token and JWT files must be regular files that you own and only you can read (`chmod 600`). A symbolic link or a pipe is refused; name the file itself.

   The tool asks Vault about the token first (`auth/token/lookup-self`). A token that never expires (TTL 0) or has the `root` policy is refused. Use a token with a TTL, for example `vault token create -policy=spo-unlock -ttl=1h`, or a JWT login. Your policy needs `read` on `auth/token/lookup-self`, which the `default` policy grants. Service, batch and periodic tokens and a token from an AppRole login all work. An unlock makes three calls and adding a slot makes five, so a token with a limited number of uses needs at least as many. The tool does not renew a token: renew it yourself (`vault token renew`) or log in again. A JWT login makes a new token at Vault for each unlock, which lives there until its TTL ends: give the role a short `token_ttl`.

4. Add the slot:

   ```
   spo -C ws workspace slot add-backend --backend vault --with passphrase
   ```

   It opens the workspace with its current factors, asks twice for a new passphrase for this slot, and prints the slot id.

### Rotate the Transit key

`vault write -f transit/keys/spo-unlock/rotate` changes nothing for a slot: it keeps opening with the version that wrapped it. **Do not raise `min_decryption_version` above that version while the slot exists**: Vault then refuses to unwrap, and the slot does not open until you lower it again. `rewrap` cannot help, because it takes no associated data and refuses the slot's ciphertext. To move a slot to the new version, remove it and add it again, then raise the minimum. Your other ways in open the workspace throughout.

### Several nodes

Use the address of a load balancer or of any node. A standby passes the request on to the active node. When it cannot, it answers with a redirect, which the tool never follows, because your token would go to an address that `config.toml` does not name. The error says so: give the address of the active node.

### What the Vault operator sees

The server handles the slot's random secret in clear while it answers, as every Transit call does. That secret opens nothing without the slot's passphrase or authenticator. The audit log shows when you unlocked, from which address, with which token (its accessor, name and policies) and which key. The token, the secret, the ciphertext and the associated data appear only as HMACs. The HMAC of the associated data is the same at each unlock, so the operator can tell that two unlocks were of one slot. An audit device with `log_raw=true` writes the token and the secret in clear. The tool sends no workspace name, path, pool or command.

### When it is refused

| The error says | What to check |
| --- | --- |
| does not accept the token | The token ended, was revoked, or belongs to another server or namespace. Log in again |
| no policy of the token allows ... | The right it names is missing from the token's policy |
| refused to decrypt | `min_decryption_version` of the key, or the slot was altered |
| sealed or has no active node | Unseal the server, or wait for the cluster to elect one |
| certificate is not trusted | `ca_file`, and that the address is in the certificate |

## AWS KMS

1. Use a symmetric key (`SYMMETRIC_DEFAULT`). Allow `kms:Encrypt` and `kms:Decrypt` for your role. You can require the context in the key policy with the condition keys `kms:EncryptionContext:spo-genesis` and `kms:EncryptionContext:spo-slot`.

2. Name it by its key ARN (not an alias):

   ```toml
   [kms]
   key_arn = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
   ```

   The tool talks to the public KMS and STS endpoints of the ARN's region (`kms.eu-west-1.amazonaws.com`, `sts.eu-west-1.amazonaws.com`) and trusts the system roots. Your web identity token goes to that STS endpoint and nowhere else.

3. Give short-lived credentials. Either a web identity (set `role_arn` and `web_identity_token_file`, or `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`), or temporary credentials in the environment with `AWS_SESSION_TOKEN`, for example:

   ```
   aws sso login
   eval "$(aws configure export-credentials --format env)"
   ```

   Only a temporary key id (`ASIA...`) with a session token is accepted. Static access keys (`AKIA...`) and any other key id are refused. The web identity token file may be a kubelet-projected token (a link into its timestamped directory, mode 0644) or a plain file; it must be owned by you or root and not writable by anyone else, and so must every directory on its path (a root-owned directory with the sticky bit, such as `/tmp`, is fine). See `[kms]` in [config.toml](../reference/config-toml.md).

4. Add the slot:

   ```
   spo -C ws workspace slot add-backend --backend kms --with passphrase
   ```

### When KMS refuses

* A refused signature: the secret key is wrong, or this computer's clock is more than five minutes off.
* The credentials are accepted and the call is not: your role or the key's policy does not grant it. A condition on the encryption context that is not met gives the same answer.
* `DisabledException` or `KMSInvalidStateException`: the key is disabled or scheduled for deletion. The slot opens again after `EnableKey` or `CancelKeyDeletion`. A deleted key closes the slot for good.
* `ThrottlingException`: the tool does not retry. Run the command again.

### Private endpoints only

If you reach KMS or STS through a VPC endpoint, name it explicitly. These settings are for private endpoints only; leave them out otherwise.

```toml
[kms]
key_arn = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
private_endpoint = "https://vpce-0abc.kms.eu-west-1.vpce.amazonaws.com"
private_ca_file = "/etc/spo/kms-ca.pem"          # only if that endpoint's CA is not in the system roots
private_sts_endpoint = "https://vpce-0def.sts.eu-west-1.vpce.amazonaws.com"
private_sts_ca_file = "/etc/spo/sts-ca.pem"      # the CA of private_sts_endpoint only
```

Each CA file applies to its own endpoint only. A CA file without its endpoint is refused. A plain-http private endpoint also needs `allow_loopback_http = true` and a loopback IP address.

## With a FIDO2 authenticator instead of a passphrase

```
spo -C ws --fido2-device /dev/hidraw3 workspace slot add-backend --backend vault --with fido2
```

This makes a new credential on the authenticator for this slot only. Under `hardware` and `strict` this is the only form allowed. Every check that could refuse the slot (the policy, a workspace that needs a rekey first) runs before the authenticator is asked, so a refusal leaves no credential on it.

## Unlock through it

```
spo -C ws --unlock backend store verify
```

The tool checks the slot's backend against `config.toml`, asks for the slot's passphrase (or reads `--passphrase-fd N` once for the whole command), or for the authenticator, and then asks the backend. If the backend fails (refused token, network, wrong key), the command stops at that slot and says which slot and backend failed and what kind of failure it was. It does not try other slots after a backend failure. Your other ways in (`--unlock passphrase`, `fido2` or `recovery-composite`) are not affected. It never shows the token or what the backend answered.

Signing in a session opened this way asks for the composite again: the backend, and the slot's passphrase typed at the terminal. `--passphrase-fd` does not count for that step; with no terminal nothing is signed. A backend with a passphrase can sign in a build without FIDO2 support.

## List and remove

```
spo -C ws workspace slot list
spo -C ws workspace slot remove <slot id>
```

The listing shows the backend's kind, address and key name. Removing a slot is a rotation and asks for the recovery key, as for any slot.

A rotation (`workspace rotate`, `policy set`) does not re-create a backend slot, because the wrap at the backend is bound to the slot id. Removing another slot while a backend slot exists is refused for the same reason. Remove the backend slot first, do the change, then add it again.

## What this does not cover

* Cold-role keys (pool cold, committee cold) are sealed under their own sub-key factor: the sub-key passphrase under `standard`, the authenticator under `hardware`. A backend takes no part in that, on purpose: a cold key must be usable on a computer without a network ([ADR 0011](../explanation/adr/0011-key-custody-and-unlock.md), amendment for issue #24). Use a backend slot for the online workspace that holds the hot keys, and keep the pool cold key in another workspace or on a hardware wallet.
* A real AWS account, KMS key policies with conditions on the encryption context, and a JWT from a real identity provider were not tested ([Tests against real services](../development/real-service-tests.md)).
* The token and the AWS session token are sent as HTTP headers. Go's HTTP and TLS code keeps copies of them that the tool cannot zero; see SPO-Xunlock-SEC-008 for the full list.
