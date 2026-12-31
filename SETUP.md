# Set up keys and hosts

[Install the CLI](README.md#install) on the workstation where you plug in the security key. Keep a working SSH session or console open until you verify the new access.

1. [Prepare your security key](#prepare-your-security-key).
2. [Set up personal login](#set-up-personal-login) for accounts such as `dev`.
3. [Configure target trust](#configure-target-trust) on the lab or production accounts you need.
4. Choose [direct connections](#connect-from-the-workstation), [remote grants](#grant-access-to-a-development-host), or both.

Skip the last two steps if you only need personal login. The examples use `dev` for a development host and `lab-web` for a target. Replace them with your own SSH aliases.

## Choose key algorithms

**Signer.** Each YubiKey or other FIDO2 device signs certificates using its existing `ed25519-sk` or `ecdsa384-sk` credential. Keep each handle and its matching `.pub` file together, including for remote grants. The tool checks the application for the requested role and verifies the signing fingerprint, user presence and user verification.

**Temporary key.** The machine starting the SSH connection generates a new key for each window. Set `ACCESS_TEMP_KEY_TYPE` on the workstation or override it with `--temp-key-type` on `unlock`, `grant` and `config`. The workstation passes the choice to the development host. Unsupported algorithms fail without falling back.

| Value | Temporary key | OpenSSH support |
|---|---|---|
| `ed25519` (default) | Ed25519 | Existing installations |
| `p384` | ECDSA on NIST P-384 | Existing installations with ECDSA |
| `mldsa44-ed25519` | ML-DSA-44 with Ed25519 | 10.6 or later |
| `mldsa87-p384` | ML-DSA-87 with P-384 | 10.7 or later |

Check `ssh -Q key` on the workstation and development host. For grants, check that the development host's `ssh-add` and `/usr/bin/ssh-agent` also support the keys. Targets must accept the temporary certificate type and the CA signature. A hybrid temporary key still relies on a classical FIDO signer for certificate issuance.

For example, to try P-384 locally, print the lab block and replace the corresponding block in your workstation SSH config before unlocking.

```sh
access config --local lab "lab-*" --temp-key-type p384
access unlock lab 1h --temp-key-type p384
ssh lab-web hostname
```

For remote use, apply the output of `access config lab "lab-*" --temp-key-type p384` on the development host and run `access grant dev lab 1h --temp-key-type p384` on the workstation. The generated lab and prod blocks pin the certificate type. Update those blocks whenever you change the temporary algorithm. Changing only the temporary algorithm leaves the CA trust entries intact.

## Prepare your security key

**Already enrolled?** Keep your existing files. If you have the device but lost the files, [recover the handles](#recover-the-handles). If OpenSSH asks to overwrite a resident credential, answer `n`.

### Enroll a new device

Set a FIDO2 PIN using your device manager. For a YubiKey, see [Yubico's OpenSSH guide](https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html). Connect one device at a time. Start in an empty directory outside the repository.

**Windows CMD**

```cmd
mkdir "%USERPROFILE%\.ssh\access\primary"
cd /d "%USERPROFILE%\.ssh\access\primary"
```

**Ubuntu**

```sh
mkdir -p -m 700 ~/.ssh/access/primary
cd ~/.ssh/access/primary
```

The first credential handles personal login. The other credentials sign lab and production certificates. The optional file passphrase is separate from the FIDO2 PIN.

For P-384, use [OpenSSH 10.7 or later](https://www.openssh.org/txt/release-10.7) with an ES384-capable FIDO provider and device. Check for `sk-ecdsa-sha2-nistp384@openssh.com` in `ssh -Q key`. Use `ecdsa384-sk` specifically. Plain `ecdsa-sk` selects P-256.

```sh
ssh-keygen -t ecdsa384-sk -O resident -O verify-required -O application=ssh:access-login -C login -f login
ssh-keygen -t ecdsa384-sk -O resident -O verify-required -O application=ssh:access-ca-lab -C ca-lab -f ca-lab
ssh-keygen -t ecdsa384-sk -O resident -O verify-required -O application=ssh:access-ca-prod -C ca-prod -f ca-prod
```

For compatibility with older clients and devices that support `sk-ssh-ed25519@openssh.com`, use these commands instead.

```sh
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:access-login -C login -f login
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:access-ca-lab -C ca-lab -f ca-lab
ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:access-ca-prod -C ca-prod -f ca-prod
```

Keep the handles (`login`, `ca-lab`, `ca-prod`) and matching `.pub` files together on the workstation. Only share the public keys. Record the fingerprints so you can identify the device later.

```sh
ssh-keygen -lf login.pub
ssh-keygen -lf ca-lab.pub
ssh-keygen -lf ca-prod.pub
```

### Add a spare or another workstation

Enroll each additional device independently. For a spare, use a separate `spare` directory beside `primary`. Install the public entries for each device on the relevant accounts. Test the spare before storing it offline.

Use `--keys` to select another directory for `unlock`, `grant`, `trust-login`, `trust-local`, or `config login`. For example, run `access trust-login --keys ~/.ssh/access/spare`. To change the default, set `ACCESS_KEYS` to the directory. Regenerate the login configuration if the direct login handle moves.

### Rotate a signer

Keep the original directory and working session. Enroll the replacement in a separate directory. On the same device, keep the role's application unchanged and add a distinct [resident user](https://man.openbsd.org/ssh-keygen.1#user) such as `-O user=rotation2` to the enrollment command. Decline any overwrite prompt.

Add the new trust entries alongside the old ones. For example, use `access trust-local lab --keys ~/.ssh/access/next`, then `access unlock lab 10m --keys ~/.ssh/access/next`. Test a fresh SSH connection and any remote grants. Switch the default directory once all roles work, then retire the old trust entries and credentials.

### Recover the handles

In an empty directory, run [`ssh-keygen -K`](https://man.openbsd.org/ssh-keygen.1#K) with the enrolled device connected. Check each recovered public key with `ssh-keygen -lf` and its filename. Match the fingerprints to your records. Rename each pair to the original handle name and its `.pub` companion. Move them to your key directory without overwriting existing files.

If a device is lost, use your spare or console to remove its direct login and certificate authority (CA) lines from every affected account. Enroll the replacement and test it before retiring other recovery access.

## Set up personal login

Use `%USERPROFILE%\.ssh\config` in Windows or `~/.ssh/config` on Linux for workstation settings. The server-side file is `~/.ssh/authorized_keys` in the account you want to reach. `access trust-login`, `access trust-local`, and `access config` print text. They never edit either file.

### Configure the destination account

1. For direct login with a PIN and touch, prefix the full line from `login.pub` with `verify-required` and a space. Add it to the account's [authorized_keys](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT).
2. On the workstation, run `access trust-login`. Add its output as another line on that account to accept temporary personal certificates.
3. Preserve applicable restrictions such as `from=`, `command=`, or `restrict` on the new entry. The entries authorize access independently.

Both lines use the same public key. Replace each placeholder with the full public key line.

```text
verify-required <contents of login.pub>
cert-authority,principals="access-login",no-agent-forwarding <contents of login.pub>
```

Omit the personal certificate entry on accounts that require a separate lab or production approval. A direct login entry also allows access outside a window. Keep it only if you want that recovery path.

### Configure the workstation

Keep an existing SSH alias if you have one. Otherwise add a block like this to your SSH config.

```sshconfig
Host dev
	HostName dev.example.org
	User developer
```

Run `access config login dev`. Copy the output near the top of the workstation config, before conflicting defaults. Keep your host and user settings. You can list several aliases in one command.

Verify the server's host key fingerprint through a trusted channel. With the login window closed, test direct login. Then open a window and test a fresh connection without interactive prompts.

```sh
ssh dev hostname
access unlock 8h
ssh -o BatchMode=yes -o IdentityAgent=none -v dev hostname
```

Look for the server accepting a `-CERT` key of the selected type in the verbose output. A successful login with a different key does not verify the certificate.

## Configure target trust

Use `prod` for any host that can administer production. Run the matching command on each workstation. Add its output to the target account's `~/.ssh/authorized_keys`.

| Target | Command on workstation | Public key | Required principal |
| --- | --- | --- | --- |
| Lab | `access trust-local lab` | `ca-lab.pub` | `lab` |
| Production | `access trust-local prod` | `ca-prod.pub` | `prod` |

One entry per device and tier accepts both local unlocks and remote grants. The SSH alias selects the recipient of a grant. Changing aliases leaves the certificate principal unchanged. Never put the tier signing keys on ordinary login lines.

For example, a lab account accepts a line of this form.

```text
cert-authority,principals="lab",no-agent-forwarding <contents of ca-lab.pub>
```

**Upgrading from machine-specific principals** — Preserve the key and restrictions. Change the principal to `lab` or `prod`. To let old certificates expire during a transition, temporarily list both names, such as `principals="dev-lab,lab"`. Remove the old name after expiry. Leave `access-login` unchanged.

## Connect from the workstation

Run these commands on the workstation. Replace the patterns with names you actually pass to SSH. Copy the resulting blocks near the top of the **workstation's** SSH config.

```sh
access config --local lab "lab-*"
access config --local prod "prod-*"
```

Keep login, lab, and prod patterns separate. If your generated login block starts with `Host *`, narrow that block to `Host * !lab-* !prod-*` for this example. Keep unrelated defaults intact. OpenSSH [discovers the certificate beside the temporary key](https://man.openbsd.org/ssh_config.5#IdentityFile) only when no explicit `CertificateFile` applies. Use a separate alias for direct recovery.

```sh
access unlock lab 1h
ssh lab-web hostname
access lock lab
```

## Grant access to a development host

The development account needs Linux, Python 3.9 or later, OpenSSH client tools, `findmnt`, OpenBSD netcat at `/usr/bin/nc`, and a systemd user manager. The workstation sends [window.py](window.py) over SSH with agent forwarding disabled. You do not need to install `access` or copy security key handles to the development host.

### Check the development account

Run these checks **on the development host** as the user receiving grants.

```sh
python3 --version
command -v ssh ssh-agent ssh-add ssh-keygen findmnt systemd-run /usr/bin/nc
findmnt -n -o FSTYPE -T "/run/user/$(id -u)"
systemctl --user show --property=Version
```

Expect `tmpfs` and a systemd version. On Ubuntu, the relevant packages are `python3`, `openssh-client`, `util-linux`, `netcat-openbsd`, and `systemd`. If the user manager stops at logout, its windows close. An administrator can enable lingering with `loginctl enable-linger developer` for the intended account.

### Configure outgoing SSH

Run these commands **on the workstation**. Omit `--local` to generate the configuration for the development account.

```sh
access config lab "lab-*"
access config prod "prod-*"
```

Place the output near the top of the **development account's** `~/.ssh/config`. Keep the generated `ProxyCommand` and `ControlPath` in effect. A conflicting `ProxyJump` or a separate connection pool can prevent session cleanup.

Verify the target host key from the development account before running unattended jobs. Then follow [Let a development host connect](README.md#let-a-development-host-connect). For Ansible, use the [OpenSSH connection plugin](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/ssh_connection.html) and match the inventory's SSH destinations. Run this on the development host during an open grant to use the generated control paths.

```sh
ANSIBLE_SSH_ARGS=-C ansible -i inventory lab-web -m ping
```

## Where keys live

- **Workstation.** Each unlock creates an unencrypted temporary key in `ssh-cert-login`, `ssh-cert-local-lab`, or `ssh-cert-local-prod`. The parent is `$XDG_RUNTIME_DIR` on Linux (by default `/run/user/<uid>`) or `%LOCALAPPDATA%` on Windows. Keep those directories private. A background process removes the files at expiry.
- **Development account.** The host generates a fresh key on tmpfs and sends its public key to the workstation. The workstation checks the [security key signature](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) for presence and verification before returning the certificate. The host loads it into a dedicated agent and removes the private key file. The generated proxies [stop with that agent](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#BindsTo=).
- **Target.** The server checks the signed expiry at authentication. The signer chooses the duration. CLI defaults do not impose a server limit. Remove other standing credentials if access must require an open window.

## Troubleshoot

| Symptom | Check |
| --- | --- |
| Windows cannot find `py` or `access` | Run `where py` and `where access`. Install the Python launcher if missing. Reopen CMD after a PATH change. |
| A key already exists on the device | Answer `n` and [recover the handles](#recover-the-handles). |
| SSH cannot resolve the development alias | Check `ssh -G dev` for the expected hostname and user. Omit the host from `access status` for an offline check. |
| Login still asks for a touch | Check `access status` and `ssh -G dev`. Confirm the account trusts the matching `access-login` signer. |
| A tier reports open but SSH rejects it | Run `ssh -v lab-web hostname` on the machine starting the connection. Check the target's principal, CA fingerprint and clock. Check that `PubkeyAcceptedAlgorithms` allows the temporary certificate and [CASignatureAlgorithms](https://man.openbsd.org/sshd_config.5#CASignatureAlgorithms) permits the signer's key type. |
| A remote grant disappears or fails | Run `systemctl --user status ssh-cert-lab.service` or `systemctl --user status ssh-cert-prod.service` on the development host. Check the user manager and runtime directory. |
