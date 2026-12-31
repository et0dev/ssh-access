# ssh-access

Use a FIDO2 security key to sign short-lived OpenSSH certificates. Reconnect without another touch until the certificate expires. Keep the signing key on your workstation without running a separate certificate authority service.

Run `access` on the workstation with the security key. Choose the command by **where the SSH connection starts**.

| I want to… | Open a window | Default | Close it early |
| --- | --- | --- | --- |
| Sign in to my usual accounts | `access unlock` | 8 hours | `access lock` |
| Reach lab from this workstation | `access unlock lab` | 24 hours | `access lock lab` |
| Reach production from this workstation | `access unlock prod` | 1 hour | `access lock prod` |
| Let a development account reach lab | `access grant dev lab` | 24 hours | `access close dev lab` |
| Let a development account reach production | `access grant dev prod` | 1 hour | `access close dev prod` |

`dev` is an example SSH alias. Use a hostname or alias from your SSH config. Set the remote user and port there. There is no default remote host or separate machine list.

[Install](#install) · [Set up keys and hosts](SETUP.md) · [Use SSH](#use-ssh) · [Troubleshoot](SETUP.md#troubleshoot)

## Install

Use Python 3.9 or later, OpenSSH with `ssh-keygen` and FIDO2 support, and a security key with resident credentials and user verification. No Python packages are required.

`access` detects Ed25519-SK or P-384-SK from each signer's public key. Temporary keys default to Ed25519 for compatibility. To select P-384 or a hybrid ML-DSA key, see [Choose key algorithms](SETUP.md#choose-key-algorithms).

If you already have a checkout, [run from source](#run-from-source). For a user install, open a terminal in your Downloads directory and use Git to build a flat ZIP. Skip this step if you already have the packaged `ssh-access.zip`.

```sh
git clone https://github.com/et0dev/ssh-access.git
git -C ssh-access archive --format=zip --output=../ssh-access.zip HEAD access access.cmd login.py window.py README.md SETUP.md LICENSE
```

GitHub’s **Download ZIP** includes a parent folder. Extract it first and [run from source](#run-from-source) if you prefer that download.

### Windows Command Prompt

Check the Python launcher and OpenSSH client first. Look for your signer's key type in the output.

```cmd
py -3 --version
ssh -V
ssh -Q key | findstr "sk-ssh-ed25519 sk-ecdsa-sha2-nistp384"
```

Run in **CMD** as your normal user. The PowerShell command adds the install directory to your [user PATH](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables?view=powershell-5.1). The `set` command updates the current prompt.

```cmd
if not exist "%USERPROFILE%\bin\ssh-access" mkdir "%USERPROFILE%\bin\ssh-access"
tar -xf "%USERPROFILE%\Downloads\ssh-access.zip" -C "%USERPROFILE%\bin\ssh-access"
powershell -NoProfile -Command "$d = Join-Path $env:USERPROFILE 'bin\ssh-access'; $p = [Environment]::GetEnvironmentVariable('Path','User'); if (($p -split ';') -notcontains $d) { [Environment]::SetEnvironmentVariable('Path', ($p + ';' + $d).TrimStart(';'), 'User') }"
set "PATH=%USERPROFILE%\bin\ssh-access;%PATH%"
cd /d "%USERPROFILE%"
where access
access status
```

To update, repeat the `tar` command with the new ZIP. Run `access status` to check the installation.

### Ubuntu

Check that SSH lists your signer's key type and that `findmnt` reports `tmpfs` for your runtime directory.

```sh
python3 --version
ssh -V
ssh -Q key | grep -E 'sk-ssh-ed25519|sk-ecdsa-sha2-nistp384'
findmnt -n -o FSTYPE -T "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
```

Install for your user. Ubuntu's default login profile adds `~/.local/bin` to PATH at your next login.

```sh
mkdir -p ~/.local/bin ~/.local/lib/ssh-access
python3 -m zipfile -e ~/Downloads/ssh-access.zip ~/.local/lib/ssh-access
chmod +x ~/.local/lib/ssh-access/access
ln -sT ~/.local/lib/ssh-access/access ~/.local/bin/access
export PATH="$HOME/.local/bin:$PATH"
command -v access
access status
```

To update, repeat the extraction and `chmod` commands. Keep the existing symlink.

### Run from source

From the repository root, use `./access status` on Linux or `access.cmd status` in Windows CMD. In PowerShell, use `.\access.cmd status`. Keep the helper files beside the launcher.

To package the committed version for either platform, run this command in the repository root.

```sh
git archive --format=zip --output=ssh-access.zip HEAD access access.cmd login.py window.py README.md SETUP.md LICENSE
```

## Use SSH

Run `access` with no arguments to check local status. It works offline and prints the same output as `access status`. On a fresh install, expect this output.

```text
login closed
lab closed
prod closed
```

Follow [Set up keys and hosts](SETUP.md) before unlocking. Each window has its own key and expiry. Append a positive duration in seconds, minutes, hours, or days, such as `90s`, `30m`, `8h`, or `1d`. Before approving a signature, check the recipient, expiry, and signing key.

### Connect from your workstation

```sh
access unlock 8h
ssh dev hostname
access unlock lab 1h
ssh lab-web hostname
access status
access lock lab
```

If you need a network route through `dev`, run `ssh -J dev lab-web hostname` while your lab window is open. With [ProxyJump](https://man.openbsd.org/ssh.1#J), your workstation authenticates to the target. The jump account needs TCP forwarding permission and gets no lab window.

### Let a development host connect

Use a grant when processes on the development host need to start their own SSH connections. **Anyone running as that account can use its open windows.** The security key stays on your workstation.

Run these commands on the workstation. The nested SSH command checks access from the development account. Run the last command when you finish.

```sh
access grant dev lab 1h
access status dev
ssh dev "ssh lab-web hostname"
access close dev lab
```

`access status dev` shows only the lab and prod windows on `dev`. Use `access`, `access status`, or `access status --local` to check only your workstation. An open window reports the stored expiry. The SSH test checks whether the target accepts it.

### Know what closes

- `access lock` closes personal login only. Use `access lock lab` or `access lock prod` for a local tier. Existing connections stay open.
- `access close dev lab` ends the remote lab window and disconnects sessions using its managed proxy. A replacement grant also disconnects those sessions. Other windows stay open.
- Expiry blocks new certificate logins. Early cleanup cannot revoke a copied key and certificate or stop detached jobs. See [where keys live](SETUP.md#where-keys-live).

Run `access --help` for all commands or `access grant --help` for a single command.

## License

[MIT](LICENSE) © 2026 Carl Stephen.
