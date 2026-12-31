"""Independent short-lived OpenSSH identities on the workstation."""

import base64
import hashlib
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

# Both local unlocks and remote grants use the same handle and principal.
SIGNERS = {
    "login": ("login", "access-login"),
    "lab": ("ca-lab", "lab"),
    "prod": ("ca-prod", "prod"),
}


def directory(tier):
    # Keep the original login path. Never share paths with the remote agents.
    name = "ssh-cert-login" if tier == "login" else f"ssh-cert-local-{tier}"
    if os.name == "nt":
        # Keep this machine's temporary key out of the roaming profile.
        return Path(os.environ["LOCALAPPDATA"]) / name
    return Path(os.getenv("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / name


def config(tier, patterns, keys):
    def quote(path):
        value = path.absolute().as_posix()
        if any(c in value for c in ('"', "\n", "\r", "$")):
            raise ValueError("unsupported character in SSH identity path")
        return '"' + value.replace("%", "%%") + '"'

    root = directory(tier)
    if tier == "login":
        options = f"""CertificateFile {quote(root / "key-cert.pub")}
    IdentityFile {quote(root / "key")}
    IdentityFile {quote(keys / "login")}"""
    else:
        # With certificate-only algorithms, OpenSSH needs to discover the
        # sibling -cert.pub from IdentityFile to retain the private key path.
        options = f"""IdentityFile {quote(root / "key")}
    IdentityAgent none
    PubkeyAcceptedAlgorithms ssh-ed25519-cert-v01@openssh.com
    PreferredAuthentications publickey"""
    print(f"""Host {" ".join(patterns)}
    {options}
    IdentitiesOnly yes
    AddKeysToAgent no
    ForwardAgent no
    ControlPath none""")


def signer_public(keys, tier):
    handle, _ = SIGNERS[tier]
    pub = keys / f"{handle}.pub"
    fields = pub.read_bytes().split()
    if len(fields) < 2:
        raise ValueError(f"invalid public key in {pub}")
    kind, encoded = fields[:2]
    blob = base64.b64decode(encoded, validate=True)
    algorithm = b"sk-ssh-ed25519@openssh.com"
    application = f"ssh:access-{handle}".encode()
    prefix = len(algorithm).to_bytes(4, "big") + algorithm + (32).to_bytes(4, "big")
    if (
        kind != algorithm
        or not blob.startswith(prefix)
        or blob[len(prefix) + 32 :] != len(application).to_bytes(4, "big") + application
    ):
        raise ValueError(f"expected an {application.decode()} security key in {pub}")
    public = kind + b" " + encoded
    fingerprint = b"SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=")
    return public.decode("ascii"), fingerprint


def trust(keys, tier):
    public, _ = signer_public(keys, tier)
    _, principal = SIGNERS[tier]
    print(f'cert-authority,principals="{principal}",no-agent-forwarding {public} {principal}')


@contextmanager
def locked(root):
    root.mkdir(mode=0o700, exist_ok=True)
    if os.name != "nt":
        stat = root.lstat()
        if root.is_symlink() or stat.st_uid != os.getuid() or stat.st_mode & 0o077:
            raise RuntimeError(f"{root} must be private and owned by the current user")
    # OS locks release even on interruption. Never hold one during a PIN prompt.
    with (root / "lock").open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def clear(root):
    for name in ("key", "key-cert.pub", "active"):
        (root / name).unlink(missing_ok=True)


def active(root):
    try:
        token, deadline = (root / "active").read_text().split()
    except FileNotFoundError:
        clear(root)
        return None
    if int(deadline) <= time.time() or not all(
        (root / name).is_file() for name in ("key", "key-cert.pub")
    ):
        clear(root)
        return None
    return token, int(deadline)


def status(tier):
    root = directory(tier)
    if not root.exists():
        return f"{tier} closed"
    with locked(root):
        state = active(root)
        if not state:
            return f"{tier} closed"
        expires = state[1]
        until = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(expires))
        hours, rest = divmod(expires - int(time.time()), 3600)
        return f"{tier} open until {until} ({hours}h {rest // 60}m {rest % 60}s remaining)"


def lock(tier):
    root = directory(tier)
    if root.exists():
        with locked(root):
            (root / "pending").unlink(missing_ok=True)
            clear(root)
    print(f"{tier} closed")


def expire(root, token):
    # A renewal must survive the previous window's cleanup process.
    while root.exists():
        with locked(root):
            state = active(root)
            if not state or state[0] != token:
                return
        time.sleep(max(0, min(15, state[1] - time.time())))


def unlock(keys, tier, duration, sign):
    root = directory(tier)
    handle, principal = SIGNERS[tier]
    _, fingerprint = signer_public(keys, tier)
    if os.name != "nt":
        os.umask(0o077)
        fs = subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "-T", root.parent])
        if fs.strip() != b"tmpfs":
            raise RuntimeError("a tmpfs user runtime directory is required")
    token = secrets.token_hex(16)
    pending = root / "pending"
    with locked(root):
        pending.write_text(token)
    try:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            key = Path(tmp) / "key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key], check=True
            )
            expires = int(time.time()) + duration
            cert = sign(
                key.with_suffix(".pub").read_bytes(),
                keys / handle,
                principal,
                expires,
                expected_ca=fingerprint,
            )
            signed = Path(tmp) / "key-cert.pub"
            signed.write_bytes(cert + b"\n")
            with locked(root):
                if not pending.exists() or pending.read_text() != token:
                    raise RuntimeError("unlock cancelled by lock or a newer unlock")
                if expires <= time.time():
                    raise ValueError(f"{tier} window expired during signing")
                # The server independently enforces the signed validity deadline.
                options = {"start_new_session": True}
                if os.name == "nt":
                    options = {
                        "creationflags": subprocess.DETACHED_PROCESS
                        | subprocess.CREATE_NEW_PROCESS_GROUP
                    }
                subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve()), token, tier],
                    cwd=root,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    **options,
                )
                try:
                    (root / "active").write_text(f"{token} {expires}")
                    signed.replace(root / signed.name)
                    key.replace(root / key.name)
                except BaseException:
                    clear(root)
                    raise
    finally:
        with locked(root):
            if pending.exists() and pending.read_text() == token:
                pending.unlink()
    print(status(tier))


if __name__ == "__main__":
    expire(directory(sys.argv[2]), sys.argv[1])
