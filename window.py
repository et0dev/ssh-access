"""Linux side of access. Sent over SSH, executed as the development account."""

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple


class KeyType(NamedTuple):
    keygen: tuple[str, ...]
    public: str
    certificate: str


# This file also runs by itself on the development host. Keep one allowlist
# for generation, the grant protocol and certificate-only SSH configuration.
KEY_TYPES = {
    "ed25519": KeyType(("ed25519",), "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
    "p384": KeyType(
        ("ecdsa", "-b", "384"), "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com"
    ),
    "mldsa44-ed25519": KeyType(
        ("mldsa44-ed25519",), "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"
    ),
    "mldsa87-p384": KeyType(("mldsa87-p384",), "ssh-mldsa87-p384", "ssh-mldsa87-p384-cert"),
}


def generate(key, key_type):
    subprocess.run(
        ["ssh-keygen", "-q", "-t", *key_type.keygen, "-N", "", "-C", "", "-f", key],
        check=True,
    )


@contextmanager
def locked(path):
    import fcntl  # Only the Linux grant helper needs this module.

    # Keep the lock outside RuntimeDirectory, which disappears on close.
    with path.with_suffix(".lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        lock.seek(0)
        yield lock


def stop(path):
    unit = path.name + ".service"
    state = subprocess.check_output(
        ["systemctl", "--user", "show", "-p", "LoadState", "--value", unit]
    ).strip()
    if state != b"not-found":
        subprocess.run(["systemctl", "--user", "stop", unit], check=True)


def status(path):
    try:
        expires = int((path / "expires").read_text())
    except FileNotFoundError:
        return "closed"
    left = expires - int(time.time())
    if left <= 0:
        return "closed"
    hours, rest = divmod(left, 3600)
    minutes, seconds = divmod(rest, 60)
    until = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(expires))
    return f"open until {until} ({hours}h {minutes}m {seconds}s remaining)"


def activate(path, expires, private, cert):
    if expires <= time.time():
        raise ValueError("window already expired")
    stop(path)
    # The user manager owns the agent, control sockets and connection lifetime.
    subprocess.run(
        [
            "systemd-run",
            "--user",
            "--quiet",
            "--collect",
            "--service-type=exec",
            "--unit",
            path.name,
            "-p",
            f"RuntimeDirectory={path.name}",
            "-p",
            "RuntimeDirectoryMode=0700",
            "-p",
            f"RuntimeMaxSec={expires - time.time():.3f}",
            "/usr/bin/ssh-agent",
            "-D",
            "-a",
            path / "agent",
        ],
        check=True,
    )
    try:
        for _ in range(100):
            if (path / "agent").is_socket():
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("ssh-agent did not create its socket")
        remaining = expires - int(time.time())
        if remaining <= 0:
            raise ValueError("window expired during setup")
        # ssh-add -C pairs the key with its sibling certificate, verifies the
        # match, and loads only the certified identity into this tier's agent.
        key = path / "key"
        key.write_bytes(private)
        (path / "key-cert.pub").write_bytes(cert)
        agent_env = {**os.environ, "SSH_AUTH_SOCK": str(path / "agent")}
        result = subprocess.run(
            ["ssh-add", "-q", "-C", "-t", str(remaining), key],
            check=False,
            env=agent_env,
            stderr=subprocess.PIPE,
        )
        key.unlink()
        # OpenSSH 9.6 can exit nonzero even when -C succeeded. Check the agent.
        loaded = subprocess.run(
            ["ssh-add", "-L"], check=False, env=agent_env, stdout=subprocess.PIPE
        )
        if loaded.returncode or loaded.stdout.split()[:2] != cert.split()[:2]:
            raise RuntimeError(result.stderr.decode().strip() or "could not load certificate")
        (path / "expires").write_text(str(expires))
    except BaseException:
        stop(path)
        raise


def grant(path, expires, key_type):
    for tool in ("systemd-run", "/usr/bin/nc", "/usr/bin/ssh-agent", "ssh-add"):
        if not shutil.which(tool):
            raise RuntimeError(f"missing {tool} on the development host")
    subprocess.run(
        ["systemctl", "--user", "show", "--property=Version"], stdout=subprocess.DEVNULL, check=True
    )
    if (
        subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "-T", path.parent]).strip()
        != b"tmpfs"
    ):
        raise RuntimeError("the user runtime directory must be on tmpfs")
    # Release the lock while the operator signs. A close or a newer request
    # invalidates this one even if the hardware prompt is still open.
    request = secrets.token_hex(16)
    with locked(path) as lock:
        lock.truncate(0)
        lock.write(request)
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        key = Path(folder) / "key"
        generate(key, key_type)
        private = key.read_bytes()
        public = key.with_suffix(".pub").read_bytes()
    print(public.decode("ascii").strip(), flush=True)
    cert = sys.stdin.buffer.readline(16384)
    if not cert.startswith(key_type.certificate.encode() + b" ") or not cert.endswith(b"\n"):
        raise ValueError(f"expected a signed {key_type.certificate} certificate")
    with locked(path) as lock:
        if lock.read() != request:
            raise RuntimeError("grant superseded by a close or another grant")
        lock.truncate(0)
        activate(path, expires, private, cert)
        print(path.name.removeprefix("ssh-cert-"), status(path))


def main():
    os.umask(0o077)
    runtime = Path(f"/run/user/{os.getuid()}")
    operation, *args = sys.argv[1:]
    tiers = ["lab", "prod"] if operation == "status" else [args[0]]
    for tier in tiers:
        path = runtime / f"ssh-cert-{tier}"
        if operation == "grant":
            grant(path, int(args[1]), KEY_TYPES[args[2]])
        else:
            with locked(path) as lock:
                if operation == "close":
                    lock.truncate(0)
                    stop(path)
                print(tier, status(path))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"access: {error}")
