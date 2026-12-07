#!/usr/bin/env python3
"""_sshpw.py - tiny stdlib (pty) SSH password driver for the lab attacks.

OpenSSH reads the password from the controlling TTY, not stdin, so a password
cannot be piped in with subprocess. We allocate a pseudo-terminal with the
standard-library `pty` module and type the password into it, exactly like a
human would. No third-party packages, no internet needed at build time.

Used by 01_ssh_bruteforce.py (auth attempts) and 05_malware_download.py
(authenticated post-compromise file drop). Lab LAN targets only.
"""
import os, pty, select, time


def ssh_run(user, host, password, remote_cmd, timeout=14):
    """Run `remote_cmd` on host over SSH with password auth.
    Returns (ok, output). ok=True if the remote command ran (auth succeeded)."""
    argv = ["ssh", "-tt",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=5",
            "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no",
            "-o", "NumberOfPasswordPrompts=1",
            f"{user}@{host}", remote_cmd]
    pid, fd = pty.fork()
    if pid == 0:  # child -> becomes ssh
        os.execvp("ssh", argv)
        os._exit(127)
    buf = b""
    sent = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.5)
        if fd in r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            buf += data
            low = buf.lower()
            if not sent and (b"password:" in low or b"password for" in low):
                os.write(fd, (password + "\n").encode())
                sent = True
        else:
            if sent and buf:
                # auth answered and the stream went quiet -> command finished
                pass
        if b"permission denied" in buf.lower():
            break
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass
    out = buf.decode(errors="ignore")
    ok = ("uid=" in out) or ("__CMD_OK__" in out)
    denied = "permission denied" in out.lower()
    return (ok and not denied), out
