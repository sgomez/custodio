#!/usr/bin/python3 -I
"""Run one signing process under `pkttyagent` on a pseudo-terminal and record what the agent printed (F233). Usage:
dialog-pty.py DIR LABEL PASSWORD-FILE -- CMD ARG...
The agent is `pkttyagent --process <this process> --notify-fd N`, so it is the only agent of the session (the account has none else); CMD is started once
the agent has registered, with no terminal. When the agent asks for the password, it is typed. Writes DIR/LABEL.out (the bytes of the agent's terminal),
DIR/LABEL.comm (the hex of /proc/<pid>/comm of CMD, read while CMD waits for the agent) and DIR/LABEL.rc (the exit status of CMD)."""
import os
import pty
import re
import select
import termios
import signal
import sys
import time


def comm_of(pid):
    try:
        with open(f"/proc/{pid}/comm", "rb") as f:
            return f.read()
    except OSError:
        return b""


def exec_done(pid, program):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().split(b"\0")[0] == program.encode()
    except OSError:
        return False


def main():
    out_dir, label, pw_file = sys.argv[1:4]
    cmd = sys.argv[5:]
    with open(pw_file, "rb") as f:
        password = f.read().strip()
    # polkitd hands a request to the agent registered for the requesting process itself (the log says "unix-process:PID"), as the CLI's own agent is, so CMD is started stopped, the
    # agent is registered for its pid, and CMD goes on (the exec after the stop sets its `comm`)
    log = os.open(os.path.join(out_dir, label + ".log"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    child = os.fork()
    if child == 0:
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
        os.dup2(log, 1)
        os.dup2(log, 2)
        os.kill(os.getpid(), signal.SIGSTOP)
        os.execv(cmd[0], cmd)
    os.waitpid(child, os.WUNTRACED)
    before = comm_of(child)
    ready_r, ready_w = os.pipe()
    os.set_inheritable(ready_w, True)
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("pkttyagent", ["pkttyagent", "--process", str(child), "--notify-fd", str(ready_w)])
    os.close(ready_w)
    out = bytearray()
    r, _, _ = select.select([ready_r], [], [], 20)
    if not r:
        os.kill(pid, 9)
        os.kill(child, 9)
        sys.exit("the agent did not register")
    os.kill(child, signal.SIGCONT)
    comm = b""
    mark = 0  # the output up to here was answered: a prompt after it asks for the password again (one prompt per dialog)
    rc = None
    deadline = time.time() + int(os.environ.get("DIALOG_PTY_SECONDS", "60"))
    while rc is None and time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.1)
        now = comm_of(child)
        # the exec happened when the command line is the command (the comm of a Python client is the one of this script's own process)
        if now and (now != before or exec_done(child, cmd[0])):
            comm = now
        done, status = os.waitpid(child, os.WNOHANG)
        if done:
            rc = os.waitstatus_to_exitcode(status)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            out += chunk
            if comm and re.search(rb"Password: $", bytes(out[mark:])):
                # the agent clears ECHO after it prints the prompt: a password typed before that is echoed and lost
                for _ in range(100):
                    if not termios.tcgetattr(fd)[3] & termios.ECHO:
                        break
                    time.sleep(0.02)
                os.write(fd, password + b"\n")
                mark = len(out)
    if rc is None:
        os.kill(child, 9)
        rc = 124
    end = time.time() + 1.0
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
    os.kill(pid, 15)
    os.waitpid(pid, 0)
    with open(os.path.join(out_dir, label + ".out"), "wb") as f:
        f.write(bytes(out))
    with open(os.path.join(out_dir, label + ".comm"), "w") as f:
        f.write(comm.hex() + "\n")
    with open(os.path.join(out_dir, label + ".rc"), "w") as f:
        f.write(f"{rc}\n")


main()
