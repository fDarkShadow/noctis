#!/usr/bin/env python3
"""eSeSIX Thintune "radmin" remote administration service mock — CVE-2004-2048.

Thintune firmware 2.4.38 and earlier runs radmin on TCP 25702: it greets with a
line carrying "JSRAFV-1", takes a password line, answers "+yep" when it is the
hardcoded "jstwo", then "shell" answers "+yep here you are" and the connection
becomes a root shell. Raw TCP only (no HTTP/HTTPS): the inventory's extra
hosts are the modes below.

THINTUNE_MODE
  vuln      "jstwo" accepted; the shell runs `echo NOCTIS$((a+b))`,
            `expr a + b` and `id` (uid=0).
  noarith   vuln, but an old shell without $((...)) nor expr: echo prints its
            argument literally, expr is not found; `id` still answers uid=0.
  noexec    vuln, but the shell prints nothing back (only a prompt).
  reflect   vuln, but the "shell" only echoes the typed line (no execution) —
            the random sum must never be "found" in the echo.
  patched   fixed firmware: "jstwo" is rejected ("-nope") and the
            connection closes.
  other     another service on the port (no "JSRAFV-1" greeting) that answers
            "+yep" to everything — the gate must stop the test.

THINTUNE_SLOW_GREETING=1: the greeting is sent ~1.5 s after the connection.
THINTUNE_SLOW_SHELL=1: "+yep here you are" is sent ~1 s after "shell".
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("THINTUNE_MODE", "patched")
SLOW = os.environ.get("THINTUNE_SLOW_GREETING", "0") == "1"
SLOW_SHELL = os.environ.get("THINTUNE_SLOW_SHELL", "0") == "1"
PORT = int(os.environ.get("RADMIN_PORT", "25702"))
PASSWORD = "jstwo"
PROMPT = b"# "


def read_line(f):
    line = f.readline()
    if not line:
        return None
    return line.decode("latin-1").rstrip("\r\n")


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    m = re.fullmatch(r"echo (.*)", cmd)
    if m:
        arg = m.group(1)
        if MODE == "vuln":
            arg = re.sub(r"\$\(\((\d+)\+(\d+)\)\)",
                         lambda x: str(int(x.group(1)) + int(x.group(2))), arg)
        return arg + "\n"
    m = re.fullmatch(r"expr (\d+) \+ (\d+)", cmd)
    if m:
        if MODE == "vuln":
            return str(int(m.group(1)) + int(m.group(2))) + "\n"
        return "sh: expr: not found\n"
    if cmd == "id":
        return "uid=0(root) gid=0(root)\n"
    return "sh: %s: not found\n" % cmd.split()[0]


def shell(conn, f):
    conn.sendall(PROMPT)
    while True:
        line = read_line(f)
        if line is None or line.strip() == "exit":
            return
        if MODE == "noexec":
            out = ""
        elif MODE == "reflect":
            out = line + "\n"
        else:
            out = "".join(run_one(c) for c in line.split(";"))
        conn.sendall(out.encode() + PROMPT)


def handle(conn):
    f = conn.makefile("rb")
    try:
        if SLOW:
            time.sleep(1.5)
        if MODE == "other":
            conn.sendall(b"220 service ready\n")
            while read_line(f) is not None:
                conn.sendall(b"+yep\n")
            return
        conn.sendall(b"JSRAFV-1 radmin 2.4.38 ready\n")
        password = read_line(f)
        if password is None:
            return
        if MODE == "patched" or password != PASSWORD:
            conn.sendall(b"-nope\n")
            return
        conn.sendall(b"+yep\n")
        while True:
            line = read_line(f)
            if line is None:
                return
            if line.strip() == "shell":
                if SLOW_SHELL:
                    time.sleep(1.0)
                conn.sendall(b"+yep here you are\n")
                shell(conn, f)
                return
            conn.sendall(b"-unknown command\n")
    except OSError:
        pass
    finally:
        f.close()
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
