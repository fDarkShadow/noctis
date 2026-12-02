#!/usr/bin/env python3
r"""ProFTPD 1.3.3c backdoor control-channel mock for CVE-2010-20103.

Pure protocol simulation — no subprocess, no exec, no os.system. The "shell"
below only understands `echo` with literal text and `$((A*B))` / `$((A+B))`
integer arithmetic, which is all the feed's benign proof needs.

Modes (PROFTPD_MODE):
  vuln     backdoored 1.3.3c: `HELP ACIDBITCHEZ` gets no FTP reply and switches
           the connection to a (simulated) root shell that evaluates the
           arithmetic expansion of every following `echo` line.
  PROFTPD_SHELL=bourne (with vuln) models a pre-POSIX Bourne /bin/sh
           (e.g. Solaris 10): no $(( )) expansion, but `expr A \* B` in
           backticks works — exercises the feed's legacy-shell command.
  patched  clean ProFTPD 1.3.3c (same banner): `HELP ACIDBITCHEZ` -> 502, and an
           `echo ...` line -> `500 ECHO ... not understood`, which reflects the
           literal `$((A*B))` text but never evaluates it.

Plaintext FTP control channel on $FTP_PORT (default 21).
"""
import os
import re
import socket
import threading

VULN = os.environ.get("PROFTPD_MODE", "patched") == "vuln"
PORT = int(os.environ.get("FTP_PORT", "21"))

BANNER = b"220 ProFTPD 1.3.3c Server (NOCTIS backdoor mock) [127.0.0.1]\r\n"
BOURNE = os.environ.get("PROFTPD_SHELL", "posix") == "bourne"
ARITH = re.compile(r"\$\(\(\s*(\d+)\s*([*+])\s*(\d+)\s*\)\)")
EXPR = re.compile(r"`expr\s+(\d+)\s+\\?\*\s+(\d+)\s*`")


def fake_shell(line):
    """Evaluate one shell line the way /bin/sh would for the feed's probe."""
    out = []
    for cmd in line.split(";"):
        cmd = cmd.strip()
        if not cmd:
            continue
        if cmd == "echo" or cmd.startswith("echo "):
            arg = cmd[5:]
            arg = EXPR.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), arg)
            if BOURNE:
                if "$((" in arg:
                    out.append("sh: syntax error: `(' unexpected\n")
                    continue
            arg = ARITH.sub(
                lambda m: str(int(m.group(1)) * int(m.group(3)) if m.group(2) == "*"
                              else int(m.group(1)) + int(m.group(3))),
                arg,
            )
            out.append(arg + "\n")
        else:
            out.append("sh: 1: %s: not found\n" % cmd.split()[0])
    return "".join(out).encode()


def ftp_reply(cmd):
    upper = cmd.upper()
    verb = upper.split(" ", 1)[0]
    if verb == "USER":
        return b"331 Password required.\r\n"
    if verb == "PASS":
        return b"530 Login incorrect.\r\n"
    if verb == "QUIT":
        return b"221 Goodbye.\r\n"
    if verb == "HELP":
        arg = cmd.split(" ", 1)[1].strip() if " " in cmd else ""
        if not arg:
            return b"214-The following commands are recognized (* =>'s unimplemented):\r\n214 Direct comments to root@localhost\r\n"
        return ("502 Unknown command '%s'\r\n" % arg.upper()).encode()
    return ("500 %s not understood\r\n" % cmd).encode()


def handle(conn):
    conn.sendall(BANNER)
    f = conn.makefile("rb")
    shell = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if shell:
                conn.sendall(fake_shell(text.replace("\r", "")))
                continue
            if VULN and text.strip().upper() == "HELP ACIDBITCHEZ":
                shell = True  # backdoor: no FTP reply, the socket becomes a shell
                continue
            conn.sendall(ftp_reply(text.strip()))
            if text.strip().upper().startswith("QUIT"):
                break
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
