#!/usr/bin/env python3
"""vsftpd 2.3.4 ":)" backdoor mock for CVE-2011-2523.

Pure protocol simulation — no subprocess, no exec, no os.system, no file I/O.
The "shell" on 6200 is a tiny interpreter that only understands:
  echo <text>   — with $((A+B)) / $((A-B)) integer arithmetic expanded
  id            — a canned uid/gid line
  exit          — closes the shell
Anything else gets "sh: 1: <cmd>: not found".

Modes (VSFTPD_MODE):
  vuln     USER containing ":)" gets 331, then the FTP session hangs (like the
           real trojan, which blocks in accept()) and the shell opens on 6200
           for one connection.
  patched  normal vsftpd 2.3.4: 331 / 530 Login incorrect, nothing on 6200.
  echo     patched FTP + an unrelated echo service on 6200 that reflects every
           line verbatim (proves the feed cannot be fooled by a reflector).

Plaintext FTP control channel on $FTP_PORT (default 21), shell on
$SHELL_PORT (default 6200).
"""
import os
import re
import socket
import threading

MODE = os.environ.get("VSFTPD_MODE", "patched")
VULN = MODE == "vuln"
ECHO = MODE == "echo"
PORT = int(os.environ.get("FTP_PORT", "21"))
SHELL_PORT = int(os.environ.get("SHELL_PORT", "6200"))

BANNER = b"220 (vsFTPd 2.3.4)\r\n"
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([+-])\s*(-?\d+)\s*\)\)")

_shell_lock = threading.Lock()
_shell_open = False


def expand(text):
    def calc(m):
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a + b if op == "+" else a - b)
    return ARITH.sub(calc, text)


def fake_shell(conn):
    """Serve the simulated root shell on one accepted connection."""
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            for cmd in line.decode("utf-8", "replace").strip().split(";"):
                cmd = cmd.strip()
                if not cmd:
                    continue
                if cmd == "exit":
                    return
                if cmd == "id":
                    conn.sendall(b"uid=0(root) gid=0(root)\n")
                elif cmd == "echo" or cmd.startswith("echo "):
                    conn.sendall((expand(cmd[5:]) + "\n").encode())
                else:
                    conn.sendall(("sh: 1: %s: not found\n" % cmd.split()[0]).encode())
    finally:
        conn.close()


def open_backdoor():
    """Like vsf_sysutil_extra(): bind 6200, accept one client, give it a shell."""
    global _shell_open
    with _shell_lock:
        if _shell_open:
            return
        _shell_open = True
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", SHELL_PORT))
        srv.listen(1)
        conn, _ = srv.accept()
        srv.close()
        fake_shell(conn)
    finally:
        srv.close()
        with _shell_lock:
            _shell_open = False


def echo_service():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", SHELL_PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()

        def loop(c):
            try:
                while True:
                    data = c.recv(4096)
                    if not data:
                        break
                    c.sendall(data)
            finally:
                c.close()
        threading.Thread(target=loop, args=(conn,), daemon=True).start()


def handle(conn):
    conn.sendall(BANNER)
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            verb = cmd.split(" ", 1)[0].upper()
            if verb == "USER":
                conn.sendall(b"331 Please specify the password.\r\n")
                if VULN and ":)" in cmd:
                    # Like the real trojan: 331 to USER, then the child binds
                    # 6200 and blocks in accept(), never answering PASS.
                    threading.Thread(target=open_backdoor, daemon=True).start()
                    while f.readline():
                        pass
                    break
            elif verb == "PASS":
                conn.sendall(b"530 Login incorrect.\r\n")
            elif verb == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                break
            elif verb == "SYST":
                conn.sendall(b"215 UNIX Type: L8\r\n")
            else:
                conn.sendall(b"530 Please login with USER and PASS.\r\n")
    finally:
        conn.close()


def main():
    if ECHO:
        threading.Thread(target=echo_service, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
