#!/usr/bin/env python3
"""Minimal FTP control-channel mock for the anonymous-FTP check.

vuln:    accepts USER anonymous + any password -> 230 Login successful.
patched: any login -> 530 Login incorrect.
Plaintext FTP on $FTP_PORT (default 21); only the control dialogue is modelled.

Writeable-directory behaviour (general/CVE-1999-0527), opt-in via container_env so
the default images keep their read-only behaviour for general/ftp-anonymous:
  FTP_WRITABLE_DIRS  comma-separated parent dirs where an authenticated session may
                     MKD (e.g. "/incoming" or "/"). Unset -> every MKD is 550.
  FTP_MKD_ALWAYS=1   honeypot-style server: answers 257 to every MKD/RMD without
                     creating anything (false-positive guard for the feed).
Created directories are kept in memory (server-wide) so a repeated MKD gets 550
"File exists" and RMD removes them, like a real server.
"""
import os
import socket
import threading

VULN = os.environ.get("FTP_MODE", "patched") == "vuln"
PORT = int(os.environ.get("FTP_PORT", "21"))
WRITABLE = {
    d.strip().rstrip("/") or "/"
    for d in os.environ.get("FTP_WRITABLE_DIRS", "").split(",")
    if d.strip()
}
MKD_ALWAYS = os.environ.get("FTP_MKD_ALWAYS", "") == "1"
CREATED = set()
LOCK = threading.Lock()


def _abs(arg):
    """Resolve an MKD/RMD argument against the session cwd (always "/")."""
    path = arg if arg.startswith("/") else "/" + arg
    return path.rstrip("/") or "/"


def _parent(path):
    return path.rsplit("/", 1)[0] or "/"


def handle(conn):
    conn.sendall(b"220 noctis-ftp ready\r\n")
    f = conn.makefile("rb")
    user = None
    logged_in = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            upper = cmd.upper()
            if upper.startswith("USER"):
                user = cmd.split(" ", 1)[1].strip() if " " in cmd else ""
                conn.sendall(b"331 Please specify the password.\r\n")
            elif upper.startswith("PASS"):
                if VULN and user is not None and user.lower() == "anonymous":
                    logged_in = True
                    conn.sendall(b"230 Login successful.\r\n")
                else:
                    conn.sendall(b"530 Login incorrect.\r\n")
            elif upper.startswith("MKD ") or upper.startswith("RMD "):
                verb = upper[:3]
                path = _abs(cmd[4:].strip())
                if not logged_in:
                    conn.sendall(b"530 Please login with USER and PASS.\r\n")
                elif MKD_ALWAYS:
                    if verb == "MKD":
                        conn.sendall(('257 "%s" created\r\n' % path).encode())
                    else:
                        conn.sendall(b"250 Remove directory operation successful.\r\n")
                elif verb == "MKD":
                    with LOCK:
                        ok = _parent(path) in WRITABLE and path not in CREATED
                        if ok:
                            CREATED.add(path)
                    if ok:
                        conn.sendall(('257 "%s" created\r\n' % path).encode())
                    else:
                        conn.sendall(b"550 Create directory operation failed.\r\n")
                else:
                    with LOCK:
                        ok = path in CREATED
                        CREATED.discard(path)
                    if ok:
                        conn.sendall(b"250 Remove directory operation successful.\r\n")
                    else:
                        conn.sendall(b"550 Remove directory operation failed.\r\n")
            elif upper.startswith("QUIT"):
                conn.sendall(b"221 Goodbye.\r\n")
                break
            else:
                conn.sendall(b"502 Command not implemented.\r\n")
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
