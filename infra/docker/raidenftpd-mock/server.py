#!/usr/bin/env python3
"""RaidenFTPD mock — CVE-2005-1480 (SITE URLGET file:/.. traversal).

RAIDEN_MODE      vuln    -> SITE URLGET file:/..\\<existing file> answers
                            "220 site urlget <url>" (file fetched)
                 patched -> ".." in the URL is refused (550)
RAIDEN_ANON      1 (default) accept any USER / PASS; 0 only RAIDEN_USER/PASS.
RAIDEN_BLANKET   1: SITE URLGET answers 220 for every URL (a server that lies).
RAIDEN_GREETING  replaces the greeting line.
FTP_PORT         listening port (default 21).
"""
import os
import socket
import threading

MODE = os.environ.get("RAIDEN_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
ANON = os.environ.get("RAIDEN_ANON", "1") == "1"
USER = os.environ.get("RAIDEN_USER", "")
PASSWD = os.environ.get("RAIDEN_PASS", "")
BLANKET = os.environ.get("RAIDEN_BLANKET", "0") == "1"
VERSION = "2.4 build 2240" if MODE == "vuln" else "2.4 build 2241"
GREETING = os.environ.get("RAIDEN_GREETING", "220 RaidenFTPD %s ready." % VERSION) + "\r\n"
FILES = {"boot.ini", "autoexec.bat"}


def session(conn):
    authed = False
    user = None
    try:
        conn.sendall(GREETING.encode())
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.strip().decode("latin-1")
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd == "QUIT":
                    conn.sendall(b"221 Goodbye.\r\n")
                    return
                if cmd == "USER":
                    user = arg
                    conn.sendall(("331 Password required for %s.\r\n" % arg).encode())
                elif cmd == "PASS":
                    if user is not None and (ANON or (user == USER and arg == PASSWD)):
                        authed = True
                        conn.sendall(b"230 User logged in.\r\n")
                    else:
                        conn.sendall(b"530 Login incorrect.\r\n")
                elif not authed:
                    conn.sendall(b"530 Please login with USER and PASS.\r\n")
                elif cmd == "SITE" and arg.lower().startswith("urlget "):
                    url = arg[7:]
                    path = url.lower().replace("file:/", "", 1).replace("\\", "/")
                    if BLANKET:
                        conn.sendall(("220 site urlget %s\r\n" % url).encode())
                    elif ".." in path and MODE != "vuln":
                        conn.sendall(b"550 Permission denied.\r\n")
                    elif MODE == "vuln" and path.startswith("..") and path.lstrip("./") in FILES:
                        conn.sendall(("220 site urlget %s\r\n" % url).encode())
                    else:
                        conn.sendall(b"550 Cannot fetch URL.\r\n")
                elif cmd in ("NOOP", "TYPE"):
                    conn.sendall(b"200 Command okay.\r\n")
                else:
                    conn.sendall(b"502 Command not implemented.\r\n")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=session, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
