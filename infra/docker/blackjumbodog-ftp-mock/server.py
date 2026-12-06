#!/usr/bin/env python3
"""BlackJumboDog FTP server mock — CVE-2004-1439 (greeting version check).

Models the FTP control channel of BlackJumboDog (SapporoWorks, Windows):
greeting, then a minimal dialogue (USER/PASS refused, QUIT, everything else
"530 Please login"). No overflow is modelled — the feed only reads the
greeting.

BJD_MODE          vuln    -> "220 FTP ( BlackJumboDog Version 3.6.1 ) ready"
                  patched -> "220 FTP ( BlackJumboDog Version 3.6.2 ) ready"
BJD_GREETING      replaces the greeting line (any product / version variant).
BJD_REPLY_DELAY   seconds before every reply (greeting included).
FTP_PORT          listening port (default 21).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("BJD_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
DELAY = float(os.environ.get("BJD_REPLY_DELAY", "0"))
DEFAULT = "3.6.1" if MODE == "vuln" else "3.6.2"
GREETING = os.environ.get(
    "BJD_GREETING", "220 FTP ( BlackJumboDog Version %s ) ready" % DEFAULT
) + "\r\n"


def reply(conn, line):
    if DELAY:
        time.sleep(DELAY)
    conn.sendall(line.encode())


def session(conn):
    try:
        reply(conn, GREETING)
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                cmd = raw.strip().decode("latin-1").split(" ", 1)[0].upper()
                if cmd == "QUIT":
                    reply(conn, "221 Bye\r\n")
                    return
                if cmd == "USER":
                    reply(conn, "331 Password required\r\n")
                elif cmd == "PASS":
                    reply(conn, "530 Login incorrect\r\n")
                else:
                    reply(conn, "530 Please login with USER and PASS\r\n")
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
