#!/usr/bin/env python3
"""SunFTP server mock — CVE-2000-0856 (greeting version check).

Models the FTP control channel of SunFTP (Delphi FTP server, xs4all.dk):
greeting, then a minimal dialogue (USER/PASS refused, QUIT, everything else
"530 Please login"). No overflow is modelled — the feed only reads the
greeting.

SUNFTP_MODE       vuln    -> "220 sunftp FTP Server (SunFTP b9) ready on port 21."
                  patched -> "220 sunftp FTP Server (SunFTP b10) ready on port 21."
                             (no fixed build exists; a later build number stands
                             in for "not build 9 or earlier")
SUNFTP_GREETING      replaces the greeting line (any product / version variant).
SUNFTP_REPLY_DELAY   seconds before every reply (greeting included).
SUNFTP_BYE           replaces the QUIT reply line (default "221 Bye"), e.g. a
                     non-220 line naming "SunFTP b9" to test the greeting scope.
FTP_PORT          listening port (default 21).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SUNFTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
DELAY = float(os.environ.get("SUNFTP_REPLY_DELAY", "0"))
DEFAULT = "9" if MODE == "vuln" else "10"
GREETING = os.environ.get(
    "SUNFTP_GREETING", "220 sunftp FTP Server (SunFTP b%s) ready on port 21." % DEFAULT
) + "\r\n"
BYE = os.environ.get("SUNFTP_BYE", "221 Bye") + "\r\n"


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
                    reply(conn, BYE)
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
