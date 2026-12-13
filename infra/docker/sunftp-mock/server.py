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
SUNFTP_LOGIN         "any" -> USER/PASS accepted with 230 (default: refused, 530).
SUNFTP_TRAVERSAL     directory-command path handling once logged in (CVE-2001-0283):
                       vuln       ".." is resolved above the login directory (MKD ../x
                                  creates x in the parent, outside the FTP root);
                       sanitized  ".." components are dropped (MKD ../x creates x in
                                  the login directory);
                       refused    any path with ".." -> 550 (default).
                     MKD/CWD/RMD/NOOP/PWD are served from a tiny in-memory tree
                     shared by all connections (login directory /ftp).
FTP_PORT          listening port (default 21).
"""
import posixpath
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
LOGIN = os.environ.get("SUNFTP_LOGIN", "") == "any"
TRAVERSAL = os.environ.get("SUNFTP_TRAVERSAL", "refused")
HOME = "/ftp"
DIRS = {"/", HOME}
LOCK = threading.Lock()
BYE = os.environ.get("SUNFTP_BYE", "221 Bye") + "\r\n"


def reply(conn, line):
    if DELAY:
        time.sleep(DELAY)
    conn.sendall(line.encode())


def resolve(cwd, arg):
    """Absolute path for a directory argument, or None when refused."""
    if ".." in arg.split("/"):
        if TRAVERSAL == "refused":
            return None
        if TRAVERSAL == "sanitized":
            arg = "/".join(c for c in arg.split("/") if c != "..")
    return posixpath.normpath(posixpath.join(cwd, arg))


def dir_command(cmd, arg, state):
    """Reply line for MKD / CWD / RMD / PWD on a logged-in session."""
    if cmd == "PWD":
        return '257 "%s" is current directory\r\n' % state["cwd"]
    path = resolve(state["cwd"], arg)
    if path is None:
        return "550 Invalid path\r\n"
    with LOCK:
        if cmd == "MKD":
            if path in DIRS:
                return "550 Directory exists\r\n"
            DIRS.add(path)
            return '257 "%s" directory created\r\n' % path
        if cmd == "RMD":
            if path in DIRS and path not in ("/", HOME):
                DIRS.discard(path)
                return "250 Directory removed\r\n"
            return "550 No such directory\r\n"
        if path in DIRS:  # CWD
            state["cwd"] = path
            return "250 Directory changed\r\n"
        return "550 No such directory\r\n"


def session(conn):
    state = {"cwd": HOME, "user": False, "in": False}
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
                parts = raw.strip().decode("latin-1").split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""
                if cmd == "QUIT":
                    reply(conn, BYE)
                    return
                if cmd == "USER":
                    state["user"] = True
                    reply(conn, "331 Password required\r\n")
                elif cmd == "PASS":
                    if LOGIN and state["user"]:
                        state["in"] = True
                        reply(conn, "230 User logged in\r\n")
                    else:
                        reply(conn, "530 Login incorrect\r\n")
                elif state["in"] and cmd in ("MKD", "CWD", "RMD", "PWD"):
                    reply(conn, dir_command(cmd, arg, state))
                elif state["in"] and cmd == "NOOP":
                    reply(conn, "200 OK\r\n")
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
