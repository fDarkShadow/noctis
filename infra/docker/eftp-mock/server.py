#!/usr/bin/env python3
"""EFTP server mock — CVE-2001-1109 (".." in SIZE / MDTM / LIST).

Models the FTP control channel of EFTP (a Windows FTP server). Replies follow
the 2001 advisory (bugtraq 2001-09-12, "EFTP Version 2.0.7.337
vulnerabilities"), account home c:\\restricted:
    SIZE ../autoexec.bat  -> 213 900
    MDTM ../autoexec.bat  -> 213 20010901063342.000
    SIZE ../notthere      -> 550 Command failed: File not found.
    MDTM ../notthere      -> 550 'c:\\restricted\\..\\notthere':no such file or directory

EFTP_MODE        vuln    -> 2.0.7.337: ".." segments climb out of the home
                            directory (clamped at the drive root, as Windows
                            does); MDTM errors quote the joined path.
                 patched -> 2.0.8.348: any ".." is refused, paths stay in the
                            home directory, errors quote no path.
EFTP_GREETING    replaces the greeting line.
EFTP_ANON        1 (default) accept any USER / PASS; 0 only EFTP_USER/EFTP_PASS.
EFTP_FILES       comma list of drive files that exist (default
                 "autoexec.bat,boot.ini,windows/win.ini").
EFTP_NO_PATH_ECHO 1: MDTM errors quote no path (vuln mode too).
EFTP_HOME_ROOT   1: the account home is the drive root c:\\.
EFTP_BLANKET     1: every SIZE / MDTM answers 213 (a server that lies).
EFTP_ECHO_DENIED 1: (patched) a refused ".." path is quoted in the error
                 ("550 'c:\\restricted\\..\\x': access denied").
EFTP_REPLY_DELAY seconds before every reply (greeting included).
FTP_PORT         listening port (default 21).
"""
import os
import random
import socket
import threading
import time

MODE = os.environ.get("EFTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
DELAY = float(os.environ.get("EFTP_REPLY_DELAY", "0"))
ANON = os.environ.get("EFTP_ANON", "1") == "1"
USER = os.environ.get("EFTP_USER", "")
PASSWD = os.environ.get("EFTP_PASS", "")
NO_ECHO = os.environ.get("EFTP_NO_PATH_ECHO", "0") == "1"
BLANKET = os.environ.get("EFTP_BLANKET", "0") == "1"
ECHO_DENIED = os.environ.get("EFTP_ECHO_DENIED", "0") == "1"
HOME = "" if os.environ.get("EFTP_HOME_ROOT", "0") == "1" else "restricted"
FILES = {
    f.strip().lower().replace("\\", "/")
    for f in os.environ.get("EFTP_FILES", "autoexec.bat,boot.ini,windows/win.ini").split(",")
    if f.strip()
}
VERSION = "2.0.7.337" if MODE == "vuln" else "2.0.8.348"
GREETING = os.environ.get("EFTP_GREETING", "220 EFTP Version %s ready." % VERSION) + "\r\n"
SIZES = {"autoexec.bat": 900, "boot.ini": 211, "windows/win.ini": 92, "winnt/win.ini": 92}


def reply(conn, line):
    if DELAY:
        time.sleep(DELAY)
    conn.sendall(line.encode())


def resolve(arg):
    """Drive-relative path the server opens, or None when it refuses."""
    parts = [p for p in arg.replace("\\", "/").split("/") if p not in ("", ".")]
    stack = HOME.split("/") if HOME else []
    for p in parts:
        if p == "..":
            if MODE != "vuln":
                return None
            if stack:
                stack.pop()          # clamped at the drive root
        else:
            stack.append(p)
    return "/".join(stack).lower()


def session(conn):
    authed = False
    user = None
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
                line = raw.strip().decode("latin-1")
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd == "QUIT":
                    reply(conn, "221 Goodbye.\r\n")
                    return
                if cmd == "USER":
                    user = arg
                    reply(conn, "331 Password required for %s.\r\n" % arg)
                elif cmd == "PASS":
                    if user is not None and (ANON or (user == USER and arg == PASSWD)):
                        authed = True
                        reply(conn, "230 User logged in.\r\n")
                    else:
                        reply(conn, "530 Login incorrect.\r\n")
                elif not authed:
                    reply(conn, "530 Please login with USER and PASS.\r\n")
                elif cmd in ("SIZE", "MDTM"):
                    if BLANKET:
                        reply(conn, "213 %s\r\n" % ("900" if cmd == "SIZE" else "20010901063342.000"))
                        continue
                    path = resolve(arg)
                    joined = "c:\\" + (HOME + "\\" if HOME else "") + arg.replace("/", "\\")
                    if path is None and ECHO_DENIED:
                        reply(conn, "550 '%s': access denied\r\n" % joined)
                    elif path is None:
                        reply(conn, "550 Permission denied.\r\n")
                    elif path in FILES:
                        if cmd == "SIZE":
                            reply(conn, "213 %d\r\n" % SIZES.get(path, random.randint(50, 900)))
                        else:
                            reply(conn, "213 20010901063342.000\r\n")
                    elif cmd == "SIZE" or NO_ECHO or MODE != "vuln":
                        reply(conn, "550 Command failed: File not found.\r\n")
                    else:
                        reply(conn, "550 '%s':no such file or directory\r\n" % joined)
                elif cmd == "PWD":
                    reply(conn, '257 "/" is current directory.\r\n')
                elif cmd in ("NOOP", "TYPE"):
                    reply(conn, "200 Command okay.\r\n")
                else:
                    reply(conn, "502 Command not implemented.\r\n")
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
