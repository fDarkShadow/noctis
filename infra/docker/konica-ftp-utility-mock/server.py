#!/usr/bin/env python3
"""Konica Minolta FTP Utility mock — CVE-2015-7603 (+ CVE-2015-7767/7768 banner).

Models the Windows FTP server of Konica Minolta FTP Utility 1.00: anonymous
login is allowed by default and the RETR path is not sanitised, so "../" or
"..\\" segments climb out of the shared folder and read any file of the drive
(C:\\windows\\win.ini, C:\\boot.ini).
Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed
($FTP_PASV_PORT, default 30603) so the test role can publish it 1:1.

KMFTP_MODE
  vuln     ".." segments climb out of the shared folder (Dockerfile.vuln).
  patched  every ".." is clamped at the shared folder (a server that
           sanitises the path): the probed files are not found (550).
  blanket  a honeypot that answers every RETR with the same win.ini,
           whatever the name — the absent-file control must keep it clean.

KMFTP_GREETING      replaces the greeting line (default
                    "220 FTP Utility FTP server (Version 1.00) ready.", the
                    real greeting).
KMFTP_DISK          "xp" (default: C:\\windows\\win.ini), "nt" (only
                    C:\\winnt\\win.ini) or "boot" (only C:\\boot.ini).
KMFTP_HOME_ROOT=1   the shared folder is the drive root C:\\: even a clamping
                    server serves windows/win.ini, with or without "../".
KMFTP_BACKSLASH_ONLY=1  only "\\" separates segments ("/" is kept in the
                    name): the "../" payloads miss, the "..\\" one hits.
KMFTP_USER / KMFTP_PASS  a named account; when set, anonymous is refused.
KMFTP_PASV_ADDR     address announced in the 227 reply (default 10.0.0.7:
                    a NATed server — the feed ignores it).
KMFTP_REPLY_DELAY   seconds before every reply (greeting included).
KMFTP_PRELIM_150=1  a missing file gets "150" then "550" (preliminary reply
                   before the refusal) instead of a direct 550.
KMFTP_BASE_EMPTY=1  a RETR of win.ini / boot.ini that the server would refuse
                   gets "150", an empty data connection and "226" (a file
                   served that the test cannot read).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("KMFTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30603"))
DISK = os.environ.get("KMFTP_DISK", "xp")
BACKSLASH_ONLY = os.environ.get("KMFTP_BACKSLASH_ONLY", "") == "1"
ACCOUNT_USER = os.environ.get("KMFTP_USER", "")
ACCOUNT_PASS = os.environ.get("KMFTP_PASS", "")
PASV_ADDR = os.environ.get("KMFTP_PASV_ADDR", "10.0.0.7")
REPLY_DELAY = float(os.environ.get("KMFTP_REPLY_DELAY", "0"))
PRELIM_150 = os.environ.get("KMFTP_PRELIM_150", "") == "1"
BASE_EMPTY = os.environ.get("KMFTP_BASE_EMPTY", "") == "1"
GREETING = os.environ.get(
    "KMFTP_GREETING", "220 FTP Utility FTP server (Version 1.00) ready."
) + "\r\n"

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    "[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    'multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS="Microsoft Windows XP Professional" /fastdetect\r\n'
)

# Drive C: — the shared FTP folder is C:\scans\ftp.
DRIVE = {"scans/ftp/scan0001.pdf": "%PDF-1.4\r\n%%EOF\r\n"}
if DISK == "nt":
    DRIVE["winnt/win.ini"] = WIN_INI
elif DISK == "boot":
    DRIVE["boot.ini"] = BOOT_INI
else:
    DRIVE["windows/win.ini"] = WIN_INI
HOME = [] if os.environ.get("KMFTP_HOME_ROOT", "") == "1" else ["scans", "ftp"]

# One shared passive listener; a session drains stale connections on PASV.
_pasv_lock = threading.Lock()
_pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
_pasv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_pasv_sock.bind(("0.0.0.0", PASV_PORT))
_pasv_sock.listen(8)


def drain_pasv():
    _pasv_sock.setblocking(False)
    try:
        while True:
            c, _ = _pasv_sock.accept()
            c.close()
    except (BlockingIOError, OSError):
        pass
    finally:
        _pasv_sock.setblocking(True)


def accept_data(timeout=5.0):
    _pasv_sock.settimeout(timeout)
    try:
        c, _ = _pasv_sock.accept()
        return c
    except OSError:
        return None
    finally:
        _pasv_sock.settimeout(None)


def resolve(name):
    """Map an FTP path to a key of DRIVE, the way the server would."""
    parts = re.split(r"\\" if BACKSLASH_ONLY else r"[\\/]", name)
    # "/" is the shared folder, not the drive root.
    cur = list(HOME)
    for p in parts:
        if p in ("", "."):
            continue
        if p == "..":
            if MODE == "vuln":
                if cur:
                    cur.pop()
            elif len(cur) > len(HOME):
                cur.pop()
            continue
        cur.append(p.lower())
    return "/".join(cur)


def session(conn):
    f = conn.makefile("rb")

    def send(s):
        time.sleep(REPLY_DELAY)
        conn.sendall(s.encode())

    def serve_empty(name):
        data = accept_data()
        if data is None:
            send("425 Can't open data connection.\r\n")
            return
        send(f"150 Opening ASCII mode data connection for {name}.\r\n")
        data.close()
        send("226 Transfer complete.\r\n")

    send(GREETING)
    user, authed, pasv_ready = None, False, False
    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user = arg
            send(f"331 Password required for {arg}.\r\n")
        elif cmd == "PASS":
            anon_ok = not ACCOUNT_USER and (user or "").lower() == "anonymous"
            named_ok = bool(ACCOUNT_USER) and user == ACCOUNT_USER and arg == ACCOUNT_PASS
            if anon_ok or named_ok:
                authed = True
                send(f"230 User {user} logged in.\r\n")
            else:
                send("530 Login incorrect.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif not authed:
            send("530 Please login with USER and PASS.\r\n")
        elif cmd == "PASV":
            with _pasv_lock:
                drain_pasv()
            pasv_ready = True
            h = PASV_ADDR.replace(".", ",")
            send(f"227 Entering Passive Mode ({h},{PASV_PORT >> 8},{PASV_PORT & 255}).\r\n")
        elif cmd == "RETR":
            body = WIN_INI if MODE == "blanket" else DRIVE.get(resolve(arg))
            base = re.split(r"[\\/]", arg)[-1]
            if body is None and BASE_EMPTY and base.lower() in ("win.ini", "boot.ini"):
                serve_empty(arg)
                pasv_ready = False
                continue
            if body is None:
                if PRELIM_150:
                    send(f"150 Opening ASCII mode data connection for {arg}.\r\n")
                send(f"550 {arg}: The system cannot find the file specified.\r\n")
                pasv_ready = False
                continue
            if not pasv_ready:
                send("425 Can't open data connection.\r\n")
                continue
            data = accept_data()
            if data is None:
                send("425 Can't open data connection.\r\n")
            else:
                send(f"150 Opening ASCII mode data connection for {arg} ({len(body)} bytes).\r\n")
                data.sendall(body.encode())
                data.close()
                send("226 Transfer complete.\r\n")
            pasv_ready = False
        elif cmd == "SYST":
            send("215 Windows_NT\r\n")
        elif cmd in ("TYPE", "MODE", "STRU", "NOOP"):
            send(f"200 {cmd} command successful.\r\n")
        elif cmd == "PWD":
            send('257 "/" is current directory.\r\n')
        else:
            send(f"500 '{line}': command not understood.\r\n")
    conn.close()


def _safe(fn, c):
    try:
        fn(c)
    except OSError:
        pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=lambda: _safe(session, c), daemon=True).start()


if __name__ == "__main__":
    main()
