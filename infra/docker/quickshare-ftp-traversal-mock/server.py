#!/usr/bin/env python3
"""QuickShare File Share FTP server mock — RETR directory traversal.

Plain FTP on $FTP_PORT (default 21); the passive data port is fixed ($FTP_PASV_PORT, default 30984).
Anonymous login (user "anonymous", any password) is accepted, as the original check needs a login.

QSFTP_MODE
  vuln     RETR resolves "../" sequences up to the drive root (greeting "220 QuickShare FTPd").
  patched  the same server with "../" refused (550) — a fixed release.
  generic  another FTP server (different greeting): the product check keeps it clean.
QSFTP_ROOT_C=1    FTP root is the system drive (plain windows/win.ini served): clean.
QSFTP_RETR_ANY=1  honeypot serving win.ini for any RETR ending in that name: clean.
QSFTP_GREETING_DELAY / QSFTP_REPLY_DELAY  seconds before the greeting / every reply.
QSFTP_PASV_ADDR   address announced in the 227 reply.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("QSFTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30984"))
NO_PASV = os.environ.get("QSFTP_NO_PASV", "") == "1"
PASV_UNREACHABLE = os.environ.get("QSFTP_PASV_UNREACHABLE", "") == "1"
EMPTY_ROOT = os.environ.get("QSFTP_EMPTY_ROOT", "") == "1"
ROOT_C = os.environ.get("QSFTP_ROOT_C", "") == "1"
RETR_ANY = os.environ.get("QSFTP_RETR_ANY", "") == "1"
PASV_ADDR = os.environ.get("QSFTP_PASV_ADDR", "192.168.1.20")
GREETING_DELAY = float(os.environ.get("QSFTP_GREETING_DELAY", "0"))
REPLY_DELAY = float(os.environ.get("QSFTP_REPLY_DELAY", "0"))

QSFTP_GREETING = "220 QuickShare FTPd ready.\r\n"
GENERIC_GREETING = "220 FTP server ready.\r\n"

LISTING = (
    "-rw-rw-rw-   1 user     group        5244 Jun 18  2010 changelog.txt\r\n"
    "drw-rw-rw-   1 user     group           0 Jun 18  2010 incoming\r\n"
    "-rw-rw-rw-   1 user     group      104857 Jun 18  2010 report.xls\r\n"
)

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
HOME_DIR = "c:/" if ROOT_C else "c:/ftp/home"
FILES = {"c:/windows/win.ini": WIN_INI, "c:/ftp/home/changelog.txt": "changes\r\n"}


def read_file(arg):
    """RETR resolution: no filtering of ".." (clamped at the drive root)."""
    if MODE == "patched" and ".." in arg:
        return None
    if RETR_ANY and arg.replace("\\", "/").lower().endswith("win.ini"):
        return WIN_INI
    parts = []
    for seg in (HOME_DIR + "/" + arg.replace("\\", "/")).split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(seg)
    return FILES.get("/".join(parts).lower())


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


def session(conn):
    f = conn.makefile("rb")

    def send(s, greeting=False):
        time.sleep(GREETING_DELAY if greeting else REPLY_DELAY)
        conn.sendall(s.encode())

    send(GENERIC_GREETING if MODE == "generic" else QSFTP_GREETING, greeting=True)
    user, authed, pasv_ready = None, False, False
    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user = arg
            send(f"331 Password required for {arg}.\r\n")
        elif cmd == "PASS":
            if user == "anonymous":
                authed = True
                send("230 User logged in.\r\n")
            else:
                send("530 Login incorrect.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif MODE == "patched" and not authed:
            send("530 Please login with USER and PASS.\r\n")
        elif cmd == "PASV":
            if NO_PASV:
                send("500 PASV not understood.\r\n")
            else:
                with _pasv_lock:
                    drain_pasv()
                pasv_ready = True
                h = PASV_ADDR.replace(".", ",")
                ann = PASV_PORT + 1 if PASV_UNREACHABLE else PASV_PORT
                send(f"227 Entering Passive Mode ({h},{ann >> 8},{ann & 255}).\r\n")
        elif cmd in ("LIST", "NLST"):
            body = "" if EMPTY_ROOT else LISTING
            if cmd == "NLST":
                body = "".join(l.split()[-1] + "\r\n" for l in body.splitlines())
            if pasv_ready:
                data = accept_data()
                if data is None:
                    send("425 Can't open data connection.\r\n")
                else:
                    send("150 Opening ASCII mode data connection for file list.\r\n")
                    data.sendall(body.encode())
                    data.close()
                    send("226 Transfer Complete\r\n")
            else:
                # No PORT/PASV: the server reports the transfer as done anyway,
                # as observed by the original banner + LIST check.
                send("150 Opening ASCII mode data connection for file list.\r\n")
                send("226 Transfer Complete\r\n")
            pasv_ready = False
        elif cmd == "RETR":
            content = read_file(arg)
            if content is None:
                send("550 File not found.\r\n")
            elif pasv_ready:
                data = accept_data()
                if data is None:
                    send("425 Can't open data connection.\r\n")
                else:
                    send("150 Opening ASCII mode data connection for file.\r\n")
                    data.sendall(content.encode())
                    data.close()
                    send("226 Transfer Complete\r\n")
            else:
                send("425 Use PASV first.\r\n")
            pasv_ready = False
        elif cmd == "SYST":
            send("215 UNIX Type: L8\r\n")
        elif cmd in ("TYPE", "MODE", "STRU", "NOOP"):
            send(f"200 {cmd} command successful.\r\n")
        elif cmd == "PWD":
            send('257 "/" is current directory.\r\n')
        else:
            send(f"500 '{line}': command not understood.\r\n")
    conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=lambda: _safe(session, c), daemon=True).start()


def _safe(fn, c):
    try:
        fn(c)
    except OSError:
        pass


if __name__ == "__main__":
    main()
