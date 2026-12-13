#!/usr/bin/env python3
"""Femitter FTP Server 0.96 / 1.03 mock — RETR root-relative file disclosure.

Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed ($FTP_PASV_PORT, default 30222) so the test
role can publish it 1:1.

FEMR_MODE
  vuln     anonymous login works; RETR with a leading backslash is resolved from the drive root (RETR \\boot.ini
           serves c:/boot.ini); absent files get 550.
  patched  same server but every RETR path stays inside the FTP home (RETR \\boot.ini gets 550).
  honeypot RETR of any name ending in boot.ini serves the file, whatever the path.
  nologin  the anonymous account is refused (530).
  other    another FTP server (different greeting).
"""
import os
import socket
import threading

MODE = os.environ.get("FEMR_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30222"))
GREETING = "220 Femitter FTP Server ready.\r\n" if MODE != "other" else "220 FTP server ready.\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\n[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows\"\r\n"
HOME = ["c:", "ftp", "home"]
FILES = {"c:/boot.ini": BOOT_INI, "c:/ftp/home/readme.txt": "readme\r\n"}

_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_sock.bind(("0.0.0.0", PASV_PORT))
_sock.listen(8)


def resolve(arg):
    if MODE == "honeypot" and arg.replace("\\", "/").lower().endswith("boot.ini"):
        return BOOT_INI
    parts = list(HOME)
    if MODE != "patched" and arg[:1] in ("\\", "/"):
        parts = ["c:"]
    for seg in arg.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if MODE == "patched":
                return None
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(seg)
    return FILES.get("/".join(parts).lower())


def drain():
    _sock.setblocking(False)
    try:
        while True:
            c, _ = _sock.accept()
            c.close()
    except (BlockingIOError, OSError):
        pass
    finally:
        _sock.setblocking(True)


def accept_data():
    _sock.settimeout(5.0)
    try:
        c, _ = _sock.accept()
        return c
    except OSError:
        return None
    finally:
        _sock.settimeout(None)


def session(conn):
    f = conn.makefile("rb")

    def send(s):
        conn.sendall(s.encode())

    send(GREETING)
    pasv = False
    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            send("331 Password required.\r\n")
        elif cmd == "PASS":
            send("530 Login incorrect.\r\n" if MODE == "nologin" else "230 User logged in.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif cmd == "PASV":
            drain()
            pasv = True
            send("227 Entering Passive Mode (127,0,0,1,%d,%d).\r\n" % (PASV_PORT >> 8, PASV_PORT & 255))
        elif cmd == "RETR":
            content = resolve(arg)
            if content is None:
                send("550 File not found.\r\n")
            elif not pasv:
                send("425 Use PASV first.\r\n")
            else:
                data = accept_data()
                if data is None:
                    send("425 Can't open data connection.\r\n")
                else:
                    send("150 Opening data connection.\r\n")
                    data.sendall(content.encode())
                    data.close()
                    send("226 Transfer complete.\r\n")
            pasv = False
        else:
            send("500 Command not understood.\r\n")
    conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=lambda: _safe(c), daemon=True).start()


def _safe(c):
    try:
        session(c)
    except OSError:
        pass


if __name__ == "__main__":
    main()
