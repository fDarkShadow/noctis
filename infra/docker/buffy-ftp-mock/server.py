#!/usr/bin/env python3
"""Buffy FTP server mock - RETR directory traversal (no CVE).

Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed ($FTP_PASV_PORT, default 30350)
so the test role can publish it 1:1.

BUFFY_MODE
  vuln     RETR resolves "../", "..\\" and doubled separators out of the FTP home (c:/ftp/home) up to the drive root
  patched  any RETR path holding ".." is refused (550)
  blanket  honeypot: every RETR of a name ending in win.ini serves the file
BUFFY_ROOT_C=1  the FTP home is the drive root itself (plain RETR boot.ini works): not traversal
BUFFY_GENERIC=1 another FTP server (different greeting)
"""
import os
import socket
import threading

MODE = os.environ.get("BUFFY_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30350"))
ROOT_C = os.environ.get("BUFFY_ROOT_C", "") == "1"
GENERIC = os.environ.get("BUFFY_GENERIC", "") == "1"
HOME = "c:/" if ROOT_C else "c:/ftp/home"
WIN_INI = "[boot loader]\r\ntimeout=30\r\n[operating systems]\r\n"
FILES = {"c:/boot.ini": WIN_INI, "c:/ftp/home/readme.txt": "hello\r\n"}

_pasv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
_pasv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_pasv.bind(("0.0.0.0", PASV_PORT))
_pasv.listen(8)


def _drain():
    _pasv.setblocking(False)
    try:
        while True:
            c, _ = _pasv.accept()
            c.close()
    except (BlockingIOError, OSError):
        pass
    finally:
        _pasv.setblocking(True)


def _accept(timeout=5.0):
    _pasv.settimeout(timeout)
    try:
        return _pasv.accept()[0]
    except OSError:
        return None
    finally:
        _pasv.settimeout(None)


def resolve(cwd, arg):
    parts = []
    for seg in (cwd + "/" + arg.replace("\\", "/")).split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def session(conn):
    f = conn.makefile("rb")
    greet = "220 FTP server ready.\r\n" if GENERIC else "220 Buffy FTP Server 1.3 ready.\r\n"
    conn.sendall(greet.encode())
    cwd, pasv_ready, user = HOME, False, ""

    def send(s):
        conn.sendall(s.encode())

    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user = arg
            send("331 Password required.\r\n")
        elif cmd == "PASS":
            send("230 Logged in.\r\n" if (user, arg) == ("Buffy", "Buffy") else "530 Login incorrect.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif cmd == "CWD":
            send("250 CWD command successful.\r\n")
        elif cmd == "PASV":
            _drain()
            pasv_ready = True
            send("227 Entering Passive Mode (192,168,1,20,%d,%d).\r\n" % (PASV_PORT >> 8, PASV_PORT & 255))
        elif cmd == "RETR":
            content = FILES.get(resolve(cwd, arg).lower())
            if MODE == "blanket" and arg.lower().endswith("boot.ini"):
                content = WIN_INI
            if MODE == "patched" and ".." in arg:
                content = None
            if content is None:
                send("550 File not found.\r\n")
            elif not pasv_ready:
                send("425 Use PASV first.\r\n")
            else:
                data = _accept()
                if data is None:
                    send("425 Can't open data connection.\r\n")
                else:
                    send("150 Opening data connection.\r\n")
                    data.sendall(content.encode())
                    data.close()
                    send("226 Transfer complete.\r\n")
            pasv_ready = False
        elif cmd in ("TYPE", "NOOP"):
            send("200 OK.\r\n")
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
