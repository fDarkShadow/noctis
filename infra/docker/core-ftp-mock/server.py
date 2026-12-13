#!/usr/bin/env python3
"""Core FTP Server mock - directory traversal via CWD /.../.../ (no CVE).

Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed ($FTP_PASV_PORT, default 30360)
so the test role can publish it 1:1.

COREFTP_MODE
  vuln     CWD with /.../ segments climbs out of the FTP home (c:/ftp/home) to the drive root: LIST shows CONFIG.SYS
  patched  CWD with /.../ segments is refused (550)
  blanket  honeypot: every LIST shows CONFIG.SYS
COREFTP_ROOT_C=1  the FTP home is the drive root itself (plain LIST shows CONFIG.SYS): not traversal
COREFTP_GENERIC=1 another FTP server (different greeting) that would otherwise answer the same
"""
import os
import socket
import threading

MODE = os.environ.get("COREFTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30360"))
ROOT_C = os.environ.get("COREFTP_ROOT_C", "") == "1"
GENERIC = os.environ.get("COREFTP_GENERIC", "") == "1"
HOME = "c:" if ROOT_C else "c:/ftp/home"
LISTINGS = {"c:": "CONFIG.SYS\r\nAUTOEXEC.BAT\r\nboot.ini\r\nftp\r\n", "c:/ftp/home": "readme.txt\r\n"}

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
        if seg in ("..", "..."):
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def session(conn):
    f = conn.makefile("rb")
    greet = "220 FTP server ready.\r\n" if GENERIC else "220 Core FTP Server Version 1.0, build 343, 32 bit Registered\r\n"
    conn.sendall(greet.encode())
    cwd, pasv_ready = HOME, False

    def send(s):
        conn.sendall(s.encode())

    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            send("331 Password required.\r\n")
        elif cmd == "PASS":
            send("230 Logged in.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif cmd == "CWD":
            if MODE == "patched" and "..." in arg:
                send("550 Directory not found.\r\n")
            else:
                cwd = resolve(cwd, arg)
                send("250 CWD command successful.\r\n")
        elif cmd == "PASV":
            _drain()
            pasv_ready = True
            send("227 Entering Passive Mode (192,168,1,20,%d,%d).\r\n" % (PASV_PORT >> 8, PASV_PORT & 255))
        elif cmd == "LIST":
            content = LISTINGS.get(cwd.lower(), "")
            if MODE == "blanket":
                content = LISTINGS["c:"]
            if not pasv_ready:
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
