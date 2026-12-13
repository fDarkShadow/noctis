#!/usr/bin/env python3
"""FileCOPA FTP Server mock - directory traversal via CWD ..\\..\\ (no CVE).

Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed ($FTP_PASV_PORT, default 30330)
so the test role can publish it 1:1.

FILECOPA_MODE
  vuln     CWD ..\\..\\ climbs out of the FTP home (c:/ftp/home) to the drive root: RETR boot.ini works
  patched  CWD above the home is refused (550): boot.ini is never served
  blanket  honeypot: every RETR of a *.ini name serves boot.ini
FILECOPA_ROOT_C=1  the FTP home is the drive root itself (plain RETR boot.ini works): not traversal
FILECOPA_GENERIC=1 another FTP server (different greeting) that would otherwise answer the same
"""
import os
import socket
import threading

MODE = os.environ.get("FILECOPA_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30330"))
ROOT_C = os.environ.get("FILECOPA_ROOT_C", "") == "1"
GENERIC = os.environ.get("FILECOPA_GENERIC", "") == "1"
HOME = "c:/" if ROOT_C else "c:/ftp/home"
BOOT_INI = ("[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
            "[operating systems]\r\n")
FILES = {"c:/boot.ini": BOOT_INI, "c:/ftp/home/readme.txt": "hello\r\n"}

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
    greet = "220 FTP server ready.\r\n" if GENERIC else "220 InterVations FileCOPA FTP Server Version 6.01 ready.\r\n"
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
            new = resolve(cwd, arg)
            if MODE == "patched" and not (new + "/").startswith(HOME.rstrip("/") + "/"):
                send("550 Directory not found.\r\n")
            else:
                cwd = new
                send("250 CWD command successful.\r\n")
        elif cmd == "PASV":
            _drain()
            pasv_ready = True
            send("227 Entering Passive Mode (192,168,1,20,%d,%d).\r\n" % (PASV_PORT >> 8, PASV_PORT & 255))
        elif cmd == "RETR":
            content = FILES.get(resolve(cwd, arg).lower())
            if MODE == "blanket" and arg.lower().endswith(".ini"):
                content = BOOT_INI
            if MODE == "patched" and resolve(cwd, arg).lower() == "c:/boot.ini":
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
