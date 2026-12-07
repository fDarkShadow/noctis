#!/usr/bin/env python3
"""Measuresoft ScadaPro service.exe (TCP 11234) — CVE-2011-3490/3495/3496/3497.

Raw TCP mock of the ScadaPro legacy IPC service. A request is an ASCII command
"<OP>%<tab-separated arguments>" ended by NUL (or CR/LF). Only the RF (read
file) command is modelled: its first argument is a file name resolved against
the service's working directory, the second the number of bytes to read.
service.exe <= 4.0.0 does not confine the name, so "SCADAPRO\\..\\..\\..\\
..\\..\\..\\boot.ini" escapes to C:\\boot.ini (CVE-2011-3495). The mock reads
from a small fake file system and never touches the container's disk.

The real reply framing is not documented; the mock answers with a binary
4-byte little-endian length followed by the raw bytes read, which keeps
non-printable bytes in front of the file content.

SCADAPRO_MODE     vuln    -> RF reads through the traversal
                  patched -> 4.0.1: the legacy service no longer serves
                             requests (connection closed without a reply)
SCADAPRO_OS       win7 (default: C:\\windows\\win.ini only) | xp (also
                  C:\\boot.ini) | winnt (C:\\winnt\\win.ini only) | bootini
                  (C:\\boot.ini only — win.ini not readable)
                  honeypot -> every request is answered with win.ini + boot.ini
                             text, whatever file it names — must not be reported
SCADAPRO_GREETING send a short binary greeting on connect (vuln only)
SCADAPRO_ECHO     patched only: echo every request back verbatim (a generic
                  echo service — must not be reported)
SCADAPRO_PORT     listening port (default 11234)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("SCADAPRO_MODE", "patched")
OS_FLAVOUR = os.environ.get("SCADAPRO_OS", "win7")
GREETING = os.environ.get("SCADAPRO_GREETING", "") not in ("", "0", "false")
ECHO = os.environ.get("SCADAPRO_ECHO", "") not in ("", "0", "false")
PORT = int(os.environ.get("SCADAPRO_PORT", "11234"))

CWD = ["c:", "program files", "measuresoft", "scadapro"]

WIN_INI = (
    b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    b"[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    b"[boot loader]\r\ntimeout=30\r\n"
    b"default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    b"[operating systems]\r\n"
    b"multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Microsoft Windows XP "
    b"Professional\" /noexecute=optin /fastdetect\r\n"
)

FILES = {"win7": {"c:/windows/win.ini": WIN_INI}}
FILES["xp"] = {"c:/windows/win.ini": WIN_INI, "c:/boot.ini": BOOT_INI}
FILES["winnt"] = {"c:/winnt/win.ini": WIN_INI}
FILES["bootini"] = {"c:/boot.ini": BOOT_INI}


def resolve(name):
    """Join `name` to the service directory and collapse "." / ".." like Win32."""
    parts = list(CWD)
    for seg in name.replace("\\", "/").split("/"):
        seg = seg.strip().lower()
        if seg in ("", "."):
            continue
        if seg == "..":
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def answer(req):
    if MODE == "honeypot":
        data = WIN_INI + BOOT_INI
        return struct.pack("<I", len(data)) + data
    if not req.upper().startswith(b"RF%"):
        return struct.pack("<i", -1)
    args = req[3:].split(b"\t")
    name = args[0].decode("latin-1")
    try:
        count = int(args[1]) if len(args) > 1 else 256
    except ValueError:
        count = 256
    data = FILES.get(OS_FLAVOUR, FILES["win7"]).get(resolve(name))
    if data is None:
        return struct.pack("<i", -1)  # CreateFile failed
    data = data[: max(count, 0)]
    return struct.pack("<I", len(data)) + data


def handle(conn):
    try:
        if MODE not in ("vuln", "honeypot") and not ECHO:
            return  # 4.0.1+: the legacy IPC service no longer serves requests
        if MODE == "vuln" and GREETING:
            conn.sendall(b"\x01\x00SCADAPRO\x00")
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while True:
                cut = min((i for i in (buf.find(b"\x00"), buf.find(b"\n")) if i >= 0), default=-1)
                if cut < 0:
                    break
                req, buf = buf[:cut].rstrip(b"\r"), buf[cut + 1:]
                if not req:
                    continue
                if MODE in ("vuln", "honeypot"):
                    conn.sendall(answer(req))
                else:
                    conn.sendall(req + b"\x00")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
