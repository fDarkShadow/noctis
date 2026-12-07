#!/usr/bin/env python3
"""IGSS IGSSdataServer.exe (TCP 12401) — CVE-2011-1565 / CVE-2011-1567.

Raw TCP mock of the IGSS data server. A request is a binary frame:

    u16le size (whole frame) | 01 00 34 12 | u8 opcode | 00 x7 | u8 flag
    | 00 00 00 | u32le command | arguments

Only opcode 0x0d (file operations) command 3 (read file) is modelled: its
argument is a NUL-terminated file name resolved against the server's working
directory. IGSSdataServer.exe <= 9.00.00.11063 does not confine the name, so
"..\\..\\...\\boot.ini" escapes to C:\\boot.ini (CVE-2011-1565). The mock reads
from a small fake file system and never touches the container's disk.

The real reply framing is not documented; the mock answers with the request
header (size rewritten) followed by a u32le length and the raw bytes read,
which keeps non-printable bytes in front of the file content.

IGSS_MODE   vuln    -> read-file follows the traversal
            patched -> names holding ".." are refused; the error reply echoes
                       the requested name (an echo must not be reported)
            honeypot -> every frame is answered with win.ini + boot.ini text,
                       whatever file (or opcode) it names — must not be reported
IGSS_OS     win7 (default: C:\\windows\\win.ini only) | xp (also C:\\boot.ini)
            | winnt (C:\\winnt\\win.ini only) | bootini (C:\\boot.ini only)
IGSS_PORT   listening port (default 12401)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("IGSS_MODE", "patched")
OS_FLAVOUR = os.environ.get("IGSS_OS", "win7")
PORT = int(os.environ.get("IGSS_PORT", "12401"))

CWD = ["c:", "program files", "7t", "igss32", "v9.0", "gss"]
HEADER = 22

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

FILES = {
    "win7": {"c:/windows/win.ini": WIN_INI},
    "xp": {"c:/windows/win.ini": WIN_INI, "c:/boot.ini": BOOT_INI},
    "winnt": {"c:/winnt/win.ini": WIN_INI},
    "bootini": {"c:/boot.ini": BOOT_INI},
}


def resolve(name):
    """Join `name` to the server directory and collapse "." / ".." like Win32."""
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


def reply(hdr, payload):
    body = hdr[2:] + payload
    return struct.pack("<H", (len(body) + 2) & 0xFFFF) + body


def answer(frame):
    hdr = frame[:HEADER]
    opcode = frame[6]
    command = struct.unpack("<I", frame[18:22])[0]
    if MODE == "honeypot":
        data = WIN_INI + BOOT_INI
        return reply(hdr, struct.pack("<I", len(data)) + data)
    if opcode != 0x0D or command != 3:
        return reply(hdr, struct.pack("<i", -1))
    name = frame[HEADER:].split(b"\x00", 1)[0].decode("latin-1")
    if MODE != "vuln" and ".." in name:
        # fixed build: traversal refused, the error names the rejected file
        return reply(hdr, struct.pack("<i", -2) + b"FAILED ReadFile " + name.encode("latin-1") + b"\x00")
    data = FILES.get(OS_FLAVOUR, FILES["win7"]).get(resolve(name))
    if data is None:
        return reply(hdr, struct.pack("<i", -1))  # CreateFile failed
    return reply(hdr, struct.pack("<I", len(data)) + data)


def handle(conn):
    try:
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while len(buf) >= 2:
                size = struct.unpack("<H", buf[:2])[0]
                if size < HEADER:
                    return  # malformed: drop the connection
                if len(buf) < size:
                    break
                frame, buf = buf[:size], buf[size:]
                conn.sendall(answer(frame))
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
