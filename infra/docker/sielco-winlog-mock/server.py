#!/usr/bin/env python3
"""Sielco Sistemi Winlog Runtime.exe (TCP 46824) — CVE-2012-4356 (+4353/4354/
4355/4357/4358/4359).

Raw TCP mock of the Winlog runtime's binary file service. Every request is
20 NUL bytes + a one-byte opcode + arguments (layout from Luigi Auriemma's
PoC as used by Metasploit's sielco_winlog_fileaccess module):

  0x78 <path> NUL                         open  -> 0x78 <stream u32le>
  0x79 <stream 4> 7 x NUL                 size  -> 0x79 <length u32le>
  0x98 <offset u32le> <stream 4> 3 x NUL  read  -> 0x98 + 8 header bytes +
                                                   0x7a3 data bytes (0x7ac)
  0x7b 11 x NUL                           close -> 0x7b

Before 2.07.17 the open path is joined to the Winlog directory without
confinement, so "../../../../boot.ini" escapes to C:\\boot.ini. The mock reads
from a small fake file system and never touches the container's disk.

WINLOG_MODE     vuln    -> open follows the traversal
                patched -> 2.07.17+: a path with ".." is refused. The real
                           refusal is undocumented; the mock answers 0x78 with
                           an invalid stream (0xffffffff), and a read on it
                           returns an empty block, so a scanner that skips the
                           stream check still sees no file content
WINLOG_OS       win7 (default: C:\\windows\\win.ini only) | xp (also C:\\boot.ini)
                | winnt (C:\\winnt\\win.ini only) | bootini (C:\\boot.ini only)
WINLOG_BUSY     vuln: the runtime already holds 3 files open, so the next
                stream index is 3 (a reader that always asks for stream 0
                gets the wrong file)
WINLOG_LATE     vuln: the open and read replies come 1.5 s after the request
WINLOG_BLANKET  patched: answer every open with stream 0 and every read with
                win.ini content, whatever the path (must not be reported)
WINLOG_PORT     listening port (default 46824)
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("WINLOG_MODE", "patched")
OS_FLAVOUR = os.environ.get("WINLOG_OS", "win7")


def flag(name):
    return os.environ.get(name, "") not in ("", "0", "false")


BUSY = flag("WINLOG_BUSY")
LATE = flag("WINLOG_LATE")
BLANKET = flag("WINLOG_BLANKET")
PORT = int(os.environ.get("WINLOG_PORT", "46824"))

CWD = ["c:", "program files", "winlog lite"]
HDR = b"\x00" * 20
BLOCK = 0x7A3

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
PROJECT = b"WINLOG PROJECT FILE\r\n" + b"\x01\x02\x03" * 40

FILES = {
    "win7": {"c:/windows/win.ini": WIN_INI},
    "xp": {"c:/windows/win.ini": WIN_INI, "c:/boot.ini": BOOT_INI},
    "winnt": {"c:/winnt/win.ini": WIN_INI},
    "bootini": {"c:/boot.ini": BOOT_INI},
}


def resolve(name):
    """Join `name` to the Winlog directory and collapse "." / ".." like Win32."""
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


class Session:
    def __init__(self):
        # Streams 0..2 are the runtime's own project files when WINLOG_BUSY.
        self.streams = [PROJECT, PROJECT, PROJECT] if BUSY else []

    def open(self, path):
        if MODE != "vuln":
            if BLANKET:
                return b"\x78" + struct.pack("<I", 0)
            return b"\x78" + struct.pack("<I", 0xFFFFFFFF)
        data = FILES.get(OS_FLAVOUR, FILES["win7"]).get(resolve(path))
        if data is None:
            return b"\x00" + struct.pack("<I", 0xFFFFFFFF)  # CreateFile failed
        self.streams.append(data)
        return b"\x78" + struct.pack("<I", len(self.streams) - 1)

    def read(self, offset, stream):
        if MODE != "vuln" and BLANKET:
            data = WIN_INI
        elif 0 <= stream < len(self.streams):
            data = self.streams[stream][offset * 0x55:]
        else:
            data = b""
        data = data[:BLOCK].ljust(BLOCK, b"\x00")
        return b"\x98" + struct.pack("<II", offset, len(data)) + data

    def size(self, stream):
        n = len(self.streams[stream]) if 0 <= stream < len(self.streams) else 0
        return b"\x79" + struct.pack("<I", n)


def handle(conn):
    # One request per packet: the NVT pads the open frame with extra NULs and
    # the PoC does not, and both work, so the runtime reads each packet as one
    # request instead of parsing a byte stream.
    sess = Session()
    try:
        while True:
            pkt = conn.recv(4096)
            if not pkt:
                return
            if len(pkt) < 21:
                continue
            op, args = pkt[20], pkt[21:]
            if op == 0x78:
                if LATE and MODE == "vuln":
                    time.sleep(1.5)
                conn.sendall(sess.open(args.split(b"\x00", 1)[0].decode("latin-1")))
            elif op == 0x79:
                conn.sendall(sess.size(struct.unpack("<i", args[:4].ljust(4, b"\x00"))[0]))
            elif op == 0x98:
                offset, stream = struct.unpack("<Ii", args[:8].ljust(8, b"\x00"))
                if LATE and MODE == "vuln":
                    time.sleep(1.5)
                conn.sendall(sess.read(offset, stream))
            elif op == 0x7B:
                conn.sendall(b"\x7b")
            else:
                return  # unknown opcode: the runtime drops the client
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
