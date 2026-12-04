#!/usr/bin/env python3
"""Progea Movicon TCPUploadServer.exe (TCP 10651) — CVE-2011-2963.

Raw TCP mock of the Movicon 11 TCPUploadServer command service. A request is
"MovX" + one ASCII function digit + an argument block. Only the read-only
function 7 (operating-system version query) is modelled: the reply starts with
the "MovX7" header, carries a fixed 22-byte prefix (header, NUL, then the
major/minor/build/platform version fields as little-endian u32) and then the
NUL-padded CSD version ("Service Pack 3") — the PoC prints the reply from byte
22 on. Every other function is ignored (the real ones write, delete, start
programs or crash); the mock never touches the container's disk.

MOVICON_MODE  vuln    -> Movicon 11.2 < Build 1084: function 7 answered
              patched -> Build 1084+: no unauthenticated command is served
                         (connection closed without a reply)
MOVICON_CSD   vuln: CSD version string (default "Service Pack 3"; "" = a
              Windows build without a service pack, e.g. Windows 7 RTM)
MOVICON_ECHO  patched only: echo every request back verbatim (a generic echo
              service — must not be reported); "text" = echo followed by a
              printable error line (a line console — must not be reported)
MOVICON_PORT  listening port (default 10651)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("MOVICON_MODE", "patched")
CSD = os.environ.get("MOVICON_CSD", "Service Pack 3")
ECHO_MODE = os.environ.get("MOVICON_ECHO", "")
ECHO = ECHO_MODE not in ("", "0", "false")
PORT = int(os.environ.get("MOVICON_PORT", "10651"))


def os_version_reply():
    major, minor, build = (5, 1, 2600) if CSD else (6, 1, 7600)
    prefix = b"MovX7\x00" + struct.pack("<IIII", major, minor, build, 2)
    assert len(prefix) == 22
    return prefix + CSD.encode().ljust(128, b"\x00")


def handle(conn):
    try:
        conn.settimeout(10)
        data = conn.recv(1024)
        if not data:
            return
        if MODE == "vuln":
            if data.startswith(b"MovX7"):
                conn.sendall(os_version_reply())
        elif ECHO:
            if ECHO_MODE == "text":
                data += b": unknown command, type HELP for the command list\r\n"
            conn.sendall(data)
        # patched without echo: close without a reply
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
