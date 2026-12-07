#!/usr/bin/env python3
"""EasyCafe Server <= 2.2.14 (TCP 831) — CVE-2025-34119.

Raw TCP mock of the EasyCafe Server file-transfer service. A request is 261
bytes (layout from EDB-39102 and Metasploit's easycafe_server_fileaccess):

  0x43 <absolute path> NUL padding to byte 256, then 01 00 00 00 01

The vulnerable server answers with a 261-byte header (file size as u32le at
byte 256) followed by the file contents. The mock serves a small fake file
system and never touches the container's disk.

EASYCAFE_MODE   vuln    -> serves the requested file without authentication
                patched -> refuses a request the server did not offer first:
                           a 261-byte header announcing 0 bytes, no contents
                honeypot -> every 261-byte frame (any opcode, any path) is answered
                           with a header and win.ini text — must not be reported
                honeypot_late -> same, but the win.ini text follows the header by
                           1.5 s (a control read without a pause misses it)
EASYCAFE_LATE   vuln: the file contents come 1.5 s after the header (a single
                read sees only the header)
EASYCAFE_ECHO   patched: echoes the 261-byte request back, then closes (an
                echoing service must not be reported)
EASYCAFE_PORT   listening port (default 831)

A request for a file that does not exist gets no reply (the real server shows
a message box on its console and does not answer).
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("EASYCAFE_MODE", "patched")


def flag(name):
    return os.environ.get(name, "") not in ("", "0", "false")


LATE = flag("EASYCAFE_LATE")
ECHO = flag("EASYCAFE_ECHO")
PORT = int(os.environ.get("EASYCAFE_PORT", "831"))
REQ_LEN = 261

WIN_INI = (
    b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    b"[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
HOSTS = b"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n127.0.0.1       localhost\r\n"
FILES = {
    "c:/windows/win.ini": WIN_INI,
    "c:/windows/system32/drivers/etc/hosts": HOSTS,
}


def header(req, size):
    # Assumed layout: only the 261-byte length and the u32le size at byte 256
    # are known (Metasploit reads nothing else); the first 256 bytes echo the request.
    return req[:256] + struct.pack("<I", size) + b"\x01"


def handle(conn):
    try:
        req = b""
        while len(req) < REQ_LEN:
            chunk = conn.recv(4096)
            if not chunk:
                return
            req += chunk
        req = req[:REQ_LEN]
        if MODE == "honeypot":
            conn.sendall(header(req, len(WIN_INI)) + WIN_INI)
            time.sleep(0.5)
            return
        if MODE == "honeypot_late":
            conn.sendall(header(req, len(WIN_INI)))
            time.sleep(1.5)
            conn.sendall(WIN_INI)
            time.sleep(0.5)
            return
        if req[0] != 0x43 or req[256:REQ_LEN] != b"\x01\x00\x00\x00\x01":
            return  # unknown opcode or malformed request: drop the client
        if MODE != "vuln":
            if ECHO:
                conn.sendall(req)
            else:
                conn.sendall(header(req, 0))
            time.sleep(0.5)
            return
        path = req[1:256].split(b"\x00", 1)[0].decode("latin-1")
        data = FILES.get(path.replace("\\", "/").lower())
        if data is None:
            time.sleep(5)  # message box on the server console, no reply
            return
        conn.sendall(header(req, len(data)))
        if LATE:
            time.sleep(1.5)
        conn.sendall(data)
        time.sleep(0.5)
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
