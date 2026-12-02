#!/usr/bin/env python3
"""Minimal Netatalk afpd DSI mock (AFP over TCP, port 548).

Consumer: netatalk/CVE-2018-1160.

Pure byte-string model of afpd's DSI OpenSession handling (dsi_opensess.c).
No subprocess, exec, eval or file I/O.

vuln (Netatalk < 3.1.12): the attention quantum option (type 0x01) is
memcpy()'d into the 4-byte attn_quantum with the client-supplied length, so
bytes 4..7 land in datasize and bytes 8..11 in server_quantum (struct DSI
order). The reply carries htonl(server_quantum) as on a little-endian x86
host — i.e. the client's bytes reversed — unless the value is outside
[DSI_SERVQUANT_MIN, DSI_SERVQUANT_MAX], in which case the default is sent.
A longer option would also overwrite the `commands` pointer: the real
child process crashes, the mock just closes the connection.

patched (3.1.12+): an attention quantum option whose length is not 4 makes
the session child exit — the connection is closed, nothing is sent back.
"""
import os
import socket
import struct
import threading

VULN = os.environ.get("NETATALK_MODE", "patched") == "vuln"
PORT = int(os.environ.get("NETATALK_PORT", "548"))

DSIFUNC_OPEN = 4
DSIOPT_SERVQUANT = 0x00
DSIOPT_ATTNQUANT = 0x01
DSIOPT_REPLCSIZE = 0x02
DSI_SERVQUANT_MIN = 32000
DSI_SERVQUANT_MAX = 0xFFFFFFFF
DSI_SERVQUANT_DEF = 0x100000
REPLAYCACHE_SIZE = 128


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def open_session(request_id, options):
    """Return the OpenSession reply bytes, or None to drop the session."""
    server_quantum = DSI_SERVQUANT_DEF
    i = 0
    while i + 1 < len(options):
        opt, length = options[i], options[i + 1]
        value = options[i + 2:i + 2 + length]
        if opt == DSIOPT_ATTNQUANT:
            if not VULN and length != 4:
                return None                      # 3.1.12: bad length -> exit
            if VULN:
                if length > 12:
                    return None                  # commands pointer smashed -> crash
                if length > 8:                   # bytes 8..11 -> server_quantum
                    tail = value[8:12].ljust(4, b"\x00")
                    server_quantum = struct.unpack("<I", tail)[0]
        i += 2 + length
    if not DSI_SERVQUANT_MIN <= server_quantum <= DSI_SERVQUANT_MAX:
        server_quantum = DSI_SERVQUANT_DEF
    data = struct.pack(">BBI", DSIOPT_SERVQUANT, 4, server_quantum)
    data += struct.pack(">BBI", DSIOPT_REPLCSIZE, 4, REPLAYCACHE_SIZE)
    header = struct.pack(">BBHIII", 1, DSIFUNC_OPEN, request_id, 0, len(data), 0)
    return header + data


def handle(conn):
    try:
        conn.settimeout(5)
        header = recv_exact(conn, 16)
        if header is None:
            return
        flags, command, request_id, _, length, _ = struct.unpack(">BBHIII", header)
        if flags != 0 or command != DSIFUNC_OPEN or length > 1024:
            return
        options = recv_exact(conn, length) if length else b""
        if options is None:
            return
        reply = open_session(request_id, options)
        if reply is not None:
            conn.sendall(reply)
            conn.recv(1024)  # a real client would go on; wait for its close
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
