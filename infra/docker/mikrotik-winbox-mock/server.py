#!/usr/bin/env python3
"""Minimal MikroTik RouterOS Winbox (TCP/8291) mock for CVE-2018-14847.

The real vulnerability: the Winbox service of RouterOS 6.29 - 6.42 lets an
unauthenticated client open any file through the "file read" handler with a
path-traversal name, then read it back. Public exploits (WinboxPoC) and the
OpenVAS active check open `/////./..//////./..//////./../flash/rw/store/user.dat`
-- the user database -- in two round trips on one socket:

    client -> M2 "open file" (query1, path in key 0x000001)
    server -> M2 reply, session id (key 0xfe0001, u8) at byte offset 38
    client -> M2 "read file" (query2, session id spliced in at byte 19)
    server -> M2 reply carrying the file content: user.dat is itself a
              sequence of M2 records (username key 01 00 00 21,
              encrypted password key 11 00 00 21)

  vuln:    replies to query1 with a session id, and to query2 (when it carries
           that session id) with a fake user.dat holding two records. The user
           names and the "encrypted" passwords are synthetic test values.
  patched: RouterOS >= 6.42.1 refuses the traversal. The mock answers both
           frames with an M2 *error* frame (>= 39 bytes, so a scanner that only
           checks the reply length and the presence of "M2" -- as the OpenVAS
           NASL does -- would wrongly proceed and flag it).

Only enough of the M2 encoding to exercise the check is implemented.
"""
import hashlib
import os
import socket
import struct
import threading

VULN_MODE = os.environ.get("WINBOX_MODE", "patched") == "vuln"
PORT = int(os.environ.get("WINBOX_PORT", "8291"))
SESSION_ID = 0x2A

# M2 key = 3-byte little-endian id + 1-byte type.
T_BOOL_TRUE = 0x01
T_U8 = 0x09
T_U32 = 0x08
T_STR = 0x21  # u8 length + bytes
T_RAW = 0x31  # u8 length + bytes
T_U32_ARRAY = 0x88  # u16 count + u32s


def key(ident, typ):
    return struct.pack("<I", ident)[:3] + bytes([typ])


def frame(body):
    """Winbox chunk header: [len-2 (1B)][0x01][len-4 (u16 BE)] + "M2" + body."""
    payload = b"M2" + body
    total = len(payload) + 4
    assert total <= 0xFF, "mock keeps every frame in a single chunk"
    return bytes([total - 2, 0x01]) + struct.pack(">H", total - 4) + payload


def routing_header():
    # 0xff0001 / 0xff0002: reply-to / sent-from handler arrays, as real replies.
    return (
        key(0xFF0001, T_U32_ARRAY) + struct.pack("<H", 2) + struct.pack("<II", 0, 8)
        + key(0xFF0002, T_U32_ARRAY) + struct.pack("<H", 2) + struct.pack("<II", 2, 2)
    )


def user_record(name, password):
    xor_key = hashlib.md5(name.encode() + b"283i4jfkai3389").digest()
    enc = bytes(c ^ xor_key[i % len(xor_key)] for i, c in enumerate(password.encode()))
    return (
        b"M2"
        + key(0x000001, T_STR) + bytes([len(name)]) + name.encode()
        + key(0x000011, T_STR) + bytes([len(enc)]) + enc
        + key(0x00001F, T_U32) + struct.pack("<I", 1)
    )


USER_DAT = user_record("admin", "noctis-mock") + user_record("noctis", "not-a-secret")


def open_reply():
    # Session id lands at byte offset 38: 4 (chunk) + 2 ("M2") + 28 (routing)
    # + 4 (key 0xfe0001 u8) = 38.
    body = routing_header() + key(0xFE0001, T_U8) + bytes([SESSION_ID])
    body += key(0x000002, T_U32) + struct.pack("<I", len(USER_DAT))
    return frame(body)


def read_reply():
    body = routing_header() + key(0xFE0001, T_U8) + bytes([SESSION_ID])
    body += key(0x000003, T_RAW) + bytes([len(USER_DAT)]) + USER_DAT
    return frame(body)


def error_reply():
    msg = b"not allowed"
    body = routing_header()
    body += key(0xFF0008, T_U32) + struct.pack("<I", 0xFE0002)
    body += key(0xFF0009, T_STR) + bytes([len(msg)]) + msg
    return frame(body)


def handle(conn):
    try:
        conn.settimeout(5)
        q1 = conn.recv(4096)
        if not q1:
            return
        if VULN_MODE and b"user.dat" in q1:
            conn.sendall(open_reply())
        else:
            conn.sendall(error_reply())
        q2 = conn.recv(4096)
        if not q2:
            return
        if VULN_MODE and len(q2) > 19 and q2[19] == SESSION_ID:
            conn.sendall(read_reply())
        else:
            conn.sendall(error_reply())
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
