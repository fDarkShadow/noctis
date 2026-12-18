#!/usr/bin/env python3
"""MikroTik RouterOS Winbox (TCP/8291) detection mock (no CVE).

Winbox clients send a short binary query frame; RouterOS replies with M2-style data. Two queries disclose the
version:

    index frame (13 02 "index" ...)  -> reply carries package lines such as "routeros.dll 6.40.5"
    list  frame (12 02 "list"  ...)  -> reply carries a `version: "6.43.8"` property

WINBOX_DETECT_MODE
  vuln       index query answered with a package line holding a version
  vuln_list  index query answered without a version, list query answered with `version: "x.y"`
  patched    the service is not RouterOS Winbox: the connection is closed without a reply
  echo       reflects whatever it receives (the frames contain "index" / "list" but no version)
  noversion  both queries answered with binary data that holds no version
"""
import os
import socket
import threading

MODE = os.environ.get("WINBOX_DETECT_MODE", "patched")
PORT = int(os.environ.get("WINBOX_DETECT_PORT", "8291"))

INDEX_FRAME = bytes([0x13, 0x02]) + b"index"
LIST_FRAME = bytes([0x12, 0x02]) + b"list"

PKG_REPLY = b"\x4b\x01\x00\x49M2\x05\x00\xff\x01\x06\x00\xff\x09\x05\x07\x00\xff\x09\x07\x01\x00\x00\x21\x0brouteros.dll\x00\x00 6.40.5\x00\x00"
BARE_REPLY = b"\x20\x01\x00\x1eM2\x05\x00\xff\x01\x06\x00\xff\x09\x05\x07\x00\xff\x09\x07\x01\x00\x00\x21\x00"
LIST_REPLY = b"\x30\x01\x00\x2eM2\x05\x00\xff\x01\x06\x00\xff\x09\x05\x01\x00\x00\x21\x07version : \"6.43.8\"\x00"


def reply(data):
    if MODE == "echo":
        return data
    if MODE == "noversion":
        return BARE_REPLY
    if MODE == "vuln":
        return PKG_REPLY if data.startswith(INDEX_FRAME) else b""
    if MODE == "vuln_list":
        if data.startswith(INDEX_FRAME):
            return BARE_REPLY
        if data.startswith(LIST_FRAME):
            return LIST_REPLY
    return b""


def handle(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(4096)
        if data:
            out = reply(data)
            if out:
                conn.sendall(out)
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
