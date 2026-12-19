#!/usr/bin/env python3
"""Oracle TNS listener mock (raw TCP, default port 1521): answers the VERSION command.

TNS_MODE
  vuln     reply carries the listener banner and VSNNUM
  patched  a different service answers with a plain text banner
  echo     returns the request bytes (the text TNSLSNR never appears)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("TNS_MODE", "patched")
PORT = int(os.environ.get("TNS_PORT", "1521"))


def tns(ptype, text):
    body = b"\x00\x00" + text.encode()
    return struct.pack(">HHBBH", 8 + len(body), 0, ptype, 0, 0) + body


def handle(conn):
    try:
        conn.settimeout(3)
        data = conn.recv(4096)
        if len(data) < 58 or b"COMMAND=VERSION" not in data:
            return
        if MODE == "echo":
            conn.sendall(data)
        elif MODE == "vuln":
            conn.sendall(tns(6, "(DESCRIPTION=(TMP=)(VSNNUM=185599744)(ERR=0)(ALIAS=LISTENER))"
                             "\n\nTNSLSNR for Linux: Version 11.2.0.4.0 - Production\n"))
        else:
            conn.sendall(b"220 hello\r\n")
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
