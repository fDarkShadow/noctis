#!/usr/bin/env python3
"""Dell EMC NetWorker portmapper (TCP 7938) mock, raw TCP.

Consumer: emc-networker/emc-networker-portmapper-detect.

A NetWorker portmapper answers an ONC RPC portmap GETPORT call (record marker 0x80000038) with a 32-byte
accepted reply: record marker 0x8000001c, the caller's xid, message type 1, reply_stat 0, null verifier, accept_stat 0,
port.

NW_MODE=vuln      answers the call with the accepted reply.
NW_MODE=patched   nothing speaks on the port: connection closed, no reply.
NW_MODE=echo      sends every byte back unchanged (an echo listener).
NW_MODE=fixed     answers anything with a fixed 32-byte blob starting 8000001c (xid not echoed).
NW_MODE=other     a generic service answering anything with a text banner.
NW_PORT           listening port (default 7938).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("NW_MODE", "patched")
PORT = int(os.environ.get("NW_PORT", "7938"))


def handle(c):
    try:
        c.settimeout(10)
        while True:
            data = c.recv(4096)
            if not data:
                return
            if MODE == "vuln":
                if len(data) >= 8 and data[:4] == b"\x80\x00\x00\x38":
                    c.sendall(b"\x80\x00\x00\x1c" + data[4:8] + struct.pack(">6I", 1, 0, 0, 0, 0, 7937))
                else:
                    return
            elif MODE == "echo":
                c.sendall(data)
            elif MODE == "fixed":
                c.sendall(b"\x80\x00\x00\x1c" + b"\x11\x22\x33\x44" + struct.pack(">6I", 1, 0, 0, 0, 0, 7937))
            elif MODE == "other":
                c.sendall(b"220 hello\r\n")
            else:
                return
    except OSError:
        pass
    finally:
        c.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
