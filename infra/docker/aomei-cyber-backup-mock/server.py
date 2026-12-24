#!/usr/bin/env python3
"""AOMEI Cyber Backup RPC mock (framed Thrift binary protocol, multiplexed): database service on TCP 9074
and storage service on TCP 9075. No HTTP.

AOMEI_MODE  vuln    — answers the calls without authentication, byte layout as the real services
            patched — closes the connection without a reply
            other   — another multiplexed Thrift server: "Unknown service" exception
            echo    — sends every request back
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("AOMEI_MODE", "patched")


def message(kind, name, seq, body):
    m = struct.pack(">I", 0x80010000 | kind) + struct.pack(">I", len(name)) + name + struct.pack(">I", seq) + body
    return struct.pack(">I", len(m)) + m


def reply_for(port, data):
    if MODE == "echo":
        return data
    if len(data) < 12:
        return b""
    size = struct.unpack(">I", data[8:12])[0]
    name = data[12:12 + size]
    seq = struct.unpack(">I", data[12 + size:16 + size] or b"\x00\x00\x00\x00")[0]
    if MODE == "vuln" and port == 9074 and name == b"RpcDaoUtil:GetTaskType":
        return message(2, b"GetTaskType", seq, bytes.fromhex("0800000000000000"))
    if MODE == "vuln" and port == 9075 and name == b"RPCStorageLocal:pwd":
        return message(2, b"pwd", seq, bytes.fromhex(
            "0c00000c00010800010000232b080002000000000b000300000000000c00020b000100000000000000"))
    if MODE == "patched":
        return b""
    text = b"TMultiplexedProcessor: Unknown service"
    return message(3, name, seq, b"\x0b\x00\x01" + struct.pack(">I", len(text)) + text + b"\x08\x00\x02\x00\x00\x00\x07\x00")


def handle(conn, port):
    try:
        conn.settimeout(10)
        out = reply_for(port, conn.recv(4096))
        if out:
            conn.sendall(out)
    except OSError:
        pass
    finally:
        conn.close()


def listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, port), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=listen, args=(9074,), daemon=True).start()
    listen(9075)
