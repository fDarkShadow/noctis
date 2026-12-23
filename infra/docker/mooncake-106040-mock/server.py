#!/usr/bin/env python3
"""Mock of the Mooncake Store master's coro_rpc port (CVE-2026-106040), TCP 50051.

Replies are the frames captured from mooncake_master. MOONCAKE_MODE:
vuln (0.3.12+: EvictDiskReplica is processed), vuln_legacy (0.3.10: refuses the four-argument layout,
processes (client_id, key, type)), patched (refuses the call with an error), echo (returns what it receives).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("MOONCAKE_MODE", "patched")
SERVICE_READY = 0x7B81BB56
EVICT = 0xD00AC42B
READY_BODY = bytes.fromhex("35ccb31c0487800c01000105322e302e30")
NOT_FOUND = bytes.fromhex("cd6828af0487fa01000040fdffff")
BAD_ARG = bytes.fromhex("77facf9d04800c000f696e76616c69642072706320617267")
DENIED = bytes.fromhex("cd6828af0487fa01000000000000")


def reply(seq, body, error=0):
    head = bytes([0x15, 0, 0, 0]) if not error else bytes([0x15, 0, error, 0])
    return head + struct.pack("<III", seq, len(body), 0) + body


def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError
        data += chunk
    return data


def handle(conn):
    try:
        while True:
            if MODE == "echo":
                data = conn.recv(4096)
                if not data:
                    return
                conn.sendall(data)
                continue
            head = recv_exact(conn, 20)
            magic, seq, func, length = head[0], *struct.unpack("<III", head[4:16])
            if magic != 0x15 or length > 4096:
                return
            body = recv_exact(conn, length)
            if func == SERVICE_READY:
                conn.sendall(reply(seq, READY_BODY))
            elif func != EVICT:
                return
            elif MODE == "patched":
                conn.sendall(reply(seq, DENIED))
            elif MODE == "vuln_legacy" and b"default" in body:
                conn.sendall(reply(seq, BAD_ARG, error=4))
            else:
                conn.sendall(reply(seq, NOT_FOUND))
    except (ConnectionError, OSError):
        pass
    finally:
        conn.close()


def main(port=50051):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen()
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main(int(os.environ.get("MOCK_PORT", "50051")))
