#!/usr/bin/env python3
"""ArcadeDB Redis protocol plugin mock. ARCADEDB_MODE: vuln | vuln_abs (custom database directory) | patched | redis."""
import os
import socket
import threading

MODE = os.environ.get("ARCADEDB_MODE", "patched")


def reply(args):
    if MODE == "patched":
        return b"-NOAUTH Authentication required.\r\n"
    cmd = args[0].upper() if args else ""
    if cmd == "PING":
        return b"+PONG\r\n"
    if cmd == "HGET" and len(args) == 3:
        if MODE == "redis":
            return b"$-1\r\n"
        root = "/mnt/data0/databases/" if MODE == "vuln_abs" else "./databases/"
        return ("-Database '" + root + args[1] + "' does not exist\r\n").encode()
    return b"-Command not found\r\n"


def handle(conn):
    with conn, conn.makefile("rb") as stream:
        while True:
            head = stream.readline()
            if not head.startswith(b"*"):
                return
            args = []
            for _ in range(int(head[1:])):
                size = int(stream.readline()[1:])
                args.append(stream.read(size + 2)[:-2].decode("utf-8", "replace"))
            conn.sendall(reply(args))


def main():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", int(os.environ.get("ARCADEDB_PORT", "6379"))))
    server.listen(16)
    while True:
        conn, _ = server.accept()
        conn.settimeout(30)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
