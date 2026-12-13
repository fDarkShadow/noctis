#!/usr/bin/env python3
"""BeanShell remote server mode (telnet-style) mock.

BSH_MODE:
  vuln    - prints the "bsh % " prompt and evaluates print("X" + (a * b)); statements
  patched - the port answers nothing (server mode disabled)
  echo    - prints the prompt and echoes whatever it receives (a * b is never evaluated)
BSH_PORT: listening port (default 1234)
"""
import os
import re
import socket
import threading

MODE = os.environ.get("BSH_MODE", "patched")
PORT = int(os.environ.get("BSH_PORT", "1234"))
PRINT = re.compile(rb'print\("([^"]*)"\s*\+\s*\((\d+)\s*\*\s*(\d+)\)\);')


def handle(conn):
    try:
        if MODE == "patched":
            conn.settimeout(8)
            conn.recv(4096)
            return
        conn.sendall(b"bsh % ")
        conn.settimeout(15)
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "echo":
                conn.sendall(data + b"bsh % ")
                continue
            m = PRINT.search(data)
            if m:
                conn.sendall(m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode() + b"\nbsh % ")
            else:
                conn.sendall(b"bsh % ")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
