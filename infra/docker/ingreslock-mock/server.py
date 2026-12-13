#!/usr/bin/env python3
"""Ingreslock backdoor mock (TCP 1524).

Pure protocol simulation: no subprocess, no exec, no file I/O. The "shell" only understands
  echo <text>   with $((A+B)) / $((A-B)) integer arithmetic expanded
  id            a canned uid/gid line
  exit          closes the session
Anything else gets "sh: 1: <cmd>: not found".

INGRESLOCK_MODE:
  vuln     every connection gets the simulated unauthenticated root shell
  patched  the port accepts and closes the connection without a reply
  echo     an unrelated service that reflects every line verbatim (the feed must not
           mistake a reflected command for a shell)
INGRESLOCK_PORT: listen port, default 1524.
"""
import os
import re
import socket
import threading

MODE = os.environ.get("INGRESLOCK_MODE", "patched")
PORT = int(os.environ.get("INGRESLOCK_PORT", "1524"))
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([+-])\s*(-?\d+)\s*\)\)")


def expand(text):
    def calc(m):
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a + b if op == "+" else a - b)
    return ARITH.sub(calc, text)


def shell(conn):
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            for cmd in line.decode("utf-8", "replace").strip().split(";"):
                cmd = cmd.strip()
                if not cmd:
                    continue
                if cmd == "exit":
                    return
                if cmd == "id":
                    conn.sendall(b"uid=0(root) gid=0(root)\n")
                elif cmd == "echo" or cmd.startswith("echo "):
                    conn.sendall((expand(cmd[5:]) + "\n").encode())
                else:
                    conn.sendall(("sh: 1: %s: not found\n" % cmd.split()[0]).encode())
    finally:
        conn.close()


def echo(conn):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        if MODE == "vuln":
            threading.Thread(target=shell, args=(conn,), daemon=True).start()
        elif MODE == "echo":
            threading.Thread(target=echo, args=(conn,), daemon=True).start()
        else:
            conn.close()


if __name__ == "__main__":
    main()
