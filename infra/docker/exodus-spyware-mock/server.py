#!/usr/bin/env python3
"""Exodus Android spyware remote shell mock (TCP 6200 and 6842), no CVE.

EXODUS_MODE:
  vuln     a Bourne-like shell: prompt "u0_a82@android:/ $ ", evaluates `echo`, $((a+b)) and expr
  patched  nothing listens that behaves like a shell: answers "unknown command"
  echo     echoes every received byte (generic echo service; the sum is never printed)
EXODUS_PORT: listening port; EXODUS_STYLE (default = port): 6200 (shell only after the line "sh", like the implant) or 6842 (shell prompt at connect).
"""
import os
import re
import socket
import threading

MODE = os.environ.get("EXODUS_MODE", "patched")
PORT = int(os.environ.get("EXODUS_PORT", "6200"))
STYLE = int(os.environ.get("EXODUS_STYLE", PORT))
PROMPT = b"u0_a82@android:/ $ "


def evaluate(line):
    m = re.match(r"^echo\s+(.*)$", line.strip())
    if not m:
        return b""
    arg = m.group(1)

    def arith(mo):
        a, op, b = int(mo.group(1)), mo.group(2), int(mo.group(3))
        return str({"+": a + b, "-": a - b, "*": a * b}[op])

    arg = re.sub(r"\$\(\(\s*(\d+)\s*([-+*])\s*(\d+)\s*\)\)", arith, arg)
    return arg.encode() + b"\n"


def handle(conn):
    conn.settimeout(15)
    try:
        if MODE == "echo":
            while True:
                d = conn.recv(4096)
                if not d:
                    break
                conn.sendall(d)
            return
        shell = STYLE == 6842 and MODE == "vuln"
        if shell:
            conn.sendall(PROMPT)
        buf = b""
        while True:
            d = conn.recv(4096)
            if not d:
                break
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode("latin-1")
                if MODE != "vuln":
                    conn.sendall(b"unknown command\n")
                    continue
                if not shell:
                    if text.strip() == "sh":
                        shell = True
                        conn.sendall(PROMPT)
                    continue
                conn.sendall(evaluate(text) + PROMPT)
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
