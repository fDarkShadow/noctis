#!/usr/bin/env python3
"""W32.Bugbear (Tanatos) worm backdoor mock — CVE-2001-0154.

The worm listens on TCP 36794 and waits for one-letter commands. The command
"p" (sent without CR/LF) is answered with a short binary-looking blob (< ~250
bytes) that ends with "ID:" and a number. Raw TCP only (no HTTP/HTTPS): the
inventory's extra hosts are the modes below.

BUGBEAR_MODE
  vuln        no greeting; "p" -> random bytes (NUL included) + "ID:<number>".
  split       vuln, but the reply comes in two parts ~1 s apart and the
              "ID:<number>" tail is in the second one (late re-read).
  bare        vuln, but the reply has "ID:" with no number (lower-confidence
              branch).
  patched     disinfected host, another service on the port: answers every
              input with "ERR unknown command" (no "ID:").
  greeting    another service that greets with "Session ID: 42" and answers
              "ID: 42" to everything — the greeting control must stop the test.
  reqid       another service that answers any input with
              "ERROR unknown command. Request ID: <n>" — the non-command control
              must stop the test.
  sessid      another service answering "ERR Session-ID:" — not a word of its
              own, never matched.
"""
import os
import random
import socket
import threading
import time

MODE = os.environ.get("BUGBEAR_MODE", "patched")
PORT = int(os.environ.get("BUGBEAR_PORT", "36794"))


def blob(n):
    # Looks random; never contains "ID:" by construction (no ':' byte).
    return bytes(random.choice([b for b in range(256) if b != 0x3A]) for _ in range(n))


def handle(conn):
    try:
        conn.settimeout(30)
        if MODE == "greeting":
            conn.sendall(b"Session ID: 42\r\n")
        while True:
            data = conn.recv(1024)
            if not data:
                return
            if MODE == "patched":
                conn.sendall(b"ERR unknown command\r\n")
                continue
            if MODE == "greeting":
                conn.sendall(b"ID: 42\r\n")
                continue
            if MODE == "reqid":
                conn.sendall(b"ERROR unknown command. Request ID: %d\r\n" % random.randint(1000, 9999))
                continue
            if MODE == "sessid":
                conn.sendall(b"ERR Session-ID:\r\n")
                continue
            if data[:1] != b"p":
                continue  # unknown command: the backdoor stays silent
            head = blob(180) + b"\x00\x00"
            if MODE == "bare":
                conn.sendall(head + b"ID:")
            elif MODE == "split":
                conn.sendall(head)
                time.sleep(1.0)
                conn.sendall(b"ID:%d" % random.randint(1000, 99999))
            else:
                conn.sendall(head + b"ID:%d" % random.randint(1000, 99999))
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
