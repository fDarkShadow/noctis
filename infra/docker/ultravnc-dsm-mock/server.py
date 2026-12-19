#!/usr/bin/env python3
"""UltraVNC-with-DSM-plugin style listener on TCP 5900.

DSM_MODE:
  vuln     - sends a fixed 12-byte pseudo-random banner; ignores a client line, but when the client echoes the
             banner back it answers with 12 more bytes (popcount 48)
  patched  - plain VNC server: clear-text "RFB 003.008\\n" banner
  static   - same fixed banner but never answers anything (not DSM)
  random   - a different 12-byte banner on every connection (not DSM)
"""
import os, socket, threading

MODE = os.environ.get("DSM_MODE", "patched")
PORT = int(os.environ.get("DSM_PORT", "5900"))
BANNER = bytes.fromhex("a1b2c3d4e5f60718293a4b5c")
REPLY = bytes([0x5A]) * 12


def handle(c):
    try:
        c.settimeout(3)
        if MODE == "patched":
            c.sendall(b"RFB 003.008\n")
            c.recv(64)
            return
        banner = BANNER if MODE != "random" else os.urandom(12)
        c.sendall(banner)
        data = c.recv(64)
        if MODE == "vuln" and data == BANNER:
            c.sendall(REPLY)
            c.recv(64)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
