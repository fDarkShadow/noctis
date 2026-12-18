#!/usr/bin/env python3
"""Minimal EGD (Entropy Gathering Daemon) mock on TCP 8000.

EGD_MODE:
  vuln     - cmd 0x00 -> 4-byte big-endian entropy count; cmd 0x01 <n> -> length byte + that many random bytes
  patched  - no EGD behind the port: reads the command, sends nothing
  echo     - echoes every byte it receives (reply to 0x00 is 1 byte, to 0x01 0x07 two bytes): must not be reported
"""
import os, socket, struct, threading
MODE = os.environ.get("EGD_MODE", "patched")
PORT = int(os.environ.get("EGD_PORT", "8000"))


def handle(c):
    try:
        c.settimeout(5)
        cmd = c.recv(1)
        if not cmd:
            return
        if MODE == "vuln":
            if cmd == b"\x00":
                c.sendall(struct.pack(">I", 3000))
            elif cmd == b"\x01":
                n = c.recv(1)
                k = min(n[0], 255) if n else 0
                c.sendall(bytes([k]) + os.urandom(k))
        elif MODE == "echo":
            rest = b""
            if cmd == b"\x01":
                rest = c.recv(1)
            c.sendall(cmd + rest)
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
