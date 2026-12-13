#!/usr/bin/env python3
"""NCP over IP mock on TCP 524 (raw, no HTTP). NCP_MODE: vuln (a 'DmdT' Create Service Connection frame is answered with a
'tNcP' reply) | patched (no reply, connection closed) | echo (every frame answered with 'tNcP' -> the wrong-signature
control suppresses it)."""
import os
import socket
import threading

MODE = os.environ.get("NCP_MODE", "patched")
PORT = int(os.environ.get("NCP_PORT", "524"))
REPLY = b"tNcP" + bytes.fromhex("0000001000000000333300010100")


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(4096)
        if MODE == "echo" or (MODE == "vuln" and d.startswith(b"DmdT")):
            c.sendall(REPLY)
    except Exception:
        pass
    finally:
        c.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
