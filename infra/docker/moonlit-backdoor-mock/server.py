#!/usr/bin/env python3
"""Backdoor.Moonlit mock: a silent service port plus the backdoor port the trojan derives from the host address.

The backdoor port (64433 for 127.0.0.1) is published on the same fixed host port (container_extra_ports).

MOONLIT_MODE
  vuln        the backdoor port sends the two-byte greeting.
  longbanner  the backdoor port sends a longer text banner (not the trojan).
  patched     the backdoor port accepts connections and sends nothing.
"""
import os
import socket
import threading

MODE = os.environ.get("MOONLIT_MODE", "patched")
SERVICE_PORT = int(os.environ.get("MOONLIT_SERVICE_PORT", "21"))
MOON_PORT = int(os.environ.get("MOONLIT_PORT", "64433"))
GREETING = {"vuln": b"\x00\x01", "longbanner": b"SSH-2.0-OpenSSH_9.6\r\n"}.get(MODE)


def serve(port, greeting):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        try:
            if greeting:
                conn.sendall(greeting)
                conn.recv(1)
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    threading.Thread(target=serve, args=(SERVICE_PORT, None), daemon=True).start()
    serve(MOON_PORT, GREETING)
