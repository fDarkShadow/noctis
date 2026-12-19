#!/usr/bin/env python3
"""VNC security types mock (TCP 5900, no CVE).

VNC_MODE
  vuln      RFB 003.008, security types 2 (VNC authentication) and 16 (Tight)
  v33       RFB 003.003, single 4-byte security type 2
  none      RFB 003.008, security type 1 (None)
  rejected  RFB 003.008, zero security types and a reason string
  patched   closes the connection without a greeting
  other     another service: SMTP-style greeting
VNC_PORT  listening port (default 5900)
"""
import os
import socket
import threading

MODE = os.environ.get("VNC_MODE", "patched")
PORT = int(os.environ.get("VNC_PORT", "5900"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
            conn.recv(4096)
            return
        if MODE == "patched":
            return
        version = b"RFB 003.003\n" if MODE == "v33" else b"RFB 003.008\n"
        conn.sendall(version)
        if conn.recv(12) != version:
            return
        if MODE == "v33":
            conn.sendall((2).to_bytes(4, "big"))
        elif MODE == "vuln":
            conn.sendall(bytes([2, 2, 16]))
        elif MODE == "none":
            conn.sendall(bytes([1, 1]))
        elif MODE == "rejected":
            reason = b"Too many authentication failures"
            conn.sendall(b"\x00" + len(reason).to_bytes(4, "big") + reason)
        conn.recv(4096)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
