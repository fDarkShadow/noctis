#!/usr/bin/env python3
"""VMware Authentication Daemon mock (TCP 902, no CVE).

VMAUTH_MODE
  vuln     greets with "220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC"
  patched  closes the connection without a greeting
  other    another service: greets with an SMTP-style "220" line (not vmware-authd)
  silent   accepts the connection and sends nothing
VMAUTH_PORT  listening port (default 902)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("VMAUTH_MODE", "patched")
PORT = int(os.environ.get("VMAUTH_PORT", "902"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "vuln":
            conn.sendall(b"220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC , VMXARGS supported, NFCSSL supported\r\n")
            conn.recv(4096)
        elif MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
            conn.recv(4096)
        elif MODE == "silent":
            time.sleep(8)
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
