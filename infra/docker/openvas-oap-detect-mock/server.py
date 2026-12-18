#!/usr/bin/env python3
"""OpenVAS Administrator (OAP, TCP 9393) detection mock (no CVE).

The reply layout is a representative OAP answer to an unknown command: an oap_response element that names the
supported commands (the check only needs "oap_response" and "GET_VERSION").

OAPD_MODE:
  vuln     answers the "<openvas/>" command with an oap_response listing GET_VERSION
  partial  oap_response without the command list (must not be reported)
  echo     sends the request back unchanged (honeypot; carries neither marker)
  patched  accepts the connection and closes it without a reply
"""
import os
import socket
import threading

MODE = os.environ.get("OAPD_MODE", "patched")
PORT = int(os.environ.get("OAPD_PORT", "9393"))

REPLY = (b'<oap_response status="400" status_text="Bogus command name">'
         b'<commands><command>AUTHENTICATE</command><command>GET_VERSION</command>'
         b'<command>HELP</command></commands></oap_response>')


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data.startswith(b"<"):
            return
        if MODE == "vuln":
            c.sendall(REPLY)
        elif MODE == "partial":
            c.sendall(b'<oap_response status="400" status_text="Bogus command name"/>')
        elif MODE == "echo":
            c.sendall(data)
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
