#!/usr/bin/env python3
"""PJL printer raw port (TCP 9100) detection mock.

PJLD_MODE
  vuln     answers "@PJL INFO ID" with the PJL reply: header line, quoted model line, form feed
  noid     PJL printer that answers the command with only the header line (no model) -> clean
  echo     echoes every byte back, UEL escape included (generic echo service) -> clean
  patched  accepts the connection and never answers
"""
import os
import socket
import threading

MODE = os.environ.get("PJLD_MODE", "patched")
PORT = int(os.environ.get("PJLD_PORT", "9100"))


def handle(conn):
    conn.settimeout(5)
    try:
        data = conn.recv(4096)
        if MODE == "echo":
            conn.sendall(data)
        elif MODE in ("vuln", "noid") and b"@PJL INFO ID" in data:
            if MODE == "vuln":
                conn.sendall(b'@PJL INFO ID\r\n"HP LaserJet 4250"\r\n\f')
            else:
                conn.sendall(b"@PJL INFO ID\r\n\f")
        elif MODE == "patched":
            conn.recv(4096)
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
