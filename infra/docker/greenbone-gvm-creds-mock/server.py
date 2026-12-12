#!/usr/bin/env python3
"""Greenbone manager OMP/GMP default-credentials mock (TLS, port 9390).

GVM_CREDS_MODE:
  vuln     admin / admin is accepted (status 200, role Admin); everything else gets status 400
  patched  every authenticate is refused (400)
  echo     honeypot: every authenticate is accepted (the random-credential control must discard it)
"""
import os
import re
import socket
import ssl
import threading

MODE = os.environ.get("GVM_CREDS_MODE", "patched")
PORT = int(os.environ.get("GVM_PORT", "9390"))
OK = b'<authenticate_response status="200" status_text="OK"><role>Admin</role><timezone>UTC</timezone></authenticate_response>'
BAD = b'<authenticate_response status="400" status_text="Authentication failed"/>'


def handle(conn):
    buf = b""
    try:
        conn.settimeout(15)
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            m = re.search(rb"<authenticate>.*?<username>(.*?)</username><password>(.*?)</password>.*?</authenticate>", buf, re.S)
            if m:
                buf = buf[m.end():]
                good = MODE == "echo" or (MODE == "vuln" and m.group(1) == b"admin" and m.group(2) == b"admin")
                conn.sendall(OK if good else BAD)
    except Exception:
        pass
    finally:
        conn.close()


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        try:
            c = ctx.wrap_socket(c, server_side=True)
        except Exception:
            c.close()
            continue
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
