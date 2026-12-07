#!/usr/bin/env python3
"""SMTP STARTTLS mock for the plaintext command injection check (CVE-2011-0411).

vuln:    after STARTTLS the cleartext bytes already buffered (pipelined NOOP) are
         kept and executed inside the TLS session.
patched: the buffer is discarded when the handshake completes.
"""
import os
import socket
import ssl
import threading

VULN = os.environ.get("SMTP_STARTTLS_MODE", "patched") == "vuln"
PORT = int(os.environ.get("SMTP_PORT", "25"))
CERT, KEY = "/certs/server.crt", "/certs/server.key"


def handle(conn):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    conn.settimeout(15)
    conn.sendall(b"220 mail.noctis-mock ESMTP ready\r\n")
    buf = b""
    tls = False
    try:
        while True:
            while b"\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            line, buf = buf.split(b"\n", 1)
            upper = line.decode("utf-8", "replace").strip().upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                caps = b"250-mail.noctis-mock Hello\r\n250-SIZE 10240000\r\n"
                if not tls:
                    caps += b"250-STARTTLS\r\n"
                conn.sendall(caps + b"250 8BITMIME\r\n")
            elif upper == "STARTTLS" and not tls:
                conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                conn = ctx.wrap_socket(conn, server_side=True)
                tls = True
                if not VULN:
                    buf = b""
            elif upper == "NOOP":
                conn.sendall(b"250 2.0.0 Ok\r\n")
            elif upper == "QUIT":
                conn.sendall(b"221 2.0.0 Bye\r\n")
                return
            else:
                conn.sendall(b"502 5.5.2 Command not implemented\r\n")
    except (OSError, ssl.SSLError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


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
