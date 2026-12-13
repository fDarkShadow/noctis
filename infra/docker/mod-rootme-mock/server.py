#!/usr/bin/env python3
"""Apache httpd with the mod_rootme backdoor — raw TCP mock (HTTP port + TLS port).

ROOTME_MODE
  vuln      "GET root" + blank line opens a root shell: "rootme-0.3 ready", then "id" -> uid=0(root).
  patched   a plain HTTP server: every request gets a 404 and the connection is closed.
  blanket   honeypot: answers every line with the rootme banner and a root uid (the control
            request, "id" without the trigger, must catch it).
ROOTME_PORT / ROOTME_TLS_PORT: listening ports (80 / 443 by default).
"""
import os
import socket
import ssl
import threading

MODE = os.environ.get("ROOTME_MODE", "patched")
PORT = int(os.environ.get("ROOTME_PORT", "80"))
TLS_PORT = int(os.environ.get("ROOTME_TLS_PORT", "443"))
CERT = os.environ.get("ROOTME_CERT", "/certs/server.crt")
KEY = os.environ.get("ROOTME_KEY", "/certs/server.key")
BANNER = b"rootme-0.3 ready\n"
UID = b"uid=0(root) gid=0(root) groups=0(root)\n"
NOT_FOUND = (b"HTTP/1.0 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 9\r\n\r\nNot Found")


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        if b == b"\n":
            return buf.decode("latin-1").rstrip("\r")
        buf.extend(b)


def handle(conn):
    try:
        conn.settimeout(15)
        if MODE == "blanket":
            while True:
                line = read_line(conn)
                if line is None:
                    return
                conn.sendall(BANNER + UID)
        first = read_line(conn)
        if first is None:
            return
        if MODE == "vuln" and first.startswith("GET root"):
            # request headers until the blank line, then the shell banner
            while True:
                line = read_line(conn)
                if line is None:
                    return
                if line == "":
                    break
            conn.sendall(BANNER)
            while True:
                cmd = read_line(conn)
                if cmd is None or cmd.strip() == "exit":
                    return
                if cmd.strip() == "id":
                    conn.sendall(UID)
        else:
            conn.sendall(NOT_FOUND)
    except OSError:
        pass
    finally:
        conn.close()


def listen(port, ctx=None):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        if ctx is not None:
            try:
                c = ctx.wrap_socket(c, server_side=True)
            except (ssl.SSLError, OSError):
                c.close()
                continue
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    threading.Thread(target=listen, args=(TLS_PORT, ctx), daemon=True).start()
    listen(PORT)


if __name__ == "__main__":
    main()
