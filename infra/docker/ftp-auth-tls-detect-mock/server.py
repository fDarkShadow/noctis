#!/usr/bin/env python3
"""FTP AUTH TLS mock (TCP 21, no CVE).

FTP_MODE
  vuln      greets "220 ..."; unknown command -> 500; "AUTH TLS" -> "234 AUTH TLS successful"
  patched   same greeting; unknown command -> 500; "AUTH TLS" -> "534 Policy requires cleartext"
  catchall  greets "220 ..." but answers "234" to every command (the bogus-command guard must suppress it)
  other     another service: greets with a "+OK" POP3-style line
  silent    accepts the connection and sends nothing
FTP_PORT  listening port (default 21)
FTP_BANNER  greeting of the vuln / patched / catchall modes (optional)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("FTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE in ("vuln", "patched", "catchall"):
            banner = os.environ.get("FTP_BANNER") or "220 Mock FTP server ready"
            conn.sendall(banner.encode() + b"\r\n")
            f = conn.makefile("rb")
            for raw in f:
                cmd = raw.strip().upper()
                if MODE == "catchall":
                    conn.sendall(b"234 OK\r\n")
                elif cmd == b"AUTH TLS":
                    if MODE == "vuln":
                        conn.sendall(b"234 AUTH TLS successful\r\n")
                    else:
                        conn.sendall(b"534 Policy requires cleartext\r\n")
                else:
                    conn.sendall(b"500 Unknown command\r\n")
        elif MODE == "other":
            conn.sendall(b"+OK POP3 ready\r\n")
            conn.recv(4096)
            conn.sendall(b"-ERR unknown command\r\n")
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
