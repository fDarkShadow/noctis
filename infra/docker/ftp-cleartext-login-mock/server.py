#!/usr/bin/env python3
"""FTP cleartext login mock (no CVE).

FCL_MODE
  vuln      USER is answered 331 on the cleartext connection
  patched   USER is refused with 530 (AUTH TLS required)
"""
import os
import socket
import threading

MODE = os.environ.get("FCL_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))


def read_line(conn):
    buf = b""
    while b"\n" not in buf:
        d = conn.recv(256)
        if not d:
            return None
        buf += d
    return buf.split(b"\n")[0].strip().decode("latin1")


def handle(conn):
    try:
        conn.settimeout(10)
        conn.sendall(b"220 FTP server ready.\r\n")
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.partition(" ")[0].upper()
            if cmd == "USER":
                conn.sendall(b"331 Password required.\r\n" if MODE == "vuln" else b"530 Login with USER first requires AUTH TLS.\r\n")
            elif cmd == "AUTH":
                conn.sendall(b"500 AUTH not supported in this mock.\r\n")
            elif cmd == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                return
            else:
                conn.sendall(b"500 Unknown command.\r\n")
    except Exception:
        pass
    finally:
        conn.close()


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
