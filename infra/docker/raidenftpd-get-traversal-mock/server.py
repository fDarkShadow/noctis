#!/usr/bin/env python3
"""RaidenFTPD GET command directory traversal mock (no CVE).

RGT_MODE
  vuln      GET ....\\....\\autoexec.bat is answered "150 Sending"; absent files get 550
  patched   the traversal is refused (550)
  catchall  every GET is answered "150 Sending" (the absent-file control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("RGT_MODE", "patched")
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
        conn.sendall(b"220 RaidenFTPD 2.0 build 951 ready.\r\n")
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                conn.sendall(b"331 Password required.\r\n")
            elif cmd == "PASS":
                conn.sendall(b"230 User logged in.\r\n")
            elif cmd == "GET":
                ok = MODE == "catchall" or (MODE == "vuln" and arg.lower() == "....\\....\\autoexec.bat")
                conn.sendall(b"150 Sending " + arg.encode("latin1") + b"\r\n" if ok else b"550 File not found.\r\n")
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
