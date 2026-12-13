#!/usr/bin/env python3
"""WinSATAN backdoor FTP service mock (TCP 999, hardcoded login uyhw6377w / bhw32qw).

SATAN_MODE
  vuln     only USER uyhw6377w + PASS bhw32qw is accepted (230); any other login gets 530
  patched  every login gets 530
  anyuser  not this bug: every login gets 230 (the feed's random-credential control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("SATAN_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "999"))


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
        user = ""
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                conn.sendall(b"331 Password required.\r\n")
            elif cmd == "PASS":
                good = MODE == "anyuser" or (MODE == "vuln" and user == "uyhw6377w" and arg == "bhw32qw")
                conn.sendall(b"230 User logged in.\r\n" if good else b"530 Login incorrect.\r\n")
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
