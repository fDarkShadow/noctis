#!/usr/bin/env python3
"""LightFTP mock: greeting, anonymous login, PASV and ABOR.

FTP_MODE  vuln     ABOR with no transfer closes the passive listener (up to 2.3)
          patched  ABOR leaves it open (2.3.1 and later)
          other    the vuln behaviour behind another product's greeting
          firewall vuln greeting, but no passive port ever accepts

Passive ports are fixed (41144 then 41145) so the inventory can publish them.
"""
import os
import socket
import threading

MODE = os.environ.get("FTP_MODE", "patched")
PASSIVE = (41144, 41145)
BANNER = "220 Other FTP server ready" if MODE == "other" else "220 LightFTP server ready"


def listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    return s


def handle(conn):
    conn.settimeout(20)
    f = conn.makefile("rb")
    data = None
    count = 0

    def send(line):
        conn.sendall((line + "\r\n").encode())

    try:
        send(BANNER)
        while True:
            raw = f.readline(4096)
            if not raw:
                break
            cmd = raw.decode("latin-1").strip().split(" ")[0].upper()
            if cmd == "USER":
                send("331 User anonymous OK. Password required")
            elif cmd == "PASS":
                send("230 User logged in, proceed.")
            elif cmd == "PASV":
                if data:
                    data.close()
                    data = None
                port = PASSIVE[count % len(PASSIVE)]
                count += 1
                if MODE != "firewall":
                    data = listen(port)
                send("227 Entering Passive Mode (127,0,0,1,%d,%d)." % (port // 256, port % 256))
            elif cmd == "ABOR":
                if data and MODE != "patched":
                    data.close()
                    data = None
                send("226 Transfer complete. Closing data connection.")
            elif cmd == "QUIT":
                send("221 Goodbye!")
                break
            else:
                send("500 Syntax error, command unrecognized.")
    except OSError:
        pass
    finally:
        if data:
            data.close()
        conn.close()


def main():
    srv = listen(int(os.environ.get("FTP_PORT", "21")))
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
