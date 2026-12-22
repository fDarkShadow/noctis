#!/usr/bin/env python3
"""FTP control-channel mock for the "FTP server behaves abnormally" feeds.

Consumers: general/ftp-bad-command-sequence, general/ftp-no-command-answers,
general/ftp-fake-server-accepts-any-command.

FTPS_MODE=normal    well-behaved server: 220 greeting, PASS before USER -> 503,
                    USER -> 331, QUIT -> 221 and the connection is closed,
                    HELP -> 214.
FTPS_MODE=badpass   logs in on a PASS sent before any USER (230).
FTPS_MODE=quit2     answers QUIT with 221 but keeps the session open, so a second
                    QUIT gets a second 221.
FTPS_MODE=mute      sends the 220 greeting and then never answers a command.
FTPS_MODE=denied    greeting is 421 (service not available).
FTPS_MODE=acceptall fake server: USER -> 331, PASS -> 230 and every other command
                    (including unknown ones) -> 200.
FTPS_PORT           listening port (default 21).
"""
import os
import socket
import threading

MODE = os.environ.get("FTPS_MODE", "normal")
PORT = int(os.environ.get("FTPS_PORT", "21"))


def handle(c):
    try:
        c.settimeout(15)
        f = c.makefile("rb")
        if MODE == "denied":
            c.sendall(b"421 Service not available\r\n")
            return
        c.sendall(b"220 FTP server ready\r\n")
        user = False
        while True:
            line = f.readline()
            if not line:
                return
            if MODE == "mute":
                continue
            cmd = line.decode("latin-1").strip().split(" ")[0].upper()
            if cmd == "USER":
                user = True
                c.sendall(b"331 Password required\r\n")
            elif cmd == "PASS":
                if user or MODE == "badpass":
                    c.sendall(b"230 User logged in\r\n")
                else:
                    c.sendall(b"503 Login with USER first\r\n")
            elif cmd == "QUIT":
                c.sendall(b"221 Goodbye\r\n")
                if MODE != "quit2":
                    return
            elif cmd == "HELP":
                c.sendall(b"214 The following commands are recognized: USER PASS QUIT HELP\r\n")
            elif MODE == "acceptall":
                c.sendall(b"200 OK\r\n")
            else:
                c.sendall(b"500 Unknown command\r\n")
    except OSError:
        pass
    finally:
        c.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
