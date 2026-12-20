#!/usr/bin/env python3
"""Generic ClamAV clamd (TCP 3310) mock for remote-banner (version-by-banner) feeds.

Raw TCP, no HTTP. Answers the clamd commands VERSION / nVERSION / zVERSION with $CLAMD_BANNER as the
reply line (as clamd does: "ClamAV 0.103.8/26953/Fri Dec 15 08:30:02 2023"), PING with PONG, and any other
command with an error. CLAMD_BANNER empty or unset = a daemon that never answers VERSION (the connection is closed).

CLAMD_BANNER  full VERSION reply, e.g. "ClamAV 0.99.2/23800/Mon Sep 25 08:28:43 2017"
CLAMD_PORT    listening port (default 3310)
CLAMD_MODE    vuln | patched — only selects the default reply when CLAMD_BANNER is unset
"""
import os
import socket
import threading

MODE = os.environ.get("CLAMD_MODE", "patched")
PORT = int(os.environ.get("CLAMD_PORT", "3310"))
DEFAULT = {
    "vuln": "ClamAV 0.99.2/23800/Mon Sep 25 08:28:43 2017",
    "patched": "ClamAV 99.9.9/99999/Mon Jan  1 00:00:00 2099",
}
BANNER = os.environ["CLAMD_BANNER"] if "CLAMD_BANNER" in os.environ else DEFAULT.get(MODE, DEFAULT["patched"])


def handle(conn):
    try:
        conn.settimeout(10)
        data = conn.recv(256)
        cmd = data.strip(b"\x00\r\n ").lstrip(b"nz").upper() if data else b""
        if cmd == b"VERSION" and BANNER:
            conn.sendall((BANNER + "\n").encode("latin-1"))
        elif cmd == b"PING":
            conn.sendall(b"PONG\n")
        elif data and BANNER:
            conn.sendall(b"UNKNOWN COMMAND\n")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
