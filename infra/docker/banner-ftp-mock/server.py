#!/usr/bin/env python3
"""Generic FTP greeting mock for remote-banner (version-by-greeting) feeds.

Raw FTP on TCP/21 (no HTTP): sends $FTP_BANNER as the greeting and answers
USER / QUIT / anything else with a refusal. Nothing else is modelled — the
feeds only read the greeting.

FTP_BANNER  full greeting; "\n" separates the lines of a multi-line greeting
            ("220- ..." continuation lines), CRLF is added by the mock.
FTP_MODE    vuln | patched — only selects the default greeting.
"""
import os
import socket
import threading

MODE = os.environ.get("FTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
DEFAULT = {
    "vuln": "220 Noctis banner mock FTP ready (vulnerable build 1.0)",
    "patched": "220 Noctis banner mock FTP ready (fixed build 9.9)",
}
BANNER = os.environ.get("FTP_BANNER") or DEFAULT.get(MODE, DEFAULT["patched"])


def handle(conn):
    conn.settimeout(10)
    f = conn.makefile("rb")
    try:
        for line in BANNER.replace("\\n", "\n").split("\n"):
            conn.sendall((line + "\r\n").encode("latin-1"))
        while True:
            raw = f.readline(4096)
            if not raw:
                break
            cmd = raw.decode("latin-1").strip().split(" ")[0].upper()
            if cmd == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                break
            if cmd == "USER":
                conn.sendall(b"530 Login incorrect.\r\n")
            else:
                conn.sendall(b"500 Command not understood.\r\n")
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
