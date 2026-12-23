#!/usr/bin/env python3
"""rsync daemon mock for the PROXY protocol trust flaw.

RSYNC_MODE: vuln     "proxy protocol = true", header accepted from any peer (3.4.x)
            patched  "proxy protocol = true", peer not trusted: connection closed (3.5.0)
            plain    no proxy protocol: a header is a protocol error
            catchall lists its modules whatever it is sent
"""
import os
import socket
import threading

MODE = os.environ.get("RSYNC_MODE", "patched")
PORT = int(os.environ.get("RSYNC_PORT", "873"))
GREETING = b"@RSYNCD: 32.0 md5 md4\n"
LISTING = b"public         \ttest module\n@RSYNCD: EXIT\n"


def handle(conn):
    try:
        conn.settimeout(5)
        data = b""
        while b"#list\n" not in data:
            chunk = conn.recv(1024)
            if not chunk:
                break
            data += chunk
        header = data.startswith(b"PROXY ")
        if MODE == "catchall":
            conn.sendall(GREETING + LISTING)
        elif MODE == "vuln" and header:
            conn.sendall(GREETING + LISTING)
        elif MODE == "plain":
            conn.sendall(GREETING + (b"@ERROR: protocol startup error\n" if header else LISTING))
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
        conn, _ = s.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
