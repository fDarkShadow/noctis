#!/usr/bin/env python3
"""Tiandy IP camera proprietary protocol mock (TCP 3001, CVE-2017-15236).

vuln:    a CFGFILE DOWNLOAD request is answered with the config files.
patched: the connection is closed without a reply.
reflect: decoy that echoes the request back (contains the file names, not the
         kTiandy marker nor the [log] section).
Env: TIANDY_MODE vuln|patched|reflect, TIANDY_PORT (default 3001).
Consumer: tiandy-ipcam/CVE-2017-15236.
"""
import os
import socket
import threading

MODE = os.environ.get("TIANDY_MODE", "patched")
PORT = int(os.environ.get("TIANDY_PORT", "3001"))
FILES = (b"kTiandy config_server.ini\n[server]\nadmin_password=NoctisSecret1\n"
         b"[log]\nlevel=3\n--\nextendword.txt\nword1\n--\nconfig_ptz.dat\n--\n"
         b"config_right.dat\n--\nconfig_dg.dat\n--\nconfig_burn.dat\ncom3]   ")


def handle(conn):
    try:
        conn.settimeout(3)
        data = b""
        while b"\n\n\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if MODE == "reflect":
            conn.sendall(data)
        elif MODE == "vuln" and b"CFGFILE\tDOWNLOAD" in data:
            conn.sendall(b"\x00" * 7 + bytes([0]) + FILES)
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
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
