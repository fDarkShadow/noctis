#!/usr/bin/env python3
"""Zabbix Server trapper mock — CVE-2009-4498 ("Command" request).

Request: Command 0xAD node 0xAD hostid 0xAD cmd LF.
ZBX4498_MODE  vuln       -> executes only `echo NOCTIS$((a+b))` (computed here)
              vuln_node  -> first answers "-1<AD>NODE 3" until node 3 is given
              patched    -> "ZBX_NOTSUPPORTED"
              echo       -> reflects the request (no execution): must not match
ZBX_PORT      listening port (default 10051).
"""
import os
import re
import socket
import threading

MODE = os.environ.get("ZBX4498_MODE", "patched")
PORT = int(os.environ.get("ZBX_PORT", "10051"))
SEP = b"\xad"
ECHO = re.compile(rb"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")


def answer(line):
    parts = line.rstrip(b"\r\n").split(SEP)
    if MODE == "echo":
        return line
    if MODE == "patched" or len(parts) < 4 or parts[0] != b"Command":
        return b"ZBX_NOTSUPPORTED\n"
    if MODE == "vuln_node" and parts[1] != b"3":
        return b"-1" + SEP + b"NODE 3\n"
    m = ECHO.match(parts[3])
    if not m:
        return b"\n"
    return b"1" + SEP + b"NOCTIS" + str(int(m.group(1)) + int(m.group(2))).encode() + b"\n"


def session(conn):
    try:
        buf = b""
        while b"\n" not in buf:
            d = conn.recv(4096)
            if not d:
                return
            buf += d
        conn.sendall(answer(buf.split(b"\n", 1)[0] + b"\n"))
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
        threading.Thread(target=session, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
