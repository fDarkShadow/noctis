#!/usr/bin/env python3
"""Zabbix agent/server (TCP 10050/10051) detection mock.

ZABBIX_MODE:
  vuln     / answers the legacy request and the active-checks request with a ZBXD-framed reply
  newer    / ignores the legacy request, answers only the active-checks request (newer Zabbix)
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text reply
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("ZABBIX_MODE", "patched")
PORT = int(os.environ.get("ZABBIX_PORT", "10050"))


def frame(body):
    return b"ZBXD\x01" + struct.pack("<Q", len(body)) + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln" and data.startswith(b"ZBX_GET_HISTORY_LAST_ID"):
            c.sendall(frame(b"ZBX_NOTSUPPORTED"))
        elif MODE in ("vuln", "newer") and data.startswith(b'{"request":"active checks"'):
            c.sendall(frame(b'{"response":"failed","info":"host [noctis] not found"}'))
        elif MODE == "other" and data:
            c.sendall(b"ERROR: unknown command\n")
    except OSError:
        pass
    finally:
        c.close()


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
