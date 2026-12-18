#!/usr/bin/env python3
"""NetWare Core Protocol (NCP over IP, TCP 524) detection mock (no CVE).

NCPD_MODE:
  vuln     answers the Demand Transport "create service connection" frame with a tNcP reply (type 0x3333)
  badtype  tNcP reply with another reply type (must not be reported)
  echo     sends the request back unchanged (honeypot; the DmdT signature is not tNcP)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading

MODE = os.environ.get("NCPD_MODE", "patched")
PORT = int(os.environ.get("NCPD_PORT", "524"))


def ncp_reply(rtype=b"\x33\x33"):
    # tNcP signature, length 16, reply type, sequence 0, connection low 0xff, task 1, connection high 0xff, completion 0, status 0
    return b"tNcP" + (16).to_bytes(4, "big") + rtype + b"\x00\xff\x01\xff\x00\x00"[:6]


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data.startswith(b"DmdT"):
            return
        if MODE == "vuln":
            c.sendall(ncp_reply())
        elif MODE == "badtype":
            c.sendall(ncp_reply(b"\x22\x22"))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello tNcP\r\n")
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
