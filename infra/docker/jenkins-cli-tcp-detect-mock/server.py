#!/usr/bin/env python3
"""Jenkins CLI / remoting TCP mock (no CVE). Listens on JENKINSCLI_PORT (default 50000).

JENKINSCLI_MODE:
  vuln     answers the Protocol:CLI-connect frame with the remoting preamble
  vuln_v2  answers only the Protocol:CLI2-connect frame
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
  echo     echoes the request back (no marker)
"""
import os
import socket
import threading

MODE = os.environ.get("JENKINSCLI_MODE", "patched")
PORT = int(os.environ.get("JENKINSCLI_PORT", "50000"))
PREAMBLE = b"<===[JENKINS REMOTING CAPACITY]===>rO0ABXIAGmhdWQ=="


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        body = data[2:]
        if MODE == "vuln" and body == b"Protocol:CLI-connect":
            c.sendall(PREAMBLE)
        elif MODE == "vuln_v2" and body == b"Protocol:CLI2-connect":
            c.sendall(PREAMBLE)
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
        elif MODE == "echo" and data:
            c.sendall(data)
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
