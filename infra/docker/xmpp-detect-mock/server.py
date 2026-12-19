#!/usr/bin/env python3
"""XMPP (TCP 5222 / 5269) mock.

XMPP_MODE:
  vuln     answers a <stream:stream> header with a stream header for the same namespace (and a stream id)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text reply
  echo     reflects whatever it receives (echo service): must not be reported
  s2s      answers only a jabber:server header (server-to-server port); a jabber:client header is not answered
  c2s      like vuln, but only on jabber:client; a jabber:server header gets a stream error that still names jabber:client
"""
import os
import re
import socket
import threading

MODE = os.environ.get("XMPP_MODE", "patched")
PORT = int(os.environ.get("XMPP_PORT", "5222"))


def stream_header(ns):
    return ("<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' "
            "xmlns='%s' id='3f5a9c1e' from='noctis.example' version='1.0'>" % ns).encode()


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024)
        if not data:
            return
        m = re.search(rb"xmlns='(jabber:(?:client|server))'", data)
        if MODE == "vuln" and m:
            c.sendall(stream_header(m.group(1).decode()))
        elif MODE == "s2s" and m and m.group(1) == b"jabber:server":
            c.sendall(stream_header("jabber:server"))
        elif MODE == "c2s" and m:
            c.sendall(stream_header("jabber:client"))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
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
