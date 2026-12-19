#!/usr/bin/env python3
"""XMPP STARTTLS mock (TCP 5222, no CVE).

XMPP_MODE
  vuln     c2s server: answers a jabber:client stream header with stream features, "<starttls .../>" with "<proceed/>"
  patched  same stream, no STARTTLS feature: "<starttls .../>" is answered with "<failure/>"
  s2s      server-to-server only: a jabber:client stream gets a stream:error (invalid-namespace),
           a jabber:server stream gets features and "<proceed/>" on STARTTLS
  always   another service: answers every packet with "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
  other    greets nothing, answers every packet with an HTTP 400 line
  silent   accepts the connection and sends nothing
XMPP_PORT  listening port (default 5222)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("XMPP_MODE", "patched")
PORT = int(os.environ.get("XMPP_PORT", "5222"))
TLS = b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
HDR = b"<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='%s' version='1.0' id='noctis1' from='mock.example.org'>"


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "silent":
            time.sleep(8)
            return
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "always":
                conn.sendall(TLS)
            elif MODE == "other":
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            elif data.startswith(b"<stream:stream"):
                ns = b"jabber:server" if b"jabber:server" in data else b"jabber:client"
                if MODE == "s2s" and ns == b"jabber:client":
                    conn.sendall(HDR % ns + b"<stream:error><invalid-namespace xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>")
                    return
                feat = b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"
                if MODE == "patched":
                    feat = b"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>"
                conn.sendall(HDR % ns + feat)
            elif data.startswith(b"<starttls"):
                if MODE in ("vuln", "s2s"):
                    conn.sendall(TLS)
                else:
                    conn.sendall(b"<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
                return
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
