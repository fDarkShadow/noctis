#!/usr/bin/env python3
"""UDP and TCP SIP mock for remote-banner (version-by-Server-header) feeds, no deps.

Answers an OPTIONS request with "200 OK" and a Server header taken from the
environment; anything that is not OPTIONS is ignored. Nothing else is modelled —
the feeds only read the Server header of the reply.

SIP_SERVER  value of the Server header, e.g. "Asterisk PBX 16.2.1" (default: "Noctis SIP mock 1.0")
SIP_PORT    UDP port (default 5060)
"""
import os
import re
import socket
import socketserver
import threading

SERVER = os.environ.get("SIP_SERVER", "Noctis SIP mock 1.0").encode("latin-1")
PORT = int(os.environ.get("SIP_PORT", "5060"))


def hdr(req, name):
    m = re.search(rb"^" + name + rb":[ \t]*(.*?)\r?$", req, re.M | re.I)
    return m.group(1) if m else b""


def reply(data):
    out = [b"SIP/2.0 200 OK", b"Via: " + hdr(data, b"Via"), b"From: " + hdr(data, b"From"),
           b"To: " + hdr(data, b"To") + b";tag=as6151ad25", b"Call-ID: " + hdr(data, b"Call-ID"),
           b"CSeq: " + hdr(data, b"CSeq"), b"Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER",
           b"Server: " + SERVER, b"Content-Length: 0"]
    return b"\r\n".join(out) + b"\r\n\r\n"


class TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            data = self.request.recv(65535)
            if data.startswith(b"OPTIONS "):
                self.request.sendall(reply(data))
        except OSError:
            pass


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.daemon_threads = True
    tcp = socketserver.ThreadingTCPServer(("0.0.0.0", PORT), TcpHandler)
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    while True:
        data, addr = s.recvfrom(65535)
        if data.startswith(b"OPTIONS "):
            s.sendto(reply(data), addr)


if __name__ == "__main__":
    main()
