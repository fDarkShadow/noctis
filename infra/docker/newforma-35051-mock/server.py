#!/usr/bin/env python3
"""Newforma Project Center Server mock: .NET Remoting on one port, TCP or HTTP channel (CVE-2025-35051)."""
import os
import socketserver
import struct

# tcp (deserializes the request) | http (publishes a WSDL) | unpublished (TCP server without that URI)
# | patched (connection closed without a reply) | echo (returns what it receives)
MODE = os.environ.get("NPCS_MODE", "patched")
PORT = int(os.environ.get("MOCK_PORT", "9003"))


def nrtp_reply(exception, message):
    body = b"\x00\x01\x00\x00\x00" + exception.encode() + b"\x00" + message.encode()
    return b".NET\x01\x00\x02\x00\x00\x00" + struct.pack("<i", len(body)) + b"\x00\x00" + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            data = self.request.recv(4096)
        except OSError:
            return
        if MODE == "echo":
            self.request.sendall(data)
        elif MODE == "http" and data.startswith(b"GET "):
            path = data.split(b" ")[1]
            if path == b"/ProjectCenter.rem?wsdl":
                status, body = "200 OK", ('<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" '
                                          'targetNamespace="http://schemas.microsoft.com/clr/nsassem/x"/>')
            else:
                status, body = "500 Internal Server Error", "System.Runtime.Remoting.RemotingException"
            self.request.sendall(("HTTP/1.1 %s\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n"
                                  "Connection: close\r\n\r\n%s" % (status, len(body), body)).encode())
        elif MODE == "tcp" and data.startswith(b".NET") and b"/ProjectCenter.rem" in data:
            self.request.sendall(nrtp_reply("System.Runtime.Serialization.SerializationException",
                                            "End of Stream encountered before parsing was completed."))
        elif MODE == "unpublished" and data.startswith(b".NET"):
            self.request.sendall(nrtp_reply("System.Runtime.Remoting.RemotingException",
                                            "Requested Service not found"))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
