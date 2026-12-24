#!/usr/bin/env python3
"""TCP service of the Dataphone A920 payment application (port 8888).

vuln: any client gets the protocol's header error for input it cannot parse.
patched: the connection is closed without a reply. other: an ordinary web server.
"""
import os
import socketserver

MODE = os.environ.get("PAYTEF_MODE", "patched")

ERROR = ("#DMV01#" + " " * 40 + "Mensaje invalido - Campo 'cabecera' invalido" + " " * 8 + "00000000").encode()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        if not self.request.recv(4096):
            return
        if MODE == "vuln":
            self.request.sendall(ERROR)
        elif MODE == "other":
            self.request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("PAYTEF_PORT", "8888"))), Handler).serve_forever()
