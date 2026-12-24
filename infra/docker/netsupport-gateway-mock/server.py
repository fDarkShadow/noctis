#!/usr/bin/env python3
"""NetSupport Gateway mock — CVE-2025-34179 (SQL injection in the request path, fixed in 14.12.0001).

The path holds tabs and quotes, so the request line is read raw. NETSUPPORT_MODE: vuln (gateway on
HTTP, also over TLS on 443), patched (404 for an unknown path), catchall (hosts file for any path),
other (hosts file through the injection but another Server header).
"""
import os
from socketserver import StreamRequestHandler, ThreadingTCPServer

from mocklib import serve

MODE = os.environ.get("NETSUPPORT_MODE", "patched")
HOSTS = (b"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n"
         b"# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n")


class Server(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


HTTPServer = Server  # mocklib.serve(Handler, HTTPServer)


class Handler(StreamRequestHandler):
    def _send(self, status, body):
        name = "Apache" if MODE == "other" else "NetSupport Gateway/1.1 (Windows NT)"
        self.wfile.write(("HTTP/1.1 %s\r\nServer: %s\r\nContent-Type: application/octet-stream\r\n"
                          "Content-Length: %d\r\nConnection: close\r\n\r\n" % (status, name, len(body))).encode()
                         + body)

    def handle(self):
        line = self.rfile.readline(4096).decode("latin-1").rstrip("\r\n")
        while self.rfile.readline(4096) not in (b"", b"\r\n", b"\n"):
            pass
        if not line.startswith("GET /"):
            return
        path = line[len("GET /"):].rsplit(" ", 1)[0]
        injected = path.startswith("a';\tSELECT\t\"") and "drivers/etc/hosts\"\tas\tFileName;--" in path
        if MODE == "catchall" or (injected and MODE in ("vuln", "other")):
            self._send("200 OK", HOSTS)
        else:
            self._send("404 Not Found", b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
