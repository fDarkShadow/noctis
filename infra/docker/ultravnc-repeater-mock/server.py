#!/usr/bin/env python3
"""UltraVNC repeater web admin mock (CVE-2026-7840): the 333 error page echoes
the URI. vuln keeps non-ASCII bytes, patched turns them into "?". MODE other is a
different Webio product that also echoes the raw byte, with a 404."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REPEATER_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        uri = self.path.lstrip("/")
        if MODE == "patched":
            uri = "".join(c if 32 <= ord(c) < 127 else "?" for c in uri)
        line = "404 File not found" if MODE == "other" else "333 Only buildin pages allowed"
        body = "<html><head><title>Error</title></head>\r\n<body>\r\nFile: %s<br>\r\n</body></html>\r\n" % uri
        head = "HTTP/1.1 %s\r\nServer: Webio Embedded server v1.0\r\nConnection: close\r\n\r\n" % line
        self.wfile.write((head + body).encode("latin-1"))
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, HTTPServer)
