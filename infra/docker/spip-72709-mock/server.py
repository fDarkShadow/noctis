#!/usr/bin/env python3
"""SPIP version mock for CVE-2026-72709 and CVE-2026-72710.

SPIP_MODE: vuln (4.4.16 in Composed-By), meta (4.4.16 in the generator tag only), patched (4.4.18),
other (another product quoting an old SPIP version in its text).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SPIP_MODE", "patched")
VERSION = "4.4.18" if MODE == "patched" else "4.4.16"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        headers, meta = [], ""
        if MODE == "other":
            body = "<html><body>We moved away from SPIP 4.4.16 last year.</body></html>"
        elif urlsplit(self.path).path != "/spip.php":
            return self.send_error(404)
        else:
            if MODE == "meta":
                meta = '<meta name="generator" content="SPIP %s" />' % VERSION
            else:
                headers = [("Composed-By", "SPIP %s @ www.spip.net + http://spip.example/local/config.txt" % VERSION)]
            body = "<html><head>%s</head><body>Site</body></html>" % meta
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
