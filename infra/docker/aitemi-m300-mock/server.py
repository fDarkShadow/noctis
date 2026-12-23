#!/usr/bin/env python3
"""Aitemi M300 repeater web interface (CVE-2026-58457).

M300_MODE=vuln: the M300 pages. patched: another firmware's interface (no fixed firmware exists, so
"patched" is a device without this interface). other: a repeater page that shares langen.js only."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("M300_MODE", "patched")
PAGES = {
    "vuln": '<html><script src="js/langen.js"></script><h1><script>dw(TT_SetWifiExt)</script></h1></html>',
    "patched": "<html><title>Wireless Extender</title><h1>Sign in</h1></html>",
    "other": '<html><script src="js/langen.js"></script><h1><script>dw(TT_Login)</script></h1></html>',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path.split("?", 1)[0] == "/index.html"
        data = (PAGES[MODE] if ok else "Not found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
