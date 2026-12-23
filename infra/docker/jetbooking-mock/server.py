#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JETBOOKING_MODE", "patched")
VERSION = os.environ.get("JETBOOKING_VERSION", "4.0.4.1" if MODE == "vuln" else "4.0.4.2")
PAGE = os.environ.get("JETBOOKING_PAGE", "/")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != PAGE:
            return self._send(404, "Not found")
        plugin = "other-booking" if MODE == "other" else "jet-booking"
        self._send(200, (
            "<html><head><meta name='generator' content='WordPress 6.8' />\n"
            "<script src='/wp-content/plugins/%s/assets/lib/moment/js/moment.js?ver=2.4.0'></script>\n"
            "<link rel='stylesheet' href='/wp-content/plugins/%s/assets/css/frontend.css?ver=6.8'>\n"
            "<script src='/wp-content/plugins/%s/assets/js/actions.js?ver=%s'></script>\n"
            "</head><body>Rooms</body></html>") % (plugin, plugin, plugin, VERSION))

if __name__ == "__main__":
    serve(Handler, HTTPServer)
