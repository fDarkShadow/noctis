#!/usr/bin/env python3
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPIPAM_INSTALL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if not path.startswith("/install/"):
            self._send(404, "Not found")
            return
        base = path.replace("install/", "")
        if MODE != "vuln":
            base = base.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        title = "Device manager" if MODE == "other" else "phpIPAM installation error"
        if MODE == "other":
            base = path
        self._send(200, "<html><head><title>" + title + "</title></head><body>\n"
                   "<div class=\"well\">\n\tDetected BASE: " + base + "\t\t</div>\n</body></html>\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
