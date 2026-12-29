#!/usr/bin/env python3
"""Pi-hole web interface "page not found" page (CVE-2025-53533).

PIHOLE_MODE vuln    : the request path is written into the body class attribute (web <= 6.2.1)
            webroot : as vuln with the web home set to "/" (single dash)
            patched : fixed class (web 6.3)
            escaped : the path is written back HTML-escaped
            other   : reflects like vuln, but the page is not Pi-hole (product gate control)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PIHOLE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0]).replace("/", "-")
        if MODE == "patched":
            path = "error404"
        elif MODE == "escaped":
            path = html.escape(path)
        if MODE == "webroot":
            path = path.lstrip("-")
        title = "Other appliance" if MODE == "other" else "Pi-hole mock"
        body = (
            "<!doctype html>\n<html><head><title>%s</title></head>\n"
            '<body class="hold-transition layout-boxed login-page page-%s">\n'
            "<h3>Oops! Page not found.</h3></body></html>\n" % (title, path)
        ).encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
