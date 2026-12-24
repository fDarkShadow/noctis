#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("CHERRY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CHERRY_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        base = "/wp-content/themes/CherryFramework/"
        if VARIANT == "other":
            self._send(404, "Not found")
        elif u.path == base + "style.css":
            version = "3.1.3" if VULN else "3.1.5"
            self._send(200, "/*\n\tTheme Name: cherry\n\tVersion: %s\n*/\n" % version, "text/css")
        elif VARIANT == "echo":
            self._send(200, "You asked for " + u.query)
        elif u.path == base + "admin/data_management/download_backup.php":
            name = parse_qs(u.query).get("theme_folder", [""])[0]
            if VARIANT == "inactive":
                self._send(500, "There has been a critical error on this website.", "text/html")
            elif VULN:
                self._send(200, "Unfortunately theme %s backup file not found. Please try to create backup once again." % name, "text/html")
            else:
                self._send(200, "Error", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
