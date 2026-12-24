#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | patched | other (same folder, another theme)
MODE = os.environ.get("LOT2342_MODE", "patched")

THEMES = {
    "zota": ("Zota", "ThemBay", "1.3.14", "1.3.15"),
    "fana": ("Fana", "ThemBay", "1.1.35", "1.1.36"),
    "diza": ("Diza", "ThemBay", "1.3.15", "1.3.16"),
    "nika": ("Nika", "ThemBay", "1.2.14", "1.2.15"),
    "cookiteer": ("Cookiteer", "androThemes", "1.4.8", "1.4.9"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        m = re.fullmatch(r"/wp-content/themes/([a-z]+)/style\.css", self.path)
        if not m or m[1] not in THEMES:
            return self._send(404, "Not found")
        name, author, vuln, fixed = THEMES[m[1]]
        version = fixed if MODE == "patched" else vuln
        domain = m[1]
        if MODE == "other":
            name, author, domain = "Some Other Theme", "Someone", "other"
        self._send(200, f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\nText Domain: {domain}\n*/\n", "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
