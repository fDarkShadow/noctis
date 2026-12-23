#!/usr/bin/env python3
"""WordPress theme style.css mock: TechOne (CVE-2026-62094), Biolife (CVE-2026-62096),
Boutique (CVE-2026-62099), KuteShop (CVE-2026-62115), Ambient (CVE-2026-66566).

LOT199_MODE: vuln (last affected releases) | patched (releases above the affected ranges).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT199_MODE", "patched") == "vuln"
# folder: (theme name, author, affected release, release above the range)
THEMES = {
    "techone": ("TechOne", "Kutethemes", "3.0.3", "3.0.4"),
    "biolife": ("Biolife", "Kutethemes", "3.2.3", "3.2.4"),
    "kute-boutique": ("Kute Boutique", "Kutethemes", "2.3.3", "2.3.4"),
    "kuteshop": ("KuteShop", "Kutethemes", "4.2.9", "4.3.0"),
    "ambient": ("Ambient", "Elated Themes", "1.7", "1.8"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path).path.split("/")
        if parts[1:3] == ["wp-content", "themes"] and parts[4:] == ["style.css"] and parts[3] in THEMES:
            name, author, old, new = THEMES[parts[3]]
            sheet = "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, old if VULN else new)
            return self._send(200, sheet, "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
