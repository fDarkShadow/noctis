#!/usr/bin/env python3
"""ThemeGoods theme style.css (object injection version tests). TG_THEME: theme slug.
TG_PREFIX: WordPress sub-directory. TG_VARIANT=other: a different theme under the same path."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("TG_MODE", "patched") == "vuln"
# slug: (theme name, last affected version, first unaffected version, look-alike theme name)
THEMES = {
    "altair": ("Altair", "5.2.2", "5.2.3", "Altair Portfolio Child"),
    "grandrestaurant": ("Grand Restaurant", "7.0", "7.0.1", "Restaurant"),
    "grandconference": ("Grand Conference", "5.3", "5.3.1", "Conference"),
    "grandtour": ("Grand Tour", "5.6", "5.6.1", "Grand Tourism"),
    "photography": ("Photography", "7.7.2", "7.7.3", "Grand Photography"),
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
        slug = os.environ.get("TG_THEME", "altair")
        prefix = os.environ.get("TG_PREFIX", "")
        if slug in THEMES and urlsplit(self.path).path == f"{prefix}/wp-content/themes/{slug}/style.css":
            name, last, fixed, other = THEMES[slug]
            if os.environ.get("TG_VARIANT") == "other":
                name = other
            version = last if VULN else fixed
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n", "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
