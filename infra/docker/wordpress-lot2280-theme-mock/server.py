#!/usr/bin/env python3
"""WordPress theme stylesheets (BZOTheme / SNSTheme). MOCK_MODE: <vuln|patched|other>-<theme>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, THEME = os.environ.get("MOCK_MODE", "patched-petito").partition("-")

# slug, theme name, vendor, vulnerable version, fixed (or next) version
THEMES = {
    "petito": ("bw-petito", "Petito", "BZOTheme", "1.6.5", "1.6.6"),
    "giftxtore": ("bw-giftxtore", "GiftXtore", "BZOTheme", "1.7.6", "1.7.7"),
    "avaz": ("snsavaz", "SNS Avaz", "SNSTheme", "2.8", "2.9"),
    "valen": ("valen", "SNS Valen", "SNSTheme", "2.4", "2.5"),
    "printxtore": ("bw-printxtore", "PrintXtore", "BZOTheme", "1.7.7", "1.7.8"),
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
        slug, name, vendor, old, new = THEMES[THEME]
        if self.path.split("?", 1)[0] != "/wp-content/themes/%s/style.css" % slug:
            return self._send(404, "Not found")
        if MODE == "other":
            # Same directory, another theme.
            name, vendor = name + "ia Shop", "Another Author"
        version = new if MODE == "patched" else old
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, vendor, version), "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
