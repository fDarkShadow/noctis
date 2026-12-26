#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# LatePoint readme / front page assets for CVE-2024-2472 (version test).
MODE = os.environ.get("LATEPOINT_MODE", "patched")
# mode -> (readme version or None, version of the home page assets or None)
MODES = {
    "vuln": ("4.9.9", "4.9.9"),
    "patched": ("5.0.0", "4.9.9"),       # the readme wins over a stale asset
    "vuln_asset": (None, "4.7.6"),
    "patched_asset": (None, "4.9.9.1"),
    "libs": (None, None),                # only bundled libraries carry a version
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers: self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        readme, asset = MODES.get(MODE, (None, None))
        path = self.path.split("?")[0]
        base = "/wp-content/plugins/latepoint/"
        if path == base + "readme.txt" and readme:
            self._send(200, "=== LatePoint ===\nStable tag: %s\n\n== Changelog ==\n= %s =\n* Release\n" % (readme, readme))
        elif path == "/":
            tags = '<script src="%spublic/javascripts/vendor/select2.min.js?ver=4.0.13"></script>' % base
            if asset:
                tags += '<link rel="stylesheet" href="%spublic/stylesheets/front.css?ver=%s" media="all">' % (base, asset)
                tags += '<script src="%spublic/javascripts/front.js?ver=%s"></script>' % (base, asset)
            self._send(200, "<html><head>%s</head><body>Booking</body></html>" % tags, "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
