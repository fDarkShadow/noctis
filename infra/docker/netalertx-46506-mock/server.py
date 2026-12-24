#!/usr/bin/env python3
"""NetAlertX unauthenticated server functions mock (CVE-2024-46506).

NAX_MODE:
  vuln      24.9.12 with a password: util.php runs, maintenance.php redirects but keeps its body
  old       23.12.16 Pi.Alert branding, no password
  patched   24.10.12 with a password: both pages only redirect to the login page
  fixed     24.10.12 without a password: both pages answer (not affected)
  noversion vulnerable entry point on a build that prints no version (not reported)
  echo      another product that echoes the posted body on a NetAlertX-looking page (not a finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NAX_MODE", "patched")

VERSIONS = {"vuln": "v24.9.12", "old": "v23.12.16", "fixed": "v24.10.12", "patched": "v24.10.12",
            "echo": "v24.9.12"}


def page():
    brand = "Pi.Alert" if MODE == "old" else "NetAlertX"
    footer = ""
    if MODE in VERSIONS:
        label = "<b> Version: </b>" if MODE == "old" else "Version: "
        footer = '<footer class="main-footer">\n      |  %s %s\n </footer>' % (label, VERSIONS[MODE])
    return "<html><head><title>%s - mock</title></head><body>%s</body></html>" % (brand, footer)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if urlsplit(self.path).path != "/php/server/util.php":
            return self._send(404, "Not Found")
        if MODE == "patched":
            return self._send(302, "", {"Location": "/index.php"})
        if MODE == "echo":
            return self._send(200, raw)
        form = parse_qs(raw)
        if form.get("function", [""])[0] != "cleanLog":
            return self._send(200, "")
        self._send(200, "File <code>%s</code> is not allowed to be purged." % form.get("settings", [""])[0])

    def do_GET(self):
        if urlsplit(self.path).path != "/maintenance.php":
            return self._send(404, "Not Found")
        if MODE == "patched":
            return self._send(302, "", {"Location": "/index.php"})
        if MODE == "vuln":
            return self._send(302, page(), {"Location": "index.php"})
        self._send(200, page())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
