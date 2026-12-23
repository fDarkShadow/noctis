#!/usr/bin/env python3
"""QRcdr for WordPress mock (CVE-2026-130009).

QRCDR_MODE: vuln | patched | no_page (vulnerable, no generator page) | catchall (embeds passwd for any logo)
| other (another plugin).
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("QRCDR_MODE", "patched")
PREFIX = os.environ.get("QRCDR_PREFIX", "")
NONCE = "f998cf80d7"
PASSWD = "root:x:0:0:root:/root:/bin/ash\ndaemon:*:1:1:daemon:/var:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _site(self):
        return "http://%s%s" % (self.headers.get("Host", "localhost"), PREFIX)

    def do_GET(self):
        path = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else None
        if path == "/wp-content/plugins/qrcdr/readme.txt":
            name = "Simple QR Widget" if MODE == "other" else "QRcdr \u2013 Frontend Generator for Custom and Dynamic QR Codes"
            ver = "1.2.6" if MODE == "patched" else "1.2.5"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, ver))
        if MODE not in ("no_page", "other"):
            if path == "/?rest_route=/wp/v2/pages&search=qrcdr&per_page=5&_fields=link":
                link = (self._site() + "/qr-code/").replace("/", "\\/")
                return self._send(200, '[{"link":"%s"}]' % link, "application/json")
            if path == "/qr-code/":
                cfg = '{"ajax_url":"%s/wp-admin/admin-ajax.php","nonce":"%s"}' % (self._site(), NONCE)
                return self._send(200, "<html><script>var QRCDR = %s;</script></html>" % cfg, "text/html")
        if path == "/":
            return self._send(200, "<html>Home</html>", "text/html")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if (self.path != PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ["qrcdr_process"]
                or form.get("qrcdr_nonce") != [NONCE] or MODE in ("no_page", "other")):
            return self._send(400, "0")
        logo = json.loads(form["style"][0]).get("optionlogo", "")
        data = None
        base = self._site() + "/wp-content/uploads/"
        if MODE == "catchall" or (MODE == "vuln" and logo.startswith(base) and re.search(r"(\.\./)+etc/passwd$", logo)):
            data = "data:text/plain;base64," + base64.b64encode(PASSWD.encode()).decode()
        svg = "<svg>%s</svg>" % ('<image href="%s"/>' % data if data else "")
        body = json.dumps({"success": True, "data": {"content": svg}}).replace("/", "\\/")
        return self._send(200, body, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
