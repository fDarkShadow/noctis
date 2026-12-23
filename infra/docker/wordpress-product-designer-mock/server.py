#!/usr/bin/env python3
"""Product Designer App (CVE-2026-75098) mock.

vuln: the design studio page prints a nonce and token, pdapp-render-design returns the file
named by xlink:href as base64. patched (1.2.0): the reference is returned unchanged.
catchall: every render returns a passwd file whatever the path (honeypot).
other: WordPress without the plugin.
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PDAPP_MODE", "patched")
NONCE = "d3dc115c8e"
TOKEN = "2026010100-42abcdef0123456789"
FILES = {"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"}
PAGE = ('<html><body class="page"><script>var pdappNonce = "%s";'
        'var pdappToken = "%s";</script></body></html>') % (NONCE, TOKEN)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/design-studio/":
            self._send(200, PAGE)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if (MODE == "other" or url.path != "/wp-admin/admin-ajax.php"
                or query.get("action") != "pdapp-render-design" or query.get("admin") != "0"):
            return self._send(400, "0")
        if query.get("pdapp-nonce") != NONCE or query.get("pdapp-token") != TOKEN:
            return self._send(200, json.dumps({"error": -1, "msg": "token", "data": []}), "application/json")
        found = re.search(r'\{"svg":.*\}', data)
        svg = json.loads(found.group(0))["svg"] if found else ""
        href = re.search(r'xlink:href="([^"]+)"', svg)
        if href:
            content = FILES.get(href.group(1)) if MODE == "vuln" else None
            if MODE == "catchall":
                content = FILES["/etc/passwd"]
            if content:
                svg = svg.replace(href.group(1), "data:image/jpeg;base64,"
                                  + base64.b64encode(content.encode()).decode())
        # wp_json_encode escapes forward slashes
        body = json.dumps({"error": 0, "msg": "", "data": svg}).replace("/", "\\/")
        self._send(200, body, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
