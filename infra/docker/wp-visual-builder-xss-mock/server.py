#!/usr/bin/env python3
"""WordPress with Visual Builder (CVE-2025-46488).

VB_MODE vuln (1.2.2, prints "name" raw) | patched (1.3, strips tags and escapes it).
VB_PREFIX: subdirectory. VB_VARIANT: "nomedia" (no image in the REST API) or "other" (unrelated site that
echoes what it receives).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("VB_MODE", "patched") == "vuln"
PREFIX = os.environ.get("VB_PREFIX", "")
VARIANT = os.environ.get("VB_VARIANT", "")
IMG = "http://wp.example/wp-content/uploads/pic.png"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        params = parse_qs(url.query, keep_blank_values=True)
        if VARIANT == "other":
            self._send(200, "<html><body>You asked for: %s</body></html>" % unquote(url.query))
        elif url.path == PREFIX + "/" and params.get("rest_route") == ["/wp/v2/media"]:
            self._send(200, "[]" if VARIANT == "nomedia" else '[{"id":64}]', "application/json")
        elif url.path == PREFIX + "/wp-content/plugins/visual-builder/readme.txt":
            version = "1.2.2" if VULN else "1.3"
            tag = "" if VULN else "Stable tag: 1.3\n"
            self._send(200, "\ufeff=== Visual Builder ===\nContributors: dastan-web\nvar: %s\n%s" % (version, tag),
                       "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if VARIANT == "other":
            self._send(200, "<html><body>You sent: %s</body></html>" % unquote_plus(raw))
            return
        query = parse_qs(url.query)
        data = parse_qs(raw)
        if url.path == PREFIX + "/wp-admin/admin-ajax.php" and query.get("action") == ["vb_control_image_set"]:
            name = data.get("name", [""])[0]
            if VULN:
                name = name.replace('"', '\\"')
            else:
                name = html.escape(re.sub(r"</?[a-zA-Z][^>]*>", "", name))
            if data.get("id") == ["64"]:
                self._send(200, '<img src="%s"/><input name="%s" type="hidden" value="%s"/>' % (IMG, name, IMG))
            else:
                self._send(200, "")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
