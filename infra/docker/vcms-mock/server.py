#!/usr/bin/env python3
"""V-CMS mock — CVE-2011-4827 (redirect.php reflected XSS).

VCMS_MODE:
  vuln     index.php carries the V-CMS footer; redirect.php prints ?p= unencoded.
  patched  same pages, ?p= HTML-encoded.
  other    not V-CMS: redirect.php reflects the tag but index.php has no V-CMS footer.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("VCMS_MODE", "patched")
DIRS = ("", "/vcms", "/v-cms")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        base = next((d for d in DIRS if u.path in (d + "/index.php", d + "/redirect.php")), None)
        if base is None:
            return self._send(404, "Not found")
        if u.path.endswith("/index.php"):
            if MODE == "other":
                return self._send(200, "<html><body>Welcome</body></html>")
            return self._send(200, "<html><body><h1>Home</h1>"
                                   "<div id='f'>V-CMS-Powered by V-CMS</div></body></html>")
        p = parse_qs(u.query, keep_blank_values=True).get("p", [""])[0]
        shown = p if MODE in ("vuln", "other") else html.escape(p)
        return self._send(200, "<html><body><script>var u='%s';</script></body></html>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
