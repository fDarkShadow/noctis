#!/usr/bin/env python3
"""CANDID mock — CVE-2010-4979 (image/view.php image_id SQLi) and CVE-2010-4978 (same script, XSS).

CANDID_MODE:
  vuln     image_id quote -> MySQL syntax error quoting the input; image_id reflected unencoded.
  sqli     only the SQL injection is present.
  xss      only the XSS is present.
  patched  image_id cast to int, output HTML-encoded.
  other    no CANDID: image/view.php is absent, every other path echoes image_id raw (must stay clean).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CANDID_MODE", "patched")
DIRS = ("", "/candid")
SQLI = MODE in ("vuln", "sqli", "other")
XSS = MODE in ("vuln", "xss", "other")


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
        q = parse_qs(u.query, keep_blank_values=True)
        is_view = u.path in [d + "/image/view.php" for d in DIRS]
        if MODE == "other" and not is_view:
            return self._send(200, "<html><body>%s</body></html>" % q.get("image_id", [""])[0])
        if is_view and MODE != "other":
            val = q.get("image_id", [""])[0]
            if SQLI and "'" in val:
                err = ("You have an error in your SQL syntax; check the manual that corresponds "
                       "to your MySQL server version for the right syntax to use near '%s' at line 1" % val)
                return self._send(200, "<html><body><b>Warning</b>: %s</body></html>" % html.escape(err))
            shown = val if XSS else html.escape(val)
            return self._send(200, "<html><body><p>Image %s</p></body></html>" % shown)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
