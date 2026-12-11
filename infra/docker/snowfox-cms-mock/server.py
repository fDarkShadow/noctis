#!/usr/bin/env python3
"""Snowfox CMS mock — CVE-2014-9343 (select-language 'rd' open redirect).

Snowfox CMS 1.0, modules/system/controller/selectlanguage.class.php: a
submit action of user/select-language redirects to the value of the rd
parameter without checking it. The front page carries the
"powered by <a>Snowfox CMS</a>" footer.

SNOWFOX_MODE:
  vuln     Snowfox 1.0 in the web root.
  subdir   Snowfox 1.0 under /snowfox/ (web root answers 404).
  patched  rd is ignored: the submit action redirects to the site's own home.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SNOWFOX_MODE", "patched")
VULN = MODE in ("vuln", "subdir")
PREFIX = "/snowfox" if MODE == "subdir" else ""

HOME = ("<html><head><title>Snowfox CMS</title></head><body><h1>Welcome</h1>"
        "<div id=\"footer\">powered by <a href=\"http://www.snowfox.org\">Snowfox CMS</a></div>"
        "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        if PREFIX and not (u.path == PREFIX or u.path.startswith(PREFIX + "/")):
            return self._send(404, "<html><body>Not Found</body></html>")
        rest = u.path[len(PREFIX):] or "/"
        q = parse_qs(u.query)
        if rest in ("/", "/index.php"):
            if (q.get("uri") == ["user/select-language"] and q.get("formAction") == ["submit"]):
                target = q.get("rd", [""])[0] if VULN else ""
                return self._send(302, "", headers=[("Location", target or (PREFIX + "/"))])
            return self._send(200, HOME)
        return self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
