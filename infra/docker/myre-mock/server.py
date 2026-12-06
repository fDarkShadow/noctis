#!/usr/bin/env python3
"""MYRE Real Estate Software mock — CVE-2011-3393 (country1 XSS) and CVE-2011-3394 (page SQLi).

MYRE_MODE:
  vuln     country1 reflected raw; a lone quote in page prints a MySQL syntax error.
  patched  country1 HTML-escaped; page cast to an integer, no error.
  other    not MYRE (no "MYRE Real Estate Software" text): must stay clean.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MYRE_MODE", "patched")
DIRS = ("", "/realestate")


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

    def _page(self, inner):
        name = "Welcome" if MODE == "other" else "MYRE Real Estate Software"
        return "<html><head><title>%s</title></head><body><h1>%s</h1>%s</body></html>" % (name, name, inner)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        for d in DIRS:
            if u.path == d + "/index.php":
                return self._send(200, self._page("Home"))
            if u.path == d + "/findagent.php":
                return self._agent(q)
        return self._send(404, "Not found")

    def _agent(self, q):
        if "country1" in q:
            c = q["country1"][0]
            shown = c if MODE == "vuln" else html.escape(c)
            return self._send(200, self._page('<input type="text" name="country1" value="%s">' % shown))
        page = q.get("page", ["1"])[0]
        if re.fullmatch(r"\d+( and 1=1)?", page):
            return self._send(200, self._page("Agents"))
        if MODE == "vuln":
            return self._send(200, self._page(
                "You have an error in your SQL syntax; check the manual that corresponds to your "
                "MySQL server version for the right syntax to use near '%s' at line 1" % page))
        return self._send(200, self._page("Agents"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
