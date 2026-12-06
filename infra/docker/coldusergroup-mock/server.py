#!/usr/bin/env python3
"""ColdUserGroup mock — CVE-2010-4913 (Keywords XSS) and CVE-2010-4916 (LibraryID SQLi).

CUG_MODE:
  vuln     Keywords reflected raw; invalid LibraryID prints a database error.
  patched  Keywords HTML-escaped; invalid LibraryID gives a plain message.
  other    not ColdUserGroup (no "ColdFusion Users Group" text): must stay clean.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CUG_MODE", "patched")
DIRS = ("", "/coldusr")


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
        name = "Welcome" if MODE == "other" else "ColdFusion Users Group"
        return "<html><head><title>%s</title></head><body><h1>%s</h1>%s</body></html>" % (name, name, inner)

    def _route(self):
        u = urlsplit(self.path)
        if u.path not in [d + "/index.cfm" for d in DIRS]:
            return None, None
        return u, parse_qs(u.query, keep_blank_values=True)

    def do_GET(self):
        u, q = self._route()
        if u is None:
            return self._send(404, "Not found")
        if q.get("actcfug", [""])[0] != "ViewLibrary":
            return self._send(200, self._page("Home"))
        lid = q.get("LibraryID", [""])[0]
        if re.fullmatch(r"\d+( and 1=1)?", lid):
            return self._send(200, self._page("Library 1"))
        if MODE == "vuln":
            return self._send(500, self._page(
                "Error Executing Database Query. Syntax error converting to a bit column.<br>"
                "SQL: SELECT * FROM Library WHERE LibraryID = %s" % lid))
        return self._send(200, self._page("Invalid library"))

    def do_POST(self):
        u, q = self._route()
        if u is None:
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True)
        kw = form.get("Keywords", [""])[0]
        if q.get("actcfug", [""])[0] != "SearchResults":
            return self._send(200, self._page("Home"))
        shown = kw if MODE == "vuln" else html.escape(kw)
        return self._send(200, self._page("Search results for: %s" % shown))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
