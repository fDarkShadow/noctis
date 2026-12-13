#!/usr/bin/env python3
"""SmarterTools SmarterTrack mock — CVE-2009-4994 / CVE-2009-4995 (reflected XSS).

/Main/Default.aspx is the login page (title "SmarterTrack"); /Main/frmKBSearch.aspx?search=X
prints the search term in the results page.

TRACK_MODE:
  vuln     search is printed raw.
  patched  search is HTML-encoded (and the query string is URL-encoded in the form action,
           as ASP.NET does).
  other    a different ASP.NET product (no "SmarterTrack" on Default.aspx), search printed raw.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus, quote
from mocklib import serve

MODE = os.environ.get("TRACK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str): body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/Main/Default.aspx":
            name = "Other Portal" if MODE == "other" else "SmarterTrack"
            return self._send(200, "<html><head><title>%s</title></head><body><h1>%s</h1>"
                              "<form action=\"Default.aspx\"></form></body></html>" % (name, name))
        if path == "/Main/frmKBSearch.aspx":
            term = ""
            for kv in query.split("&"):
                k, _, v = kv.partition("=")
                if unquote_plus(k) == "search":
                    term = unquote_plus(v)
            shown = html.escape(term) if MODE == "patched" else term
            return self._send(200, "<html><body><form action=\"frmKBSearch.aspx?search=%s\">"
                              "<div>Search results for: %s</div></form></body></html>"
                              % (quote(term), shown))
        return self._send(404, "Not found", "text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
