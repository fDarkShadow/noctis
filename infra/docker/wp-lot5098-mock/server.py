#!/usr/bin/env python3
"""Mock for the LaTeX2HTML (CVE-2024-49673) and js paper (CVE-2024-49678) reflections.

vuln prints the request value raw, patched escapes it and announces a fixed version.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5098_MODE", "patched") == "vuln"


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
        query = parse_qs(url.query)
        echo = (lambda v: v) if VULN else html.escape
        if url.path == "/":
            head = "<link rel='stylesheet' href='/wp-content/themes/js-paper/style.css' />"
            body = "<p>home</p>"
            if "s" in query:
                body = "<h2 class=\"page-title\">search results for '" + echo(query["s"][0]) + "'</h2>"
            self._send(200, "<html><head>" + head + "</head><body>" + body + "</body></html>")
        elif url.path == "/wp-content/themes/js-paper/style.css":
            self._send(200, "/*\nTheme Name:Js Paper\nVersion:%s\n*/\n" % ("2.5.7" if VULN else "2.5.8"), "text/css")
        elif url.path == "/wp-content/plugins/latex2html/readme.txt":
            self._send(200, "=== LaTeX2HTML ===\nStable tag: %s\n" % ("2.5.4" if VULN else "2.5.5"), "text/plain")
        elif url.path == "/wp-content/plugins/latex2html/inc/html/manual.php":
            ver = echo(query.get("ver", [""])[0])
            self._send(200, "<html><body><span class=\"latex_title\">The User's Manual of LaTeX2HTML " + ver + "</span></body></html>")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
