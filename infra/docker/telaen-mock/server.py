#!/usr/bin/env python3
"""Telaen webmail mock — redir.php open redirect (CVE-2013-2621).

Telaen <= 1.3.0: index.php shows the login form ("Powered by Telaen"); redir.php?<url>
answers 200 with a page that links to <url> (">url</a>") instead of keeping the visitor
on the site. Later versions refuse a foreign URL (no link in the page).
The site may live at the root, /telaen or /webmail.

TELAEN_MODE:
  vuln    — redir.php echoes any URL as a link.
  patched — redir.php answers 200 without the link.
  nologin — not Telaen (no marker on index.php) but echoes redir.php URLs; must stay clean.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TELAEN_MODE", "patched")
BASES = ("", "/telaen", "/webmail")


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
        base = next((b for b in BASES if u.path.startswith(b + "/")), None)
        if base is None:
            return self._send(404, "Not found")
        page = u.path[len(base):]
        if page == "/index.php" and MODE != "nologin":
            return self._send(
                200,
                "<html><body><form action='index.php'>login <input name='user'>"
                "</form><p>Powered by Telaen</p></body></html>",
            )
        if page == "/redir.php":
            url = unquote(u.query)
            if MODE in ("vuln", "nologin") and url:
                e = escape(url)
                return self._send(
                    200, f'<html><body>Redirecting: <a href="{e}">{e}</a></body></html>'
                )
            return self._send(200, "<html><body>Invalid URL</body></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
