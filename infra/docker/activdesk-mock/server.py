#!/usr/bin/env python3
"""Mock for ActivDesk <= 3.0 — reflected XSS in search.cgi keywords0..3.

The help desk lives under /adesk/ (one of the install paths the feed tries).
vuln:    ActivDesk 3.0 — search.cgi copies the keywordsN query parameters
         verbatim into the "Search results for" line of the results page.
patched: ActivDesk 3.0.1 — same pages, same footer, but the keywords are
         HTML-escaped before they are written into the page.
ACTIVDESK_ECHO=1 (any mode): a server that answers every request 200 with the raw
         request inside <pre> (honeypot / debug echo) — must not be reported.
Both:    /adesk/login.cgi serves the support login page (<title>Support</title>
         + "Help Desk Powered By ActivDesk" footer); anything else is a 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus
from mocklib import serve

VULN_MODE = os.environ.get("ACTIVDESK_MODE", "patched") == "vuln"
ECHO = os.environ.get("ACTIVDESK_ECHO", "") not in ("", "0", "false")
BASE = "/adesk"
VERSION = "3.0" if VULN_MODE else "3.0.1"

FOOTER = (
    '<p class="footer">Help Desk Powered By <a href="http://www.webhelpdesk-software.com/">'
    f"ActivDesk</a> v{VERSION}</p>"
)


def page(body):
    return (
        "<html><head><title>Support</title></head><body>"
        + body + FOOTER + "</body></html>\n"
    )


def echo_page(h):
    """Raw-request echo (debug page / honeypot): request line, headers and body
    inside <pre>, plus the percent-decoded text, for EVERY path and method."""
    n = int(h.headers.get("Content-Length") or 0)
    body = h.rfile.read(n).decode("latin-1") if n else ""
    raw = h.requestline + "\r\n" + str(h.headers) + "\r\n" + body
    out = ("<html><body><pre>" + raw + "</pre>\n" + unquote_plus(unquote(raw)) + "\n</body></html>").encode("latin-1", "replace")
    h.send_response(200)
    h.send_header("Content-Type", "text/html")
    h.send_header("Content-Length", str(len(out)))
    h.end_headers()
    h.wfile.write(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if ECHO:
            echo_page(self)
            return
        path, _, qs = self.path.partition("?")
        if path == BASE + "/login.cgi":
            self._send(200, page(
                '<h2>Support Login</h2><form action="login.cgi" method="post">'
                'Email: <input type="text" name="email"><br>'
                'Password: <input type="password" name="password"><br>'
                '<input type="submit" value="Login"></form>'
                '<form action="search.cgi" method="get">Search the knowledge base: '
                '<input type="text" name="keywords0"><input type="submit" value="Search"></form>'
            ))
            return
        if path == BASE + "/search.cgi":
            params = parse_qs(qs, keep_blank_values=True)
            words = " ".join(
                params.get(f"keywords{i}", [""])[0] for i in range(4)
            ).strip()
            if not VULN_MODE:
                words = html.escape(words, quote=True)
            self._send(200, page(
                "<h2>Knowledge Base Search</h2>"
                f"<p>Search results for: <b>{words}</b></p>"
                "<p>No matching articles were found.</p>"
            ))
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
