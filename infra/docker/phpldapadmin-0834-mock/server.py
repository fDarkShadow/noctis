#!/usr/bin/env python3
"""phpLDAPadmin cmd.php query_engine base XSS mock (CVE-2012-0834).

The real cmd.php needs the PLASESSID session that index.php hands out; with cmd=query_engine (before 1.2.3) it prints the base
parameter back unencoded.

PLA0834_MODE:
  vuln     cmd=query_engine prints the base parameter raw
  patched  the base parameter is HTML-encoded
  echo     honeypot: every path prints the raw query string (no phpLDAPadmin title, no session)
PLA0834_DIR: install path, default "/phpldapadmin"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PLA0834_MODE", "patched")
DIR = os.environ.get("PLA0834_DIR", "/phpldapadmin")
SESSIONS = set()


def page(body):
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml">\n'
        "<head><title>phpLDAPadmin (1.2.1.1)</title></head>\n<body>"
        '<div id="main_page">' + body + "</div></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", 'text/html; charset="UTF-8"')
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PLASESSID" and v in SESSIONS:
                return True, []
        sid = secrets.token_hex(16)
        SESSIONS.add(sid)
        return False, [("Set-Cookie", "PLASESSID=%s; path=/" % sid)]

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        script = parts.path[len(DIR):] if parts.path.startswith(DIR + "/") else None
        if script in ("/", ""):
            script = "/index.php"
        if script not in ("/index.php", "/cmd.php"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        valid, hdrs = self._session()
        if script == "/index.php":
            self._send(200, page("Use the menu to the left to navigate"), hdrs)
            return
        if not valid:
            self._send(302, "", hdrs + [("Location", "index.php")])
            return
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if params.get("cmd") == "query_engine":
            shown = params.get("base", "")
            if MODE != "vuln":
                shown = html.escape(shown)
            self._send(200, page("<div class=\"results\">Search base: <b>%s</b></div>" % shown))
        else:
            self._send(200, page("Unknown command"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
