#!/usr/bin/env python3
"""Comersus Cart (classic ASP) mock — CVE-2004-0681 message parameter XSS.

Comersus Cart 5.09 prints the `message` parameter of four pages into the page
without HTML encoding:
  <store>/comersus_message.asp
  <store>/comersus_supportError.asp
  <store>/comersus_customerAuthenticateForm.asp
  <store>/../backofficeLite/comersus_backoffice_message.asp

COMERSUS_MODE:
  vuln     the four pages print `message` raw (<font size="2">MESSAGE</font>)
  patched  the same pages HTML-encode it
  echo     not Comersus: a catch-all 200 page echoing the decoded URL raw
           (generic reflector) — the feed must stay clean
COMERSUS_DIR: store dir (default /comersus/store; "" = web root). The back
  office sits next to it: /comersus/backofficeLite, or /backofficeLite.
COMERSUS_FIXED: comma list of pages (message, supporterror, customerauth,
  backoffice) that behave as patched in vuln mode — one vector at a time.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("COMERSUS_MODE", "patched")
STORE = os.environ.get("COMERSUS_DIR", "/comersus/store").rstrip("/")
BACKOFFICE = STORE.rsplit("/", 1)[0] + "/backofficeLite"
FIXED = {x.strip() for x in os.environ.get("COMERSUS_FIXED", "").lower().split(",") if x.strip()}

PAGES = {
    (STORE + "/comersus_message.asp").lower(): "message",
    (STORE + "/comersus_supporterror.asp").lower(): "supporterror",
    (STORE + "/comersus_customerauthenticateform.asp").lower(): "customerauth",
    (BACKOFFICE + "/comersus_backoffice_message.asp").lower(): "backoffice",
}

PAGE = """<html><head><title>Comersus Cart</title>
<link rel="stylesheet" href="../includes/style.css"></head>
<body bgcolor="#FFFFFF">
<table width="90%%" align="center"><tr><td>
<img src="images/comersus_logo.gif" alt="Comersus"><br>
%s
</td></tr></table>
<p align="center"><font size="1">Powered by Comersus ASP Shopping Cart</font></p>
</body></html>
"""

AUTH_FORM = """<form method="post" name="auth" action="comersus_customerAuthenticateExec.asp">
<font size="2">%s</font><br>
E-mail <input type="text" name="email" size="30"><br>
Password <input type="password" name="password" size="15"><br>
<input type="submit" value="Login"></form>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Microsoft-IIS/5.0")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        # ASP Request() names are case-insensitive
        q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}

        if MODE == "echo":
            self._send(200, PAGE % ("<p>Page not found: " + unquote(self.path) + "</p>"))
            return

        page = PAGES.get(u.path.lower())
        if page is None:
            if u.path.lower() in (STORE + "/", STORE + "/default.asp") or (STORE == "" and u.path == "/"):
                self._send(200, PAGE % '<a href="comersus_listCategories.asp">Browse the catalog</a>')
            else:
                self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")
            return

        msg = q.get("message", "")
        if MODE != "vuln" or page in FIXED:
            msg = html.escape(msg, quote=True)
        if page == "customerauth":
            content = AUTH_FORM % msg
        else:
            content = '<br><font size="2">%s</font><br><br><a href="javascript:history.back()">Back</a>' % msg
        self._send(200, PAGE % content)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
