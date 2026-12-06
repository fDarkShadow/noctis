#!/usr/bin/env python3
"""Newscoop mock — admin/password_check_token.php reflected XSS (CVE-2012-1935).

Environment:
  NEWSCOOP_MODE   vuln | patched (htmlentities ENT_QUOTES, as 3.5.5 does)
  NEWSCOOP_DIR    install path ("/newscoop" by default, "" = web root)
  NEWSCOOP_PAGE   default | decoy
                    decoy: generic reflector, not the password recovery page
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NEWSCOOP_MODE", "patched")
DIR = os.environ.get("NEWSCOOP_DIR", "/newscoop").rstrip("/")
PAGE = os.environ.get("NEWSCOOP_PAGE", "default")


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
        if u.path != DIR + "/admin/password_check_token.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        email = q.get("f_email", [""])[0]
        token = q.get("token", [""])[0]
        if MODE != "vuln" and PAGE != "decoy":
            email, token = html.escape(email, quote=True), html.escape(token, quote=True)
        if PAGE == "decoy":
            return self._send(200, "<html><body>You sent: %s</body></html>" % token)
        self._send(200, (
            '<!DOCTYPE html><html><head><title>Newscoop - Password recovery</title></head><body>'
            '<form name="login_form" method="post">'
            '<input type="hidden" name="email" value="%s" />'
            '<input type="hidden" name="token" value="%s" />'
            '<div class="login_box"><h2>Password Recovery</h2>'
            '<div class="login_error"><p>Bad input parameters.</p></div></div></form></body></html>'
            % (email, token)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
