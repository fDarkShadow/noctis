#!/usr/bin/env python3
"""changedetection.io mock. CD_MODE: vuln | patched | vuln_password | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve
import html
from urllib.parse import parse_qs, urlsplit

MODE = os.environ.get("CD_MODE", "patched")
CSRF = "IjA0ODg2ZDUyIg.azGsww.eEPNelcy_ZWrBHXLKhDl8T-E3H0"
COOKIE = "session=eyJjc3JmX3Rva2VuIjoibm9jdGlzIn0.azGsww.mock"


def page(body):
    version = "0.45.22" if MODE == "patched" else "0.45.21"
    title = "Another Monitor" if MODE == "other" else "Change Detection"
    return ('<!DOCTYPE html><html><head><title>%s</title>'
            '<link rel="stylesheet" href="/static/styles/styles.css?v=%s"></head><body>%s</body></html>') % (title, version, body)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        locked = MODE == "vuln_password"
        if path == "/login":
            return self._send(200, page('<form><input type="password" name="password"></form>'))
        if path in ("/", "/settings") and locked:
            return self._send(302, "", headers=[("Location", "/login?next=" + path)])
        if path == "/":
            return self._send(200, page("watch list"))
        if path == "/settings":
            body = ('<form method="post"><input type="hidden" name="csrf_token" value="%s">'
                    '<textarea name="application-notification_urls"></textarea></form>') % CSRF
            return self._send(200, page(body), headers=[("Set-Cookie", COOKIE + "; HttpOnly; Path=/")])
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = parse_qs(data)
        if urlsplit(self.path).path != "/settings" or MODE == "vuln_password":
            return self._send(404, "Not found")
        if form.get("csrf_token") != [CSRF] or COOKIE not in self.headers.get("Cookie", ""):
            return self._send(400, "The CSRF token is missing.")
        url = form.get("application-notification_urls", [""])[0]
        shown = url if MODE == "vuln" else html.escape(url)
        quote = "'" if MODE == "vuln" else "&#39;"
        self._send(200, page('<textarea>%s</textarea><ul class=errors><li>%s%s%s is not a valid AppRise URL.</li></ul>'
                             % (html.escape(url), quote, shown, quote)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
