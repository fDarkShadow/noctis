#!/usr/bin/env python3
"""Celk Saude login page mock (CVE-2024-48761). Modes: vuln, patched, other."""
import html, os, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CELK_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response_only(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        if url.path != "/":
            return self._send(404, "Not found")
        qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        # Wicket-like: a first request is redirected to a page version held in the session.
        if "0" not in qs:
            return self._send(302, "", headers=(("Location", "./?0&" + url.query), ("Set-Cookie", "JSESSIONID=abc; Path=/")))
        if "JSESSIONID=abc" not in self.headers.get("Cookie", ""):
            return self._send(302, "", headers=(("Location", "./"),))
        err = qs.get("erro", [""])[0]
        if MODE == "patched":
            err = html.escape(err)
        title = "Intranet" if MODE == "other" else "Celk Sa\u00fade"
        self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head><body><div class=\"alert\">%s</div>"
                        "<form></form></body></html>" % (title, err))

if __name__ == "__main__":
    serve(Handler, HTTPServer)
