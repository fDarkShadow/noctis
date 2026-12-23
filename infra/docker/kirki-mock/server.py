#!/usr/bin/env python3
"""WordPress with Kirki. MODE: vuln (6.0.6 with a reset form), patched (6.0.7), vuln_noform (6.0.6, no form), vuln_subdir (WordPress under /blog, readme blocked), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KIRKI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self, base):
        return ('<script>var KirkiComponentLibrary = {form: {"ab1":{"emailSubject":"Reset","name":"kirki-forgot-password",'
                '"nonce":"0123456789"}}, root_url:\'http://wp.example%s/wp-content/plugins/kirki/ComponentLibrary/\'};</script>' % base)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "vuln_subdir":
            asset = '<script src="/blog/wp-content/plugins/kirki/ComponentLibrary/assets/js/preview.min.js"></script>'
            if url.path == "/":
                self._send(200, '<html><a href="/blog/forgot-password/">Forgot?</a>' + asset + "</html>", "text/html")
            elif url.path == "/blog/forgot-password/":
                self._send(200, "<html>" + asset + self._form("/blog") + "</html>", "text/html")
            else:
                self._send(404, "Not found", "text/plain")
            return
        if url.path == "/wp-content/plugins/kirki/readme.txt":
            if MODE == "other":
                self._send(200, "=== Kirki Customizer Framework ===\nStable tag: 5.1.0\n", "text/plain")
            else:
                tag = "6.0.7" if MODE == "patched" else "6.0.6"
                self._send(200, "=== Kirki \u2013 Freeform Page Builder ===\nStable tag: %s\n" % tag, "text/plain; charset=utf-8")
        elif url.path == "/forgot-password/" and MODE in ("vuln", "patched"):
            self._send(200, "<html>" + self._form("") + "</html>", "text/html")
        elif url.path == "/":
            self._send(200, "<html><body>WordPress</body></html>", "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path != ("/blog/" if MODE == "vuln_subdir" else "/"):
            route = ""
        if MODE == "other" or route != "/KirkiComponentLibrary/v1/kirki-forgot-password":
            self._send(404, '{"code":"rest_no_route"}')
        elif self.headers.get("X-WP-Element-Nonce") != "0123456789":
            self._send(400, '{"success":false,"data":"Not authorized"}')
        else:
            name = parse_qs(body, keep_blank_values=True).get("username", [""])[0]
            if MODE.startswith("vuln") and name:
                self._send(404, '{"message":"User not found"}')
            elif name in ("", "0"):
                self._send(400, '{"message":"Invalid request"}')
            else:
                self._send(404, '{"message":"User not found"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
