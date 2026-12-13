#!/usr/bin/env python3
"""WordPress MobileChief captcha demo path XSS mock (no CVE).

WMC_MODE
  vuln      the captcha demo index.php (also under /wordpress and /wp) reflects its path info unescaped; other pages do not reflect it
  patched   the path info is HTML-escaped
  catchall  every request reflects the path info unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WMC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = unquote(u.path)
        name = path.split(".php", 1)[1] if ".php" in path else ""
        if MODE == "catchall":
            return self._send(200, "<html>>AJAX CAPTCHA< <form action=\"/captcha.php" + name + "\"></html>")
        if path.startswith(("/wp-content/plugins/mobilechief-mobile-site-creator/lib/jquery-validate/demo/captcha/index.php/", "/wordpress/wp-content/plugins/mobilechief-mobile-site-creator/lib/jquery-validate/demo/captcha/index.php/", "/wp/wp-content/plugins/mobilechief-mobile-site-creator/lib/jquery-validate/demo/captcha/index.php/")):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>>AJAX CAPTCHA< <form action=\"/captcha.php" + shown + "\"></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
