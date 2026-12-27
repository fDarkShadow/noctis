#!/usr/bin/env python3
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TEPLOBOT_MODE", "patched")


def fetch(url, data=None):
    try:
        with urllib.request.urlopen(url, data=data, timeout=5) as r:
            return r.read()
    except Exception:
        return b""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: 1.3 with a configured bot; unconfigured: 1.3 without token; patched: hypothetical fixed 1.4;
    # other: WordPress without the plugin
    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        home = "<title>WordPress site</title>"
        if u.path == "/wp-content/plugins/green-wp-telegram-bot-by-teplitsa/readme.txt":
            if MODE == "other":
                return self._send(404, "Not found")
            top = "1.4" if MODE == "patched" else "1.3"
            return self._send(200, "=== TeploBot - Telegram Bot for WP ===\nStable tag: trunk\n\n"
                              "== Changelog ==\n= " + top + " =\n* Fix\n\n= 1.2 =\n* New\n", "text/plain")
        if u.path == "/" and q.get("gwptb") == ["service"] and q.get("action") == ["test_url"]:
            if MODE in ("vuln", "unconfigured"):
                token = "123456789:AAHfNoctisMockToken_0123456789abcd" if MODE == "vuln" else ""
                host = self.headers.get("Host", "localhost")
                return self._send(200, "https://" + host + "/gwptb/" + token + "/<br><pre>Array()</pre>")
            return self._send(200, home)
        self._send(200 if u.path == "/" else 404, home)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
