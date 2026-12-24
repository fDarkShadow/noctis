#!/usr/bin/env python3
"""History Log by click5 + WP Mail Log mock. nomail: WP Mail Log absent (404). slow: affected version whose route does not run the sleep, every answer takes 4 s (the delay judge must refuse it). The sleep only runs when id is larger than a TEXT column, as the feed must send it to leave no log line.

HLC_MODE: vuln, patched (version 1.0.14, the injection is refused), blocked (vulnerable version, the
injectable route answers 403: version branch only), absent (plugin not installed).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HLC_MODE", "patched")
VERSION = "1.0.14" if MODE == "patched" else "1.0.13"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, post):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "absent":
            return self._send(404, "Not found", "text/plain")
        if url.path in ["/wp-content/plugins/history-log-by-click5/" + f for f in ('readme.txt',)]:
            return self._send(200, "=== History Log by click5 ===\nStable tag: %s\n" % VERSION, "text/plain")
        route = query.get("rest_route", [""])[0]
        if route == "/wml/v1/wml_logs/send_mail" and self.command == "POST":
            if MODE == "nomail":
                return self._send(404, '{"code":"rest_no_route"}')
            if MODE == "blocked":
                return self._send(403, '{"code":"rest_forbidden"}')
            value = str(json.loads(post or b"{}").get("id", ""))
            m = re.match(r"0 AND \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)a\) /\*", value)
            if MODE == "vuln" and m and len(value) > 65535:
                time.sleep(min(int(m.group(1)), 5))
            if MODE == "slow":
                time.sleep(4)
            return self._send(401, '{"code":"rest_forbidden"}')
        return self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)))


if __name__ == "__main__":
    serve(Handler, Server)
