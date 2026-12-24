#!/usr/bin/env python3
"""Salesmate Add-On for Gravity Forms process_retry mock (the 2.0.3 package announces Stable tag 2.0).

GFSM_MODE: vuln, patched (version 2.0.4, the injection is refused), blocked (vulnerable version, the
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

MODE = os.environ.get("GFSM_MODE", "patched")
VERSION = "2.0.4" if MODE in ("patched", "slow") else "2.0"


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
        if url.path in ["/wp-content/plugins/gf-salesmate-add-on/" + f for f in ('readme.txt',)]:
            return self._send(200, "=== Salesmate Add-On for Gravity Forms ===\nStable tag: %s\n" % VERSION, "text/plain")
        route = query.get("rest_route", [""])[0]
        if url.path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            form = parse_qs(post.decode("latin-1"))
            if form.get("action") != ["process_retry"]:
                return self._send(400, "0", "text/html")
            if MODE != "vuln":
                if MODE == "blocked":
                    return self._send(403, "Forbidden", "text/html")
                return self._send(200, "Permission denied", "text/html")
            m = re.match(r"0 UNION SELECT IF\((\d+)\*(\d+)=(\d+),CHAR\(97\),SPACE\(0\)\),CHAR\(110\)$", form.get("myID", [""])[0])
            ok = bool(m) and int(m.group(1)) * int(m.group(2)) == int(m.group(3))
            return self._send(200, "" if ok else "4", "text/html")
        return self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)))


if __name__ == "__main__":
    serve(Handler, Server)
