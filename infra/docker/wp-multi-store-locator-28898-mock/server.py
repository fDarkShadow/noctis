#!/usr/bin/env python3
"""WP Multistore Locator mock for CVE-2025-28898.

MOCK_MODE: vuln (2.5.2, flaw present), patched (2.5.3), blocked (vulnerable version, the plugin request answers 403),
slow (patched, every plugin request takes 6 s),
stall (patched, replies take as long as the SLEEP sent but the second SLEEP(0) gets no reply in time), absent (plugin not installed), reflect (no plugin, the request is echoed back).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VULN = MODE == "vuln"
VERSION = "2.5.3" if MODE in ("patched", "slow", "stall") else "2.5.2"
README = "=== WP Multistore Locator - WP Store Locator Plugin ===" + "\nStable tag: " + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    zeros = 0

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def route(self, path, query, form):
        if path != "/wp-admin/admin-ajax.php" or form.get("action") != ["make_search_request"]:
            return None
        value = form.get("store_locator_category[]", [""])[0]
        sleep = re.search(r"SLEEP\((\d+)\)", value)
        if VULN and sleep and value.startswith("0) UNION SELECT"):
            time.sleep(min(int(sleep.group(1)), 10))
        return 500 if VULN else 200, '<div class="store-locator-item-container">var locations = {"locations":[]};</div>', "text/html"

    def _handle(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace")
        if MODE == "reflect":
            return self._send(200, self.path + "\n" + data)
        if MODE == "absent":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/wp-multi-store-locator/readme.txt":
            return self._send(200, README)
        reply = self.route(url.path, parse_qs(url.query), parse_qs(data))
        if reply is None:
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE == "slow":
            time.sleep(6)
        if MODE == "stall":
            sent = re.search(r"SLEEP%28(\d+)%29", data)
            if sent and sent[1] == "0":
                Handler.zeros += 1
                if Handler.zeros == 2:
                    time.sleep(17)
            elif sent:
                time.sleep(int(sent[1]))
        self._send(*reply)

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    serve(Handler, Server)
