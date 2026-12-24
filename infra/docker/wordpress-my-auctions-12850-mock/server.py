#!/usr/bin/env python3
"""WordPress My auctions allegro click counter (CVE-2025-12850). Modes: vuln, patched, noreadme, blocked, slow, other, catchall, inactive."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("MYAUCTIONS12850_MODE", "patched")
SLUG = "my-auctions-allegro-free-edition"
TITLE = "My auctions allegro"
VERSIONS = {"patched": "3.6.33", "oldsafe": "3.6.33"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def _route(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        return url.path, query

    def do_GET(self):
        path, query = self._route()
        vuln = MODE not in ("patched", "other")
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome. " + self.path.replace("<", "&lt;") + "</body></html>")
        if MODE == "other":
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            if MODE == "noreadme":
                return self._send(404, "Not found")
            version = VERSIONS.get(MODE, "3.6.32")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, version), "text/plain")
        self.handle_plugin(path, query, vuln)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.do_GET()

    def handle_plugin(self, path, query, vuln):
        if MODE == "inactive":
            # Deactivated plugin: its files are still served, its actions are gone.
            return self._send(400, "0")
        if path != "/wp-admin/admin-ajax.php" or query.get("action") != "gjmaa_collect_click" or query.get("controller") != "auctions":
            return self._send(400, "0")
        match = re.fullmatch(r"\(SELECT -1 FROM \(SELECT SLEEP\((\d)\)\)x\)", query.get("auction_id", ""))
        if MODE == "slow":
            # A loaded server: every reply is slow whatever was asked.
            time.sleep(5)
        elif vuln and MODE != "blocked" and match:
            time.sleep(int(match.group(1)))
        self._json(200, {"error": False})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
