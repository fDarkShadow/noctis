#!/usr/bin/env python3
"""WP Pipes mock for CVE-2025-28979.

MOCK_MODE: vuln (1.4.3, flaw present), patched (1.4.4), blocked (vulnerable version, the task answers 403),
catchall (vulnerable version, every task reply claims the file was included), reflect (no plugin, the request is
echoed back), absent (plugin not installed).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "1.4.4" if MODE == "patched" else "1.4.3"
README = ("=== Plugin Name ===\nContributors: thimpress\n[WP Pipes](http://thimpress.com/pipes \"WP Pipes plugin\")"
          "\nStable tag: trunk\n\n== Changelog ==\n\n= " + VERSION + " =\n\n= 1.4.0 =\n")
# Files a WordPress install holds, as the include path "<name>/<name>.php" sees them.
EXISTING = ("../../wp-includes/widgets",)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "reflect":
            return self._send(200, self.path)
        if MODE == "absent":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/wp-pipes/readme.txt":
            return self._send(200, README, "text/plain")
        if (url.path not in ("/wp-admin/admin-post.php", "/wp-admin/admin-ajax.php")
                or query.get("page") != ["pipes.pipe"]
                or "getioaddon" not in query.get("task", []) + query.get("action", [])):
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE == "patched":
            return self._send(400, "0")
        name = query.get("name", [""])[0]
        if MODE == "catchall":
            return self._send(200, json.dumps({"err": "not found method getDataFields  [processor includes/widgets]"},
                                              separators=(",", ":")).replace("/", "\\/"))
        if name in EXISTING:
            # The plugin keeps only what follows the last dash of the name before printing it.
            err = "not found method getDataFields  [processor " + name.split("-")[-1] + "]"
        else:
            err = "File not found [processor " + name + "]"
        self._send(200, json.dumps({"err": err}, separators=(",", ":")).replace("/", "\\/"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
