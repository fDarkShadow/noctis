#!/usr/bin/env python3
"""WordPress + Events Manager mock for CVE-2025-6970.
EM_MODE: vuln | patched | noevent (7.0.3, nothing listed) | noevent_patched | strict (the list empties for any
unusual orderby, function included) | other."""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EM_MODE", "patched")
VERSION = "7.0.4" if MODE in ("patched", "noevent_patched") else "7.0.3"
ITEM = '<div class="em-event em-item"><h3>Lab event</h3></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><title>Some site</title></html>")
        if url.path == "/wp-content/plugins/events-manager/readme.txt":
            return self._send(200, "=== Events Manager ===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        orderby = parse_qs(url.query).get("orderby", [""])[0]
        items = ITEM
        if MODE.startswith("noevent"):
            items = "No Events"
        elif MODE == "vuln" and orderby not in ("event_name", "length(version())"):
            items = "No Events"
        elif MODE == "strict" and orderby != "event_name":
            items = "No Events"
        self._send(200, '<div class="em-list em-events-list">%s</div>' % items)


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
