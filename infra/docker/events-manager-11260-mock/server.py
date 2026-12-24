#!/usr/bin/env python3
"""WordPress + Events Manager mock for CVE-2024-11260.
EM_MODE: vuln | patched | nostatus (6.6.3, event statuses disabled: no delay) | slow (every reply is slow, 6.6.4) | other."""
import json
import os
import time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("EM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        version = "6.6.4" if MODE in ("patched", "slow") else "6.6.3"
        if MODE == "other":
            return self._send(200, "<html><title>Some site</title></html>")
        if url.path == "/wp-content/plugins/events-manager/readme.txt":
            return self._send(200, "=== Events Manager - Calendar, Bookings, Tickets, and more!  ===\nStable tag: %s\n" % version, "text/plain")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        status = parse_qs(url.query).get("active_status", [""])[0]
        if MODE == "slow" and status:
            time.sleep(4.2)
        elif MODE == "vuln" and "SLEEP(" in status:
            time.sleep(int(status.split("SLEEP(")[1].split(")")[0]))
        self._send(200, '<div class="em pixelbones em-list em-events-list">No Events</div>')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
