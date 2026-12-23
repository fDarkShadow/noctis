#!/usr/bin/env python3
"""WordPress with Debugger & Troubleshooter (CVE-2026-5130). Modes (DT_MODE): vuln, patched, norest (vulnerable version, REST disabled), other (answers every request as user 1)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            self._send(200, '{"id":1,"capabilities":{}}', "application/json")
        elif url.path == "/wp-content/plugins/debugger-troubleshooter/readme.txt":
            version = "1.4.0" if MODE == "patched" else "1.3.2"
            self._send(200, "=== Debugger & Troubleshooter ===\nContributors: jhimross\nStable tag: %s\n" % version)
        elif url.path == "/" and query.get("rest_route") == ["/wp/v2/users/me"] and MODE != "norest":
            cookie = self.headers.get("Cookie", "")
            if MODE == "vuln" and cookie == "wp_debug_troubleshoot_simulate_user=1":
                self._send(200, '{"id":1,"name":"admin","capabilities":{"manage_options":true}}', "application/json")
            else:
                self._send(401, '{"code":"rest_not_logged_in","data":{"status":401}}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
