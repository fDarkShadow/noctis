#!/usr/bin/env python3
"""Flynax Bridge (CVE-2025-3603/3604/4177/4179) and Frontend Login and Registration Blocks (CVE-2025-3605).

FLYFLR_MODE: vuln, patched, or catchall (every request gets the vulnerable-looking reply).
Replies copy what WordPress 6.8 with the real plugins answered; the 500 page is translated, as on a French site.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FLYFLR_MODE", "patched")
INVALID_TOKEN = '{"errors":{"token-exchange-error":["Invalid WP token"]},"error_data":[]}'
CRITICAL = '<div class="wp-die-message"><p>Il y a eu une erreur critique sur ce site.</p></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, '{"exists":false}')
        if url.path != "/wp-content/plugins/flynax-bridge/request.php":
            return self._send(404, "Not found")
        route = parse_qs(url.query).get("route", [""])[0]
        if route == "delete-user":
            return self._send(200, "" if MODE == "vuln" else INVALID_TOKEN)
        if route != "validate-user":
            return self._send(200, "")
        self._send(200, '{"exists":false}' if MODE == "vuln" else INVALID_TOKEN)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        action = parse_qs(body).get("action", [""])[0]
        cors = [("Access-Control-Allow-Origin", "*")]
        if MODE == "catchall":
            return self._send(500, CRITICAL, headers=cors)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if action != "flrblocksusersettingsupdatehandle":
            return self._send(400, "0")
        if MODE == "vuln":
            return self._send(500, CRITICAL, headers=cors)
        self._send(403, "-1")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
