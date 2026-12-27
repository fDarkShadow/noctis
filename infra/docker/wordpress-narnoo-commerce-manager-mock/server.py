#!/usr/bin/env python3
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
AJAX = os.environ.get("MOCK_AJAX", "on")
PREFIX = os.environ.get("MOCK_PREFIX", "")
README = '=== Narnoo Commerce Manager ===\nContributors: x\nStable tag: 1.6.0\n\n== Description ==\nText.\n' if VULN else '=== Narnoo Commerce Manager ===\nContributors: x\nStable tag: 1.7.0\n\n== Description ==\nText.\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        self.path = self.path[len(PREFIX):]
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/wp-admin/admin-ajax.php" and q.get("action") == ["ncm_calendar_option_list_popup"]:
            if AJAX == "off":
                return self._send(403, "blocked", "text/html")
            v = q.get("product_date_html", [""])[0]
            if not VULN:
                v = html.escape(v)
            content = '<h4 class="modalncm-title ncm_option_list_title"> - ' + v + "</h4>"
            body = json.dumps({"status": "success", "content": content}, separators=(",", ":"))
            return self._send(200, body.replace("/", "\\/"), "text/html; charset=UTF-8")
        if self.path == "/wp-content/plugins/narnoo-commerce-manager/readme.txt":
            return self._send(200, README)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
