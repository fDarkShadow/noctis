#!/usr/bin/env python3
"""Streamit theme (CVE-2026-13423): vuln, patched (nonce, 4.5.2), version (route closed, old stylesheet), echo, other theme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("STREAMIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/wp-content/themes/streamit/style.css":
            ver = {"vuln": "4.5.0", "patched": "4.5.2", "version": "4.4.1", "other": "1.0"}.get(MODE)
            name = "Twenty Other" if MODE == "other" else "Streamit"
            if ver:
                self._send(200, "/*\nTheme Name: %s\nAuthor: Iqonic\nVersion: %s\n*/\n" % (name, ver), "text/css")
            else:
                self._send(404, "")
        elif u.path == "/wp-admin/admin-ajax.php" and MODE == "echo":
            self._send(200, unquote(u.query), "text/plain")
        elif u.path == "/wp-admin/admin-ajax.php" and q.get("action") == ["st_ajax_get"]:
            if MODE == "vuln" and q.get("callback") == ["wp_send_json_success"]:
                self._send(200, '{"success":true,"data":{"noctis":"%s"}}' % q.get("argument[noctis]", [""])[0], "application/json")
            elif MODE == "patched":
                self._send(403, '{"success":false,"data":"Invalid nonce"}', "application/json")
            else:
                self._send(400, "0")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
