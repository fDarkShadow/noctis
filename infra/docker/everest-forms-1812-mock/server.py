#!/usr/bin/env python3
import os, re, json, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EVF_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        form = urllib.parse.parse_qs(body)
        if MODE == "reflect":
            # A catch-all page echoing the request must not be reported.
            self._send(200, body)
        elif self.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["everest_forms_get_local_font_url"]:
            if MODE == "vuln":
                value = form.get("font_url", [""])[0]
                self._send(200, json.dumps({"success": True, "data": value}, separators=(",", ":")), "application/json")
            else:
                self._send(400, "0")
        else:
            self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
