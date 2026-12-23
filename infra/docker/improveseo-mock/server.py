#!/usr/bin/env python3
# WordPress Improve SEO my_plugin_upload handler (CVE-2026-16618), shaped on 2.0.11 and 2.0.13.
# Never stores anything.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IMPROVESEO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and "\r\n\r\nmy_plugin_upload\r\n" in raw and 'filename="' in raw:
            name = raw.split('filename="', 1)[1].split('"', 1)[0]
            self._send(200, '{"success":false,"data":["%s is not a valid image type."]}' % name, "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
