#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: Picsmize 1.0.1; patched: no upload action, readme 1.0.2; catchall: {"status":true} to any request;
# readme: vulnerable readme but the ajax endpoint refuses the action
MODE = os.environ.get("PICSMIZE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"status":true}', "application/json")
        if self.path == "/wp-content/plugins/picsmize/readme.txt":
            v = "1.0.2" if MODE == "patched" else "1.0.1"
            return self._send(200, "=== Picsmize ===\nStable tag: %s\n" % v, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "catchall":
            return self._send(200, '{"status":true}', "application/json")
        m = re.search(r'name="action"\r\n\r\n([^\r]*)\r\n', body)
        if (self.path == "/wp-admin/admin-ajax.php" and MODE == "vuln" and m and m.group(1) == "PicsUploadManualFile"
                and 'name="images[]"; filename=""' in body):
            return self._send(200, '{"status":true}')
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
