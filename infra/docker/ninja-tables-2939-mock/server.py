#!/usr/bin/env python3
"""WordPress with Ninja Tables (CVE-2025-2939). Modes (NT2939_MODE): vuln (handler dumps the response), version (handler
missing, vulnerable readme), patched (5.0.19, handler missing), absent (no plugin), echo (reflects the request)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NT2939_MODE", "patched")
ACTION = "wpf-async-request-5198d2fbe51aebbce20ad69b9ada4d77993bbc77"
DUMP = ('object(NinjaTables\\Framework\\Http\\Response)#984 (1) {\n  ["response":protected]=>\n'
        '  array(6) {\n    ["body"]=>\n    string(43) "GIF89a"\n  }\n}\nNULL\n')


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % self.path, "text/html")
        elif path == "/wp-content/plugins/ninja-tables/readme.txt" and MODE != "absent":
            version = "5.0.19" if MODE == "patched" else "5.0.18"
            self._send(200, "=== Ninja Tables - Easy Data Table Builder ===\nStable tag: %s\n" % version)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(raw)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % raw, "text/html")
        elif (MODE == "vuln" and urlsplit(self.path).path == "/wp-admin/admin-post.php"
              and form.get("action") == [ACTION] and form.get("args[callback]") == ["czo4OiJ2YXJfZHVtcCI7"]
              and form.get("args[url]", [""])[0].startswith(("http://127.0.0.1", "https://127.0.0.1"))
              and form.get("args[url]", [""])[0].endswith("/wp-includes/images/blank.gif")):
            self._send(200, DUMP, "text/html")
        elif urlsplit(self.path).path == "/wp-admin/admin-post.php" and MODE != "absent":
            self._send(400, "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
