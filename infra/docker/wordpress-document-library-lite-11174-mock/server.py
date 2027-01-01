#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 1.1.6 applies args[status]; empty: 1.1.6 without documents; patched: 1.1.7 forces publish;
# patched_old_readme: 1.1.7 code, readme left at 1.1.6; patched_empty: 1.1.7 without documents; catchall: one table for any path
MODE = os.environ.get("DLL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _readme(self, slug, title, version):
        if urlsplit(self.path).path == "/wp-content/plugins/%s/readme.txt" % slug:
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        else:
            self._send(404, "Not found")

    TABLE = '{"draw":1,"recordsTotal":1,"recordsFiltered":1,"data":[{"{id}":11,"{title}":"Public doc"}]}'

    def do_GET(self):
        version = {"vuln": "1.1.6", "empty": "1.1.6", "patched_old_readme": "1.1.6"}.get(MODE, "1.1.7")
        self._readme("document-library-lite", "Document Library Lite", version)

    def do_POST(self):
        form = parse_qs(self._body())
        if MODE == "catchall":
            return self._send(200, self.TABLE)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["dll_load_posts"]:
            return self._send(400, "0")
        if MODE in ("empty", "patched_empty") or (MODE == "vuln" and form.get("args[status]") != ["publish"]):
            return self._send(200, '""', "application/json")
        self._send(200, self.TABLE, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
