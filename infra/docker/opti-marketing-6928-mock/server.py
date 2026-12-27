#!/usr/bin/env python3
# Modes: vuln (injection + readme), patched (fixed release), version (vulnerable readme, probe refused),
# other (a different plugin's readme, probe echoes the request).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("OM_MODE", "patched")
README = "/wp-content/plugins/opti-marketing/readme.txt"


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
        if self.path != README:
            self._send(404, "Not found")
            return
        name = "Another Plugin" if MODE == "other" else "Opti Marketing"
        ver = "2.0.10" if MODE == "patched" else "2.0.9"
        self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* release\n" % (name, ver, ver))

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "other":
            self._send(200, data)
            return
        q = parse_qs(data)
        if MODE == "vuln" and self.path == "/wp-admin/admin-ajax.php" and q.get("action") == ["get_analisys_legibility"] and q.get("idPost") == ["0 UNION SELECT 1,2,CONCAT(0x6e6f637469732d,1337*3),4-- -"]:
            self._send(200, '{"success":true,"data":[{"id":"1","idPost":"2","analysis":"noctis-4011","type":"4"}]}', "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
