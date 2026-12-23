#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPCDM_MODE", "patched")
README = "=== Plugin Name ===\nDocument, File & Media Manager ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/sp-client-document-manager/readme.txt" and MODE != "other":
            self._send(200, README % ("4.71" if MODE in ("vuln", "readme") else "4.72"))
        elif self.path == "/wp-admin/admin-ajax.php" and "action=cdm_view_file" in getattr(self, "body", ""):
            if MODE == "vuln":
                fid = self.body.rsplit("id=", 1)[-1]
                shown = fid if fid == "3" else ""
                self._send(200, '<div id="view_file_refresh"><a href="?cdm-download-file-id=eA==">Download File</a><em>File ID: #%s </em></div>' % shown, "text/html")
            elif MODE == "other":
                self._send(200, "0")
            else:
                self._send(200, '<div id="view_file_refresh">You do not have access to this file.</div>', "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
