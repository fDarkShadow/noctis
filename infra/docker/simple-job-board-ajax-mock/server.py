#!/usr/bin/env python3
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SJB_AJAX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    POPUP = ('<div class="popup-outer">\n<div class="sjb-page"><div class="sjb-detail">\n'
             '<div class="job-description" id="job-desc">\n</div>\n</div></div>\n</div>\n')

    def do_GET(self):
        readme = "/wp-content/plugins/simple-job-board/README.txt"
        if self.path == readme and MODE != "other":
            version = {"vuln": "2.10.8", "blocked": "2.10.8", "inactive": "2.10.8"}.get(MODE, "2.11.0")
            self._send(200, "=== Simple Job Board ===\nStable tag: " + version + "\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif "action=fetch_quick_job" not in body:
            self._send(400, "0")
        elif MODE == "vuln":
            self._send(200, self.POPUP)
        elif MODE == "patched":
            self._send(403, "<p>Unauthorized Access</p>")
        elif MODE == "newer":
            # Later fixed releases answer 400; the readme is left old to show the refusal wins.
            self._send(400, "<p>Invalid Job ID</p>")
        elif MODE == "inactive":
            # Action not registered: admin-ajax.php answers 400 "0".
            self._send(400, "0")
        elif MODE == "other":
            self._send(200, "<html><body>" + body + "</body></html>")
        else:
            self._send(403, "<h1>Request blocked</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
