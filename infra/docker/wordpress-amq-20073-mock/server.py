#!/usr/bin/env python3
"""Answer My Question modal.php (CVE-2016-20073). Modes: vuln (the UNION is evaluated), blocked (page and readme
served, the id is only echoed), patched (plugin removed), echo (every request echoes its body)."""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("AMQ20073_MODE", "patched")
COLUMN = "CONCAT(0x6e6f637469732d,1337*3)"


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
        if MODE in ("vuln", "blocked") and self.path == "/wp-content/plugins/answer-my-question/readme.txt":
            return self._send(200, "=== Plugin Name ===\nTags: comments, Question and Answer\nStable tag: trunk\n")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if MODE == "echo":
            return self._send(200, body, "text/html")
        if MODE == "patched" or self.path != "/wp-content/plugins/answer-my-question/modal.php":
            return self._send(404, "Not found")
        value = parse_qs(body).get("id", [""])[0]
        row = ""
        if MODE == "vuln" and value == "0 UNION SELECT " + ",".join([COLUMN] * 12):
            row = '<h1 id="question_title"><em>noctis-4011</em> asks:</h1>'
        self._send(200, '<div id="amq_modal"><form id="amq_form"><input type="hidden" name="id" value="%s">%s'
                   "</form></div>" % (value, row), "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
